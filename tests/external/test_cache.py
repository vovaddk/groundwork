"""The page cache: fast for everybody, and never a page that belongs to somebody."""

from __future__ import annotations

import json
import re
import uuid

import pytest

from conftest import BLOG, FIXTURES, SHOP, eventually, push

PROBE = "/srv/sites/shop/public/wp-content/mu-plugins/gw-probe.php"


def state(answer) -> str:
    return answer.headers.get("X-Groundwork-Cache", "")


def unique() -> str:
    return uuid.uuid4().hex[:10]


@pytest.fixture(scope="module", autouse=True)
def probe(server):
    push(FIXTURES / "probe.php", PROBE, "gw-shop")
    yield
    server(f"rm -f {PROBE}")


@pytest.fixture(scope="module")
def shop(server) -> dict:
    """A real WooCommerce shop with one product and the classic cart page."""
    server(
        """
        gw wp shop -- plugin is-installed woocommerce || gw wp shop -- plugin install woocommerce --quiet
        gw wp shop -- plugin is-active woocommerce || gw wp shop -- plugin activate woocommerce --quiet
        gw wp shop -- option update woocommerce_coming_soon no --quiet
        """
    )
    code = """
        WC_Install::create_pages();
        $product = new WC_Product_Simple();
        $product->set_name( 'Walnut desk lamp' );
        $product->set_regular_price( '49' );
        $product->set_status( 'publish' );
        $cart = wc_get_page_id( 'cart' );
        wp_update_post( array( 'ID' => $cart, 'post_content' => '[woocommerce_cart]' ) );
        echo wp_json_encode( array( 'product' => $product->save(), 'cart' => wp_make_link_relative( get_permalink( $cart ) ) ) );
    """
    output = server(
        f"gw wp shop -- eval '{code.replace(chr(39), chr(39) + chr(92) + chr(39) * 2)}'"
    )
    # Installing a shop empties the cache. That must be over, or it would hide what gets stored.
    busy = "systemctl is-active -q gw-purge@shop.service || test -e /srv/sites/shop/signal/purge"
    eventually(lambda: "idle" in server(f"{{ {busy}; }} || echo idle"), "the purge has ended")
    return json.loads(re.search(r"\{.*\}", output).group(0))


def test_a_public_page_comes_from_the_cache(visitor):
    """Control: without this, "nothing private is cached" could mean "nothing is cached"."""
    url = f"https://{SHOP}/gw-probe/{unique()}"
    first = visitor().get(url, timeout=20)
    second = visitor().get(url, timeout=20)
    assert (state(first), state(second)) == ("MISS", "HIT")
    assert first.text == second.text


def test_the_cart_of_one_visitor_never_reaches_another(shop, visitor, server):
    public = f"https://{SHOP}/gw-probe/{unique()}"
    visitor().get(public, timeout=20)
    alice, bob = visitor(), visitor()
    alice.get(f"https://{SHOP}/", params={"add-to-cart": shop["product"]}, timeout=30)
    assert "woocommerce_items_in_cart" in alice.cookies, "control: Alice has a cart"

    cart = f"https://{SHOP}{shop['cart']}"
    encoded = cart.replace("/cart", "/%63art")
    for url in (cart, cart, encoded, cart.replace("/cart", "//cart")):
        hers = alice.get(url, timeout=30)
        assert state(hers) == "BYPASS", url
    assert "Walnut desk lamp" in alice.get(cart, timeout=30).text, (
        "control: her cart shows the lamp"
    )

    for url in (cart, encoded, cart):
        his = bob.get(url, timeout=30)
        assert state(his) not in ("HIT", "STALE", "UPDATING"), url
        assert "cart_item" not in his.text, url
    # Nginx writes the key at the start of every cache file.
    keys = server("grep -rhao -m1 'KEY: .*' /var/cache/nginx/groundwork/shop || true")
    assert public in keys.replace("https|GET|", "https://").replace("test|/", "test/"), (
        "control: nothing was emptied since the start of this test"
    )
    assert not re.search(r"cart|checkout|my-account", keys, re.IGNORECASE)


def test_a_visitor_with_a_cart_gets_and_leaves_no_shared_pages(visitor):
    """The cookie alone is enough, on a path that no rule knows."""
    url = f"https://{SHOP}/gw-probe/{unique()}"
    personal = visitor().get(url, headers={"Cookie": "woocommerce_items_in_cart=alice"}, timeout=20)
    assert "visitor=alice" in personal.text
    assert state(personal) == "BYPASS"
    shared = visitor().get(url, timeout=20)
    assert state(shared) == "MISS"
    assert "visitor=anonymous" in shared.text
    again = visitor().get(url, headers={"Cookie": "woocommerce_items_in_cart=alice"}, timeout=20)
    assert "visitor=alice" in again.text


@pytest.mark.parametrize("page", ["cookie", "private", "error"])
def test_private_answers_are_not_stored(visitor, page):
    """The request looks harmless. Only the answer tells that the page is personal."""
    url = f"https://{SHOP}/gw-probe/{page}"
    pages = {visitor().get(url, timeout=20).text for _ in range(3)}
    assert len(pages) == 3, "every visitor needs a page of their own"


def test_login_cookies_and_query_strings_skip_the_cache(visitor):
    url = f"https://{SHOP}/gw-probe/{unique()}"
    visitor().get(url, timeout=20)
    assert state(visitor().get(url, timeout=20)) == "HIT", "control"
    for cookie in ("wordpress_logged_in_abc=x", "wp-postpass_abc=x", "comment_author_abc=x"):
        assert state(visitor().get(url, headers={"Cookie": cookie}, timeout=20)) == "BYPASS", cookie
    assert state(visitor().get(url + "?preview=1", timeout=20)) == "BYPASS"
    assert state(visitor().get(url, auth=("a", "b"), timeout=20)) == "BYPASS"


def test_a_head_request_does_not_empty_the_page(visitor):
    url = f"https://{SHOP}/gw-probe/{unique()}"
    visitor().head(url, timeout=20)
    visitor().head(url, timeout=20)
    assert "page=" in visitor().get(url, timeout=20).text


def test_publishing_empties_only_the_cache_of_that_site(visitor, server):
    # The setup of these tests changed the shop, and its own purge would look like ours.
    purges = "gw-purge@blog.service gw-purge@shop.service"
    eventually(
        lambda: (
            "activ" not in server(f"systemctl is-active {purges} || true").replace("inactive", "")
        ),
        "earlier purges are done",
    )
    blog, neighbour = f"https://{BLOG}/", f"https://{SHOP}/gw-probe/{unique()}"
    for url in (blog, neighbour):
        visitor().get(url, timeout=30)
        assert state(visitor().get(url, timeout=30)) == "HIT", url

    title = f"News {unique()}"
    server(f"gw wp blog -- post create --post_status=publish --post_title='{title}' --quiet")
    eventually(
        lambda: title in visitor().get(blog, timeout=30).text, "the new post is on the front page"
    )
    assert state(visitor().get(neighbour, timeout=30)) == "HIT"

    server(f"gw wp blog -- post create --post_status=draft --post_title='Draft {title}' --quiet")
    assert f"Draft {title}" not in visitor().get(blog, timeout=30).text


def test_many_posts_in_a_row_do_not_break_purging(visitor, server):
    server("for i in $(seq 12); do echo 1 > /srv/sites/blog/signal/purge; sleep 0.15; done")
    title = f"Last {unique()}"
    visitor().get(f"https://{BLOG}/", timeout=30)
    server(f"gw wp blog -- post create --post_status=publish --post_title='{title}' --quiet")
    eventually(lambda: title in visitor().get(f"https://{BLOG}/", timeout=30).text, "still purged")


def test_a_hostile_purge_request_does_not_stop_the_next_one(visitor, server):
    """A directory that Nginx may not delete, in the place of the request."""
    signal = "/srv/sites/blog/signal"
    server(f"rm -rf {signal}/trap")
    eventually(lambda: "purge" not in server(f"ls {signal}"), "earlier requests are done")
    server(
        f"install -d -m 700 -o gw-blog -g gw-blog {signal}/trap; echo x > {signal}/trap/file;"
        f"chown gw-blog:gw-blog {signal}/trap/file; mv {signal}/trap {signal}/purge"
    )
    try:
        eventually(lambda: not server(f"ls {signal}").strip(), "the trap is out of the way")
        title = f"After {unique()}"
        server(f"gw wp blog -- post create --post_status=publish --post_title='{title}' --quiet")
        eventually(lambda: title in visitor().get(f"https://{BLOG}/", timeout=30).text, "purged")
    finally:
        server(f"rm -rf {signal}/.rejected-*")
