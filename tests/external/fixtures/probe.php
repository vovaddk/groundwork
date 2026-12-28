<?php
/**
 * Test fixture: pages that behave badly in exactly one way, so every cache rule is tested alone.
 * None of these paths is on the list of paths that Nginx skips.
 */

add_action(
	'init',
	static function () {
		$path = trim( (string) parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH ), '/' );
		if ( ! str_starts_with( $path, 'gw-probe/' ) ) {
			return;
		}
		$page = substr( $path, 9 );
		if ( 'cookie' === $page ) {
			setcookie( 'private_session', bin2hex( random_bytes( 8 ) ) );
		} elseif ( 'private' === $page ) {
			header( 'Cache-Control: private, max-age=600' );
		} elseif ( 'php' === $page ) {
			echo PHP_VERSION;
			exit;
		} elseif ( 'slow' === $page ) {
			usleep( 1500000 );
		} elseif ( 'long' === $page ) {
			// One sleep( 70 ) would end early: PHP-FPM sends a signal when it has to stop.
			for ( $end = time() + 70; time() < $end; ) {
				sleep( 1 );
			}
			echo 'finished ';
		} elseif ( 'error' === $page ) {
			http_response_code( 500 );
		}
		// The page is personal: it shows who asked. A shared copy would be a leak.
		echo 'page=' . $page . ' visitor=' . ( $_COOKIE['woocommerce_items_in_cart'] ?? 'anonymous' );
		echo ' nonce=' . bin2hex( random_bytes( 8 ) );
		exit;
	}
);
