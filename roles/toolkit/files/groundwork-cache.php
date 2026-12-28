<?php
/**
 * Plugin Name: Groundwork page cache
 * Description: Asks the server to empty the Nginx page cache when public content changes.
 * Version:     1.0.0
 * License:     MIT
 *
 * The plugin only creates a file. A systemd unit notices it and empties the cache of this site.
 * Other plugins can do the same with do_action( 'groundwork_purge_cache' ).
 */

defined( 'ABSPATH' ) || exit;

/**
 * Remember to purge once, at the end of the request.
 */
function groundwork_cache_request_purge() {
	static $requested = false;
	if ( $requested ) {
		return;
	}
	$requested = true;
	// At the very end, when everything has been written. A page rendered before that would be old.
	add_action( 'shutdown', 'groundwork_cache_purge', PHP_INT_MAX );
}

/**
 * Create the request file.
 */
function groundwork_cache_purge() {
	$directory = dirname( ABSPATH ) . '/signal';
	// phpcs:ignore WordPress.WP.AlternativeFunctions
	if ( ! is_dir( $directory ) || false === file_put_contents( $directory . '/purge', '1' ) ) {
		error_log( 'groundwork: the page cache could not be purged' ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions
	}
}

add_action( 'groundwork_purge_cache', 'groundwork_cache_request_purge' );

// Posts, pages, products and menu items: everything that was public or becomes public.
add_action(
	'transition_post_status',
	static function ( $new_status, $old_status, $post ) {
		if ( ( 'publish' === $new_status || 'publish' === $old_status ) && 'revision' !== $post->post_type ) {
			groundwork_cache_request_purge();
		}
	},
	10,
	3
);
add_action(
	'before_delete_post',
	static function ( $post_id ) {
		if ( 'publish' === get_post_status( $post_id ) ) {
			groundwork_cache_request_purge();
		}
	}
);

// Comments that are or were visible.
add_action(
	'transition_comment_status',
	static function ( $new_status, $old_status ) {
		if ( 'approved' === $new_status || 'approved' === $old_status ) {
			groundwork_cache_request_purge();
		}
	},
	10,
	2
);
add_action(
	'comment_post',
	static function ( $comment_id, $approved ) {
		if ( 1 === (int) $approved ) {
			groundwork_cache_request_purge();
		}
	},
	10,
	2
);

// The look and the settings of the site, and stock and prices changed by an order.
foreach ( array(
	'switch_theme',
	'customize_save_after',
	'wp_update_nav_menu',
	'edited_term',
	'delete_term',
	'activated_plugin',
	'deactivated_plugin',
	'upgrader_process_complete',
	'update_option_blogname',
	'update_option_blogdescription',
	'update_option_show_on_front',
	'update_option_page_on_front',
	'update_option_permalink_structure',
	'update_option_sidebars_widgets',
	'woocommerce_product_set_stock',
	'woocommerce_variation_set_stock',
	'woocommerce_update_product',
) as $groundwork_hook ) {
	add_action( $groundwork_hook, 'groundwork_cache_request_purge', 10, 0 );
}
unset( $groundwork_hook );
