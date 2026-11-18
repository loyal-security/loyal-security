<?php
/**
 * What the query-cardinality limiter counts.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * The limiter exists to stop a bot walking every filter or search combination of a page. Only
 * page views can do that, so this decides which requests count and what makes two of them
 * "different". Shared by Standard Mode and the Optimized-Mode prepend.
 *
 * Not counted:
 * - anything but GET/HEAD (form posts, checkouts, webhooks);
 * - AJAX and REST calls (admin-ajax.php, `?wc-ajax=`, `/wp-json/`, `?rest_route=`): a single
 *   page view fires several, each with its own query string;
 * - WP-Cron spawns;
 * - dashboard page views carrying a `wordpress_logged_in_` cookie (see RequestContext::is_dashboard_session()).
 *
 * Tracking parameters (utm_*, gclid, fbclid, ...) are dropped before comparing, so one visitor
 * following several campaign links is not counted as browsing filters.
 */
class QueryCardinality {

	/** Query parameters that only carry campaign or click tracking. */
	private const TRACKING = array(
		'gclid', 'gbraid', 'wbraid', 'dclid', 'fbclid', 'msclkid', 'ttclid', 'twclid', 'li_fat_id',
		'mc_cid', 'mc_eid', '_ga', '_gl', 'igshid', 'yclid', 'srsltid',
	);

	/**
	 * The string compared between requests, or '' when the request is not counted.
	 *
	 * @param RequestContext $req         The request.
	 * @param string         $rest_prefix Path prefix of the REST API, e.g. "/wp-json/".
	 */
	public static function signature( RequestContext $req, string $rest_prefix = '/wp-json/' ): string {
		$method = strtoupper( $req->method );
		if ( 'GET' !== $method && 'HEAD' !== $method ) {
			return '';
		}
		// REST, AJAX and cron are recognised in every spelling the server resolves (see RequestContext),
		// and a request is only exempt for a `rest_route` / `wc-ajax` that core and WooCommerce would
		// act on: a non-empty string. An empty or array value is an ordinary page view, so it cannot
		// be used to hide a filter walk.
		if ( $req->is_rest_request( $rest_prefix ) ) {
			return '';
		}
		if ( $req->path_ends_with( '/admin-ajax.php' ) || $req->path_ends_with( '/wp-cron.php' ) ) {
			return '';
		}
		// A signed-in person in the dashboard is never counted (shared office or carrier addresses).
		if ( $req->is_dashboard_session() ) {
			return '';
		}
		$get = $req->get;
		if ( isset( $get['wc-ajax'] ) && is_string( $get['wc-ajax'] ) && '' !== $get['wc-ajax'] && '0' !== $get['wc-ajax'] ) {
			return '';
		}
		foreach ( array_keys( $get ) as $name ) {
			$name = strtolower( (string) $name );
			if ( 0 === strpos( $name, 'utm_' ) || in_array( $name, self::TRACKING, true ) ) {
				unset( $get[ $name ] );
			}
		}
		if ( ! $get ) {
			return '';
		}
		self::ksort_deep( $get );
		// Grouped by the canonical path: `/shop/`, `/%73hop/` and `//shop/` are one page as the server resolves it.
		return strtolower( $req->canonical_path() ) . '?' . http_build_query( $get );
	}

	/**
	 * Sort keys recursively so parameter order does not make two requests "different".
	 *
	 * @param array<mixed> $value Value to sort in place.
	 */
	private static function ksort_deep( array &$value ): void {
		ksort( $value );
		foreach ( $value as &$item ) {
			if ( is_array( $item ) ) {
				self::ksort_deep( $item );
			}
		}
	}
}
