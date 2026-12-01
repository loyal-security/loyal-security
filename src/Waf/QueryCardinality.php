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
		'mc_cid', 'mc_eid', '_ga', '_gl', 'igshid', 'yclid', 'srsltid', 'gclsrc', '_kx', 'epik',
		'irclickid', 'rdt_cid', 'sccid', 'wickedid', '_hsenc', '_hsmi', '__hstc', '__hssc', '__hsfp',
	);

	/** Prefixes of tracking parameters (utm_*, Google Ads, Microsoft/HubSpot ads, Matomo, Piwik). */
	private const TRACKING_PREFIXES = array( 'utm_', 'gad_', 'hsa_', 'mtm_', 'pk_', 'matomo_' );

	/** Parameters that ride along with a filter without being one of their own (WooCommerce "and/or"). */
	private const NOT_TERMS_PREFIXES = array( 'query_type_' );

	/**
	 * The string compared between requests, or '' when the request is not counted.
	 *
	 * @param RequestContext $req         The request.
	 * @param string         $rest_prefix Path prefix of the REST API, e.g. "/wp-json/".
	 */
	public static function signature( RequestContext $req, string $rest_prefix = '/wp-json/' ): string {
		$get = self::counted_query( $req, $rest_prefix );
		if ( null === $get ) {
			return '';
		}
		self::ksort_deep( $get );
		// Grouped by the canonical path: `/shop/`, `/%73hop/` and `//shop/` are one page as the server resolves it.
		return strtolower( $req->canonical_path() ) . '?' . http_build_query( $get );
	}

	/**
	 * How many filter terms a page view asks for, or 0 when the request is not counted (the same
	 * requests {@see signature()} leaves out, plus shopping actions such as `?add-to-cart=`).
	 *
	 * Every remaining query parameter counts at least once, and a value holding a list counts once per
	 * item: `?filter_color=red,blue&filter_size=m&orderby=price` asks for 4. Lists are split on `,`,
	 * `;` and `|` (WooCommerce layered navigation, WOOF, JetSmartFilters) and array values
	 * (`filter[]=a&filter[]=b`) count per element. A bot walking a shop's filters tends to ask for far
	 * more than a person ticking boxes, which is what the filter cap (KAN-206) uses.
	 *
	 * @param RequestContext $req         The request.
	 * @param string         $rest_prefix Path prefix of the REST API, e.g. "/wp-json/".
	 */
	public static function filter_terms( RequestContext $req, string $rest_prefix = '/wp-json/' ): int {
		$get = self::counted_query( $req, $rest_prefix );
		if ( null === $get || isset( $get['add-to-cart'] ) ) {
			return 0;
		}
		foreach ( array_keys( $get ) as $name ) {
			foreach ( self::NOT_TERMS_PREFIXES as $prefix ) {
				if ( 0 === strpos( strtolower( (string) $name ), $prefix ) ) {
					unset( $get[ $name ] );
				}
			}
		}
		return $get ? self::count_terms( $get, 0 ) : 0;
	}

	/**
	 * Whether a query parameter only carries campaign or click tracking.
	 *
	 * @param string $name Parameter name.
	 */
	private static function is_tracking( string $name ): bool {
		$lower = strtolower( $name );
		if ( in_array( $lower, self::TRACKING, true ) ) {
			return true;
		}
		foreach ( self::TRACKING_PREFIXES as $prefix ) {
			if ( 0 === strpos( $lower, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The query parameters of a counted page view, tracking parameters removed, or null when the
	 * request is not counted at all.
	 *
	 * @param RequestContext $req         The request.
	 * @param string         $rest_prefix Path prefix of the REST API.
	 * @return array<mixed>|null
	 */
	private static function counted_query( RequestContext $req, string $rest_prefix ): ?array {
		$method = strtoupper( $req->method );
		if ( 'GET' !== $method && 'HEAD' !== $method ) {
			return null;
		}
		// REST, AJAX and cron are recognised in every spelling the server resolves (see RequestContext),
		// and a request is only exempt for a `rest_route` / `wc-ajax` that core and WooCommerce would
		// act on: a non-empty string. An empty or array value is an ordinary page view, so it cannot
		// be used to hide a filter walk.
		if ( $req->is_rest_request( $rest_prefix ) ) {
			return null;
		}
		if ( $req->path_ends_with( '/admin-ajax.php' ) || $req->path_ends_with( '/wp-cron.php' ) ) {
			return null;
		}
		// A signed-in person in the dashboard is never counted (shared office or carrier addresses).
		if ( $req->is_dashboard_session() ) {
			return null;
		}
		$get = $req->get;
		if ( isset( $get['wc-ajax'] ) && is_string( $get['wc-ajax'] ) && '' !== $get['wc-ajax'] && '0' !== $get['wc-ajax'] ) {
			return null;
		}
		foreach ( array_keys( $get ) as $name ) {
			if ( self::is_tracking( (string) $name ) ) {
				unset( $get[ $name ] );
			}
		}
		return $get ? $get : null;
	}

	/**
	 * Count the terms in a (possibly nested) set of query values. Bounded: PHP itself caps the number
	 * of parameters (max_input_vars) and their nesting (max_input_nesting_level), and this stops
	 * descending past a few levels.
	 *
	 * @param array<mixed> $values Values.
	 * @param int          $depth  Current depth.
	 */
	private static function count_terms( array $values, int $depth ): int {
		$n = 0;
		foreach ( $values as $value ) {
			if ( is_array( $value ) ) {
				$n += $depth < 4 ? max( 1, self::count_terms( $value, $depth + 1 ) ) : 1;
				continue;
			}
			$parts = preg_split( '/[,;|]/', (string) $value );
			$items = 0;
			foreach ( false === $parts ? array() : $parts as $part ) {
				if ( '' !== trim( $part ) ) {
					++$items;
				}
			}
			$n += max( 1, $items );
		}
		return $n;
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
