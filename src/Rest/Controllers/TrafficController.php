<?php
/**
 * Live Traffic REST controller.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Modules\Firewall\BanStore;
use LoyalSecurity\Modules\Traffic\TrafficBuffer;
use LoyalSecurity\Modules\Traffic\TrafficModule;
use LoyalSecurity\Modules\Traffic\UserAgentParser;
use LoyalSecurity\Plugin;
use LoyalSecurity\Support\Ip;
use WP_Error;
use WP_REST_Request;

/**
 * Endpoints:
 *   GET  /traffic/stream   — Paginated all-traffic buffer with filters and payload detail.
 *   GET  /traffic/summary  — Stats from the same buffer.
 *   POST /traffic/block    — Block an IP at the firewall.
 *   POST /traffic/unblock  — Remove an IP ban.
 *   GET  /traffic/ua-parse — Parse a UA string (diagnostic helper).
 *   POST /traffic/clear    — Clear the traffic buffer.
 */
class TrafficController extends AbstractController {

	public function register_routes(): void {
		$ns = $this->namespace();

		register_rest_route(
			$ns,
			'/traffic/stream',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'stream' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/traffic/summary',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'summary' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/traffic/block',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'block_ip' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/traffic/unblock',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'unblock_ip' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/traffic/ua-parse',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'ua_parse' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);

		register_rest_route(
			$ns,
			'/traffic/clear',
			array(
				'methods'             => 'POST',
				'callback'            => array( $this, 'clear_buffer' ),
				'permission_callback' => array( $this, 'permission_check' ),
			)
		);
	}

	/* ------------------------------------------------------------------ */
	/* Handlers                                                             */
	/* ------------------------------------------------------------------ */

	/**
	 * Read from the all-traffic circular buffer with filters.
	 */
	public function stream( WP_REST_Request $request ) {
		$module = Plugin::instance()->module( 'traffic' );
		if ( ! ( $module instanceof TrafficModule ) ) {
			return $this->ok( array( 'items' => array(), 'total' => 0, 'page' => 1, 'per_page' => 100, 'server_time' => time(), 'capture_off' => true ) );
		}

		$filters = array(
			'since'      => max( 0, (int) $request->get_param( 'since' ) ),
			'limit'      => min( 500, max( 1, (int) ( $request->get_param( 'limit' ) ?: 500 ) ) ),
			'page'       => max( 1, (int) ( $request->get_param( 'page' ) ?: 1 ) ),
			'method'     => sanitize_text_field( (string) ( $request->get_param( 'method' ) ?: '' ) ),
			'ip'         => sanitize_text_field( (string) ( $request->get_param( 'ip' ) ?: '' ) ),
			'ua_type'    => sanitize_text_field( (string) ( $request->get_param( 'ua_type' ) ?: '' ) ),
			'event_type' => sanitize_text_field( (string) ( $request->get_param( 'event_type' ) ?: '' ) ),
			'search'     => sanitize_text_field( (string) ( $request->get_param( 'search' ) ?: '' ) ),
		);

		$result                = $module->buffer()->query( $filters );
		$result['capture_off'] = ! $module->capture_enabled();

		return $this->ok( $result );
	}

	/**
	 * The most requested URLs from rows of `request_uri, cnt` (the most frequent raw values of the
	 * window). Rows stored before the cron token was dropped at the source differ only by it, so
	 * each URL is cleaned the same way the log is ({@see \LoyalSecurity\Support\RequestUri}) and
	 * the counts of URLs that are now equal are added up. Only a real token is removed: another
	 * value of `doing_wp_cron`, or the text inside another argument, keeps its URL as it was.
	 *
	 * @param array<int, array<string, mixed>> $rows  Rows with request_uri and cnt.
	 * @param int                              $limit How many to return.
	 * @return array<int, array{uri:string,count:int}>
	 */
	public static function merge_top_uris( array $rows, int $limit ): array {
		$merged = array();
		foreach ( $rows as $r ) {
			$clean            = \LoyalSecurity\Support\RequestUri::strip_cron_token( (string) ( $r['request_uri'] ?? '' ) );
			$merged[ $clean ] = ( $merged[ $clean ] ?? 0 ) + (int) ( $r['cnt'] ?? 0 );
		}
		arsort( $merged );
		$out = array();
		foreach ( array_slice( $merged, 0, max( 0, $limit ), true ) as $uri => $count ) {
			$out[] = array( 'uri' => (string) $uri, 'count' => (int) $count );
		}
		return $out;
	}

	/**
	 * Traffic summary stats.
	 *   Aggregates from the all-traffic buffer while "Capture All" is on; otherwise falls back to
	 *   the events table.
	 */
	public function summary( WP_REST_Request $request ) {
		$window = max( 300, min( 86400, (int) ( $request->get_param( 'window' ) ?: 3600 ) ) );
		$since  = time() - $window;

		$module = Plugin::instance()->module( 'traffic' );
		if ( $module instanceof TrafficModule && $module->capture_enabled() ) {
			return $this->ok( $module->buffer()->summary( $since ) );
		}

		// All-traffic recording is off: compute from the security-events table.
		return $this->ok( $this->events_summary( $since ) );
	}


	/**
	 * Block an IP at the firewall (permanent ban). Goes through the one ban store, so the firewall's ban
	 * file, the web-server block and the ban hooks all see it exactly like a ban added on the Firewall screen.
	 */
	public function block_ip( WP_REST_Request $request ) {
		$ip = Ip::canonical( sanitize_text_field( (string) ( $request->get_param( 'ip' ) ?: '' ) ) );
		if ( '' === $ip ) {
			return $this->fail( 'missing_ip', __( 'IP address is required.', 'loyal-security' ), 400 );
		}
		if ( ! Ip::is_valid( $ip ) ) {
			return $this->fail( 'loyalsec_bad_ip', __( 'That is not a valid IP address.', 'loyal-security' ), 400 );
		}

		$reason = sanitize_text_field( (string) ( $request->get_param( 'reason' ) ?: __( 'Blocked from Live Traffic monitor', 'loyal-security' ) ) );
		if ( BanStore::is_proxy_address( $ip ) ) {
			return $this->fail( 'loyalsec_ban_failed', __( 'This address cannot be blocked: it belongs to a proxy in front of your site.', 'loyal-security' ), 400 );
		}
		if ( ! ( new BanStore() )->add( $ip, $reason, 'permanent', null, 'manual' ) ) {
			return $this->fail( 'loyalsec_ban_failed', __( 'Could not add the ban.', 'loyal-security' ), 500 );
		}

		// The same audit entry as a ban added on the Firewall screen.
		$this->log_ban_event( \LoyalSecurity\Modules\Audit\EventCatalog::WAF_BAN_ADDED, array( 'ip' => $ip, 'type' => 'permanent', 'reason' => $reason ) );
		return $this->ok( array( 'blocked' => $ip ) );
	}

	/**
	 * Write a ban event to the security log. Never fails the request: the ban itself is already made or lifted.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Event context.
	 */
	private function log_ban_event( string $type, array $context ): void {
		try {
			$this->container->make( 'logger' )->log( $type, $context );
		} catch ( \Throwable $e ) {
			unset( $e );
		}
	}

	/** Remove an IP ban (database, firewall file, web-server block and hooks, through the ban store). */
	public function unblock_ip( WP_REST_Request $request ) {
		$ip = Ip::canonical( sanitize_text_field( (string) ( $request->get_param( 'ip' ) ?: '' ) ) );
		if ( '' === $ip ) {
			return $this->fail( 'missing_ip', __( 'IP address is required.', 'loyal-security' ), 400 );
		}
		if ( ! Ip::is_valid( $ip ) ) {
			return $this->fail( 'loyalsec_bad_ip', __( 'That is not a valid IP address.', 'loyal-security' ), 400 );
		}

		// Only the address's own ban can be lifted here. An address inside a banned range stays banned by the
		// range, so say so instead of reporting it unblocked (KAN-168).
		$result = ( new BanStore() )->lift_address( $ip );
		if ( $result['removed'] ) {
			$this->log_ban_event( \LoyalSecurity\Modules\Audit\EventCatalog::WAF_BAN_REMOVED, array( 'ip' => $ip ) );
		}
		if ( '' !== $result['covered_by'] ) {
			$message = sprintf(
				/* translators: 1: IP address, 2: banned IP range, such as 203.0.113.0/24. */
				__( '%1$s is still blocked because it is inside the banned range %2$s. Remove that range from the ban lists in the Firewall section to unblock it.', 'loyal-security' ),
				$ip,
				$result['covered_by']
			);
			if ( ! $result['removed'] ) {
				return new WP_Error(
					'loyalsec_covered_by_range',
					$message,
					array(
						'status'     => 409,
						'covered_by' => $result['covered_by'],
					)
				);
			}
			return $this->ok(
				array(
					'unblocked'     => '',
					'removed'       => $ip,
					'still_blocked' => true,
					'covered_by'    => $result['covered_by'],
					'message'       => $message,
				)
			);
		}

		return $this->ok( array( 'unblocked' => $ip ) );
	}

	/** Parse and classify a User-Agent string. */
	public function ua_parse( WP_REST_Request $request ) {
		$ua = (string) ( $request->get_param( 'ua' ) ?: '' );
		return $this->ok( UserAgentParser::parse( $ua ) );
	}

	/** Clear the Live Traffic buffer. */
	public function clear_buffer( WP_REST_Request $request ) {
		$module = Plugin::instance()->module( 'traffic' );
		if ( $module instanceof TrafficModule ) {
			$module->buffer()->clear();
		}

		return $this->ok( array( 'cleared' => true ) );
	}

	/* ------------------------------------------------------------------ */
	/* Private helpers                                                      */
	/* ------------------------------------------------------------------ */

	/** Compute summary stats from the audit events table (security events only). */
	private function events_summary( int $since ): array {
		global $wpdb;
		$table    = $wpdb->prefix . 'loyalsec_events';
		$since_dt = gmdate( 'Y-m-d H:i:s', $since );

		$total = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM %i WHERE created_at >= %s", $table, $since_dt ) ); // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- table name built from $wpdb->prefix, not user input; $since_dt is bound via prepare().

		$blocked = (int) $wpdb->get_var( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE created_at >= %s AND ( severity >= 30 OR event_type = 'waf.ban.refused' )", $table,
				$since_dt
			)
		);

		$top_ip_rows = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT ip, COUNT(*) AS cnt FROM %i WHERE created_at >= %s AND ip != '' GROUP BY ip ORDER BY cnt DESC LIMIT 10", $table,
				$since_dt
			),
			ARRAY_A
		);
		$top_ips = is_array( $top_ip_rows ) ? array_map(
			static fn( $r ) => array( 'ip' => $r['ip'], 'count' => (int) $r['cnt'] ),
			$top_ip_rows
		) : array();

		$top_uri_rows = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT request_uri, COUNT(*) AS cnt FROM %i WHERE created_at >= %s AND request_uri != '' GROUP BY request_uri ORDER BY cnt DESC LIMIT 500", $table,
				$since_dt
			),
			ARRAY_A
		);
		$top_uris = self::merge_top_uris( is_array( $top_uri_rows ) ? $top_uri_rows : array(), 10 );

		$type_rows = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT event_type, COUNT(*) AS cnt FROM %i WHERE created_at >= %s GROUP BY event_type ORDER BY cnt DESC LIMIT 20", $table,
				$since_dt
			),
			ARRAY_A
		);
		$event_types = is_array( $type_rows ) ? array_map(
			static fn( $r ) => array( 'type' => $r['event_type'], 'count' => (int) $r['cnt'] ),
			$type_rows
		) : array();

		// Minute-granularity timeline: counts per minute, last 60 minutes.
		$tl_rows = $wpdb->get_results( // phpcs:ignore PluginCheck.Security.DirectDB.UnescapedDBParameter, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- table name built from $wpdb->prefix, not user input.
			$wpdb->prepare(
				"SELECT DATE_FORMAT(created_at, '%%Y-%%m-%%dT%%H:%%i:00') AS bucket, COUNT(*) AS cnt"
				. " FROM %i"
				. ' WHERE created_at >= %s'
				. ' GROUP BY bucket'
				. ' ORDER BY bucket ASC', $table,
				$since_dt
			),
			ARRAY_A
		);
		$timeline = array();
		if ( is_array( $tl_rows ) ) {
			foreach ( $tl_rows as $r ) {
				$ts               = (int) strtotime( (string) $r['bucket'] );
				$timeline[ $ts ]  = (int) $r['cnt'];
			}
		}

		$elapsed_min = max( 1, ( time() - $since ) / 60 );

		return array(
			'total'         => $total,
			'blocked'       => $blocked,
			'bots'          => 0,
			'req_per_min'   => round( $total / $elapsed_min, 2 ),
			'top_ips'       => array_values( $top_ips ),
			'top_uris'      => array_values( $top_uris ),
			'event_types'   => array_values( $event_types ),
			'top_countries' => array(),
			'methods'       => array(),
			'timeline'      => $timeline,
		);
	}
}
