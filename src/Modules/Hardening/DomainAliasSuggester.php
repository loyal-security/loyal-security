<?php
/**
 * Suggests a domain alias when ordinary visits keep arriving under another address of the site.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;

/**
 * A site that answers on several domains (one language per domain, an old domain, a mapped
 * domain) gets every visit under the other domains logged as a forged Host header. Domain aliases
 * stop that, but the owner has to know to add them. This reads the "forged Host" events of the last
 * week and, for a host that looks like real visitors, offers to add it. It never adds anything by
 * itself: the dashboard shows the suggestion and the owner confirms.
 *
 * What real visitors look like: many visits that reached several different pages. A probe sends the
 * same few paths over and over, so a host needs at least MIN_VISITS visits across at least MIN_PATHS
 * distinct paths. Both limits can be changed with a filter.
 *
 * Cost: one query over the newest ROW_CAP rows of one event type (the event_type index and the
 * primary key order), at most once an hour; the result is kept in a transient. What is hidden for
 * this person (hosts that are the site's own, aliases already added, hosts they dismissed) is
 * applied when it is read, so the cached figures never go stale for a dismissal or an added alias.
 */
class DomainAliasSuggester {

	/** A host needs at least this many visits in the window. */
	public const MIN_VISITS = 20;

	/** ... spread over at least this many different paths. */
	public const MIN_PATHS = 5;

	/** The window, in days. */
	public const WINDOW_DAYS = 7;

	/** At most this many of the newest events are read. */
	public const ROW_CAP = 3000;

	/** At most this many hosts are named in the notice; the rest are counted. */
	public const MAX_SHOWN = 3;

	/** Seconds the result is kept before the events are read again. */
	public const CACHE_SECONDS = HOUR_IN_SECONDS;

	/** Transient holding the qualifying hosts. */
	public const TRANSIENT = 'loyalsec_alias_candidates';

	/** User meta: hosts this person dismissed. */
	public const DISMISS_META = 'loyalsec_alias_suggest_dismissed';

	/** At most this many dismissed hosts are remembered per person. */
	private const DISMISS_MAX = 100;

	/** The action name of the dismiss request (admin-ajax). */
	public const AJAX_ACTION = 'loyalsec_dismiss_alias_suggestion';

	/**
	 * Hosts with enough visits over enough different pages, most visits first. Cached; does not
	 * know about aliases or dismissals (see {@see for_user()}).
	 *
	 * @return array<int, array{host: string, visits: int, paths: int}>
	 */
	public static function candidates(): array {
		$cached = get_transient( self::TRANSIENT );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		// One request rebuilds; the others show nothing this time rather than all running the same read.
		if ( ! \LoyalSecurity\Core\RebuildLock::acquire( 'alias_suggest' ) ) {
			return array();
		}
		try {
			$list = self::scan();
			set_transient( self::TRANSIENT, $list, self::CACHE_SECONDS );
		} finally {
			\LoyalSecurity\Core\RebuildLock::release( 'alias_suggest' );
		}
		return $list;
	}

	/**
	 * Read the newest "forged Host" events and group them by request host.
	 *
	 * @return array<int, array{host: string, visits: int, paths: int}>
	 */
	public static function scan(): array {
		global $wpdb;

		/**
		 * Filters how many visits under one foreign host make the dashboard suggest a domain alias.
		 *
		 * @since 1.6.2
		 *
		 * @param int $visits Visits in the last 7 days (default 20).
		 */
		$min_visits = max( 1, (int) apply_filters( 'loyalsec_alias_suggest_min_visits', self::MIN_VISITS ) );
		/**
		 * Filters how many different paths those visits must have reached.
		 *
		 * @since 1.6.2
		 *
		 * @param int $paths Distinct paths (default 5).
		 */
		$min_paths = max( 1, (int) apply_filters( 'loyalsec_alias_suggest_min_paths', self::MIN_PATHS ) );
		/**
		 * Filters how many of the newest events are read (the cap on the cost of the check).
		 *
		 * @since 1.6.2
		 *
		 * @param int $rows Rows (default 3000).
		 */
		$cap = max( 100, min( 20000, (int) apply_filters( 'loyalsec_alias_suggest_row_cap', self::ROW_CAP ) ) );

		$since = gmdate( 'Y-m-d H:i:s', time() - self::WINDOW_DAYS * DAY_IN_SECONDS );
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table; capped read cached for an hour by the caller.
			$wpdb->prepare(
				'SELECT context FROM %i WHERE event_type = %s AND created_at >= %s ORDER BY id DESC LIMIT %d',
				Logger::table(),
				EventCatalog::HOST_INJECTION,
				$since,
				$cap
			),
			ARRAY_A
		);

		return self::aggregate( is_array( $rows ) ? $rows : array(), $min_visits, $min_paths );
	}

	/**
	 * Group event rows by host and keep the hosts that meet both limits. Pure: no database, no clock.
	 *
	 * @param array<int, array{context?: string}> $rows       Event rows (the JSON context of each).
	 * @param int                                 $min_visits Visits needed.
	 * @param int                                 $min_paths  Distinct paths needed.
	 * @return array<int, array{host: string, visits: int, paths: int}>
	 */
	public static function aggregate( array $rows, int $min_visits, int $min_paths ): array {
		$hosts = array();
		foreach ( $rows as $row ) {
			$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
			if ( ! is_array( $ctx ) || empty( $ctx['request_host'] ) || ! is_string( $ctx['request_host'] ) ) {
				continue;
			}
			$host = self::clean_host( $ctx['request_host'] );
			if ( '' === $host ) {
				continue;
			}
			$path = strtolower( (string) strtok( is_string( $ctx['uri'] ?? null ) ? $ctx['uri'] : '', '?' ) );
			if ( ! isset( $hosts[ $host ] ) ) {
				$hosts[ $host ] = array( 'visits' => 0, 'paths' => array() );
			}
			++$hosts[ $host ]['visits'];
			if ( count( $hosts[ $host ]['paths'] ) < 1000 ) {
				$hosts[ $host ]['paths'][ substr( $path, 0, 200 ) ] = true;
			}
		}
		$out = array();
		foreach ( $hosts as $host => $h ) {
			if ( $h['visits'] >= $min_visits && count( $h['paths'] ) >= $min_paths ) {
				$out[] = array( 'host' => (string) $host, 'visits' => $h['visits'], 'paths' => count( $h['paths'] ) );
			}
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return $b['visits'] <=> $a['visits'];
			}
		);
		return array_slice( $out, 0, 20 );
	}

	/**
	 * A request host as a domain name that could be stored as an alias, or '' when it could not: lower
	 * case, port and trailing dot dropped, a plain dotted name with a letter ending (no address, no
	 * odd characters). Whatever a client sends in the Host header, only such a name is ever offered.
	 *
	 * @param string $raw Host as logged.
	 */
	public static function clean_host( string $raw ): string {
		$host = strtolower( trim( $raw ) );
		$host = (string) preg_replace( '/:\d+$/', '', $host );
		$host = rtrim( $host, '.' );
		if ( '' === $host || strlen( $host ) > 253 || false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$res = HostHeaderGuard::normalise_aliases( array( $host ) );
		if ( null !== $res['error'] || array( $host ) !== $res['list'] || 0 === strpos( $host, '*.' ) ) {
			return '';
		}
		return $host;
	}

	/**
	 * What to show this person, or null when there is nothing to suggest.
	 *
	 * @param int      $user_id   The person.
	 * @param string[] $own_hosts The site's home and site hosts.
	 * @param string[] $aliases   Domain aliases already saved.
	 * @param string[] $dismissed Hosts this person dismissed (null reads their user meta).
	 * @return array{hosts: array<int, array{host: string, visits: int}>, more: int, visits: int, days: int}|null
	 */
	public static function for_user( int $user_id, array $own_hosts, array $aliases, ?array $dismissed = null ): ?array {
		if ( null === $dismissed ) {
			$dismissed = self::dismissed( $user_id );
		}
		$aliases = HostHeaderGuard::normalise_aliases( $aliases )['list'];
		$list    = array();
		foreach ( self::candidates() as $c ) {
			if ( in_array( $c['host'], $dismissed, true ) || null !== HostHeaderGuard::match_own( $c['host'], $own_hosts, $aliases ) ) {
				continue;
			}
			$list[] = $c;
		}
		if ( ! $list ) {
			return null;
		}
		$visits = 0;
		foreach ( $list as $c ) {
			$visits += $c['visits'];
		}
		$shown = array();
		foreach ( array_slice( $list, 0, self::MAX_SHOWN ) as $c ) {
			$shown[] = array( 'host' => $c['host'], 'visits' => $c['visits'] );
		}
		return array(
			'hosts'  => $shown,
			'more'   => max( 0, count( $list ) - self::MAX_SHOWN ),
			'visits' => $visits,
			'days'   => self::WINDOW_DAYS,
		);
	}

	/**
	 * Hosts this person has dismissed.
	 *
	 * @param int $user_id The person.
	 * @return string[]
	 */
	public static function dismissed( int $user_id ): array {
		$list = get_user_meta( $user_id, self::DISMISS_META, true );
		return is_array( $list ) ? array_values( array_filter( array_map( 'strval', $list ) ) ) : array();
	}

	/**
	 * Remember that this person dismissed these hosts (a new host shows again).
	 *
	 * @param int      $user_id The person.
	 * @param string[] $hosts   Hosts as shown.
	 */
	public static function dismiss( int $user_id, array $hosts ): void {
		$keep = self::dismissed( $user_id );
		foreach ( $hosts as $host ) {
			$host = self::clean_host( (string) $host );
			if ( '' !== $host ) {
				$keep[] = $host;
			}
		}
		update_user_meta( $user_id, self::DISMISS_META, array_slice( array_values( array_unique( $keep ) ), -self::DISMISS_MAX ) );
	}

	/**
	 * The admin-ajax handler behind the Dismiss button.
	 */
	public static function ajax_dismiss(): void {
		check_ajax_referer( self::AJAX_ACTION, '_wpnonce' );
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			wp_send_json_error( array( 'message' => 'forbidden' ), 403 );
		}
		$raw = isset( $_POST['hosts'] ) ? sanitize_text_field( wp_unslash( (string) $_POST['hosts'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- verified by check_ajax_referer() above.
		self::dismiss( get_current_user_id(), array_slice( explode( ',', $raw ), 0, 20 ) );
		wp_send_json_success();
	}

	/**
	 * The suggestion for the signed-in person, with what the dashboard needs to act on it, or null.
	 * Never throws: a failure here must not stop a dashboard page from loading.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function for_dashboard(): ?array {
		try {
			$own = array(
				strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ),
				strtolower( (string) wp_parse_url( (string) get_option( 'siteurl' ), PHP_URL_HOST ) ),
			);
			$aliases = (array) \LoyalSecurity\Plugin::instance()->container()->make( 'settings' )->get( 'hardening', 'domain_aliases', array() );
			$data    = self::for_user( get_current_user_id(), $own, $aliases );
			if ( null === $data ) {
				return null;
			}
			$data['ajax_url'] = admin_url( 'admin-ajax.php' );
			$data['action']   = self::AJAX_ACTION;
			$data['nonce']    = wp_create_nonce( self::AJAX_ACTION );
			return $data;
		} catch ( \Throwable $e ) {
			return null;
		}
	}
}
