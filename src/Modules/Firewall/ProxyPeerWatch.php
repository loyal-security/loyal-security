<?php
/**
 * Remembers the proxies that visitors' requests come through but that are not trusted (KAN-227).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Ip;

/**
 * The "visitor addresses are not being detected" notice used to look only at the admin's own
 * request. A proxy with several addresses (Azure App Service front ends, a load balancer with
 * several nodes) keeps the admin on one of them, so once that one was trusted the others were
 * never reported, while visitors coming through them all shared one address.
 *
 * This records, from every request WordPress handles, a direct peer that forwards a client
 * address in X-Forwarded-For / X-Real-IP without being trusted, when the peer is internal
 * (private, loopback, link-local or reserved: nobody on the internet can connect from one) or
 * sits in the same /24 (IPv4) or /48 (IPv6) as a proxy already in Trusted proxies. A public
 * address otherwise is never recorded: any visitor can send a forwarding header.
 *
 * Peers are stored exactly as REMOTE_ADDR spells them, because that is what the firewall compares
 * Trusted proxies against ({@see Ip::client_ip()}): an entry that would not match at run time
 * must not make the notice go quiet.
 *
 * Cost: nothing for a request without a forwarding header. Otherwise the trust check, and when
 * the peer matches, reads of two small autoloaded options (already in memory) and at most one
 * write per peer every WRITE_GAP seconds. Nothing is ever trusted automatically: the admin
 * decides in the notice ({@see \LoyalSecurity\Admin\Notices}), and a public address is never
 * offered for one-click trust.
 */
class ProxyPeerWatch {

	/** Option: peer => array{first:int,last:int,seen:int}. Autoloaded, capped at MAX_PEERS. */
	public const OPTION = 'loyalsec_proxy_peers';

	/** Seconds between two writes for the same peer. */
	public const WRITE_GAP = 600;

	/** A peer not seen for this long is forgotten. */
	public const KEEP = 7 * 86400;

	/** Most peers kept. */
	public const MAX_PEERS = 20;

	/** Option: peers the admin said are not their proxies. Autoloaded, read on matching requests. */
	public const DISMISS_OPTION = 'loyalsec_proxy_peers_dismissed';

	/** Link-local IPv4: Azure App Service front ends. Never reachable from the internet. */
	private const LINK_LOCAL_V4 = '169.254.0.0/16';

	/**
	 * Record the current request's peer when it is an untrusted proxy. Called on init in both
	 * modes (the Optimized-Mode prepend runs before WordPress, which still loads afterwards).
	 */
	public static function observe_request( IpResolver $resolver, \LoyalSecurity\Core\Settings $settings ): void {
		if ( ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() ) {
			return;
		}
		$headers = \LoyalSecurity\Support\RequestVars::ip_headers();
		if ( ! self::forwards( $headers ) ) {
			return; // The common case: nothing else is worked out.
		}
		$peer = self::untrusted_peer( $headers, $resolver->trust()[1], self::configured( $settings ) );
		if ( null === $peer ) {
			return;
		}
		$dismissed = get_option( self::DISMISS_OPTION, array() );
		if ( is_array( $dismissed ) && in_array( $peer, $dismissed, true ) ) {
			return;
		}
		$stored = get_option( self::OPTION, array() );
		$next   = self::record( is_array( $stored ) ? $stored : array(), $peer, time() );
		if ( null !== $next ) {
			update_option( self::OPTION, $next, true );
		}
	}

	/**
	 * The request's peer when it is an untrusted proxy worth reporting, else null.
	 *
	 * @param array<string, mixed> $headers    REMOTE_ADDR and the forwarding headers.
	 * @param string[]             $trusted    The ranges in effect ({@see IpResolver::trust()}).
	 * @param string[]             $configured The Trusted proxies list as stored (trusted or not).
	 */
	public static function untrusted_peer( array $headers, array $trusted, array $configured ): ?string {
		$peer = trim( (string) ( $headers['REMOTE_ADDR'] ?? '' ) );
		if ( ! Ip::is_valid( $peer ) || ! self::forwards( $headers ) ) {
			return null; // Own cron, loopback health checks, a direct visitor: not a proxy.
		}
		// The same test the firewall makes, on the same spelling.
		if ( Ip::in_ranges( $peer, $trusted ) || Ip::is_cloudflare( $peer ) ) {
			return null; // Trusted, or a Cloudflare edge (its own notice and switch).
		}
		if ( self::is_internal( $peer ) || self::near_configured( $peer, $configured ) ) {
			return $peer;
		}
		return null;
	}

	/**
	 * Whether the request carries a header in which a proxy forwards the client address.
	 *
	 * @param array<string, mixed> $headers Server variables.
	 */
	public static function forwards( array $headers ): bool {
		return ! empty( $headers['HTTP_X_FORWARDED_FOR'] ) || ! empty( $headers['HTTP_X_REAL_IP'] );
	}

	/**
	 * Internal (private, loopback, link-local, reserved), judged on the plain form so an
	 * IPv4-mapped IPv6 spelling of a private address counts too.
	 */
	public static function is_internal( string $peer ): bool {
		return Ip::is_internal( Ip::canonical( $peer ) );
	}

	/**
	 * Whether a public peer is most likely another node of a proxy in Trusted proxies: inside a
	 * range listed there, or in the /24 (IPv4) or /48 (IPv6) of an address listed there. A range
	 * is never widened.
	 *
	 * @param string[] $configured Trusted proxies as stored.
	 */
	public static function near_configured( string $peer, array $configured ): bool {
		$peer = Ip::canonical( $peer );
		$net  = self::network_of( $peer );
		if ( '' === $net ) {
			return false;
		}
		foreach ( $configured as $entry ) {
			$entry = Ip::canonical_cidr( (string) $entry );
			if ( false !== strpos( $entry, '/' ) ) {
				if ( self::valid_entry( $entry ) && Ip::cidr_match( $peer, $entry ) ) {
					return true;
				}
				continue;
			}
			if ( Ip::is_valid( $entry ) && Ip::cidr_match( $entry, $net ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The updated list after seeing $peer at $now, or null when nothing needs writing.
	 *
	 * @param array<string, mixed> $list Stored list.
	 * @return array<string, array{first:int,last:int,seen:int}>|null
	 */
	public static function record( array $list, string $peer, int $now ): ?array {
		$row = isset( $list[ $peer ] ) && is_array( $list[ $peer ] ) ? $list[ $peer ] : null;
		if ( null !== $row && (int) ( $row['last'] ?? 0 ) > $now - self::WRITE_GAP ) {
			return null;
		}
		$list          = self::prune( $list, $now );
		$list[ $peer ] = array(
			'first' => null !== $row ? (int) ( $row['first'] ?? $now ) : $now,
			'last'  => $now,
			'seen'  => null !== $row ? (int) ( $row['seen'] ?? 0 ) + 1 : 1,
		);
		if ( count( $list ) > self::MAX_PEERS ) {
			uasort(
				$list,
				static function ( $a, $b ) {
					return (int) $b['last'] <=> (int) $a['last'];
				}
			);
			$list = array_slice( $list, 0, self::MAX_PEERS, true );
		}
		return $list;
	}

	/**
	 * Drop rows older than KEEP and anything malformed.
	 *
	 * @param array<string, mixed> $list Stored list.
	 * @return array<string, array{first:int,last:int,seen:int}>
	 */
	public static function prune( array $list, int $now ): array {
		$out = array();
		foreach ( $list as $peer => $row ) {
			if ( is_string( $peer ) && Ip::is_valid( $peer ) && is_array( $row ) && (int) ( $row['last'] ?? 0 ) > $now - self::KEEP ) {
				$out[ $peer ] = array(
					'first' => (int) ( $row['first'] ?? 0 ),
					'last'  => (int) $row['last'],
					'seen'  => (int) ( $row['seen'] ?? 1 ),
				);
			}
		}
		return $out;
	}

	/**
	 * The peers to report now: recent, still untrusted, not dismissed. Newest first.
	 *
	 * @param string[] $trusted   Ranges in effect.
	 * @param string[] $dismissed Peers the admin dismissed.
	 * @return array<string, array{first:int,last:int,seen:int}>
	 */
	public static function pending( array $list, array $trusted, array $dismissed, int $now ): array {
		$out = array();
		foreach ( self::prune( $list, $now ) as $peer => $row ) {
			if ( ! Ip::in_ranges( $peer, $trusted ) && ! in_array( $peer, $dismissed, true ) ) {
				$out[ $peer ] = $row;
			}
		}
		uasort(
			$out,
			static function ( $a, $b ) {
				return $b['last'] <=> $a['last'];
			}
		);
		return $out;
	}

	/**
	 * What to add to Trusted proxies for these peers. A link-local IPv4 peer means Azure App
	 * Service-style front ends, which change: suggest 169.254.0.0/16. Two or more private IPv4
	 * peers in one /24 suggest that /24. Everything else (public, loopback, IPv6, a lone private
	 * address, an IPv4-mapped IPv6 spelling, which only matches as itself) is suggested as the
	 * address itself; a public range is never suggested.
	 *
	 * @param string[] $peers Peer addresses.
	 * @return string[]
	 */
	public static function suggest( array $peers ): array {
		$out    = array();
		$by_net = array();
		foreach ( $peers as $peer ) {
			if ( false === filter_var( $peer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
				// An Azure front end seen as an IPv4-mapped address: the same /16, in that spelling.
				$plain = Ip::canonical( $peer );
				$out[] = $plain !== $peer && Ip::cidr_match( $plain, self::LINK_LOCAL_V4 ) ? '::ffff:169.254.0.0/112' : $peer;
				continue;
			}
			if ( Ip::cidr_match( $peer, self::LINK_LOCAL_V4 ) ) {
				$out[] = self::LINK_LOCAL_V4;
				continue;
			}
			if ( false === filter_var( $peer, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE ) ) {
				$by_net[ self::network_of( $peer ) ][] = $peer;
				continue;
			}
			$out[] = $peer;
		}
		foreach ( $by_net as $net => $members ) {
			if ( count( $members ) >= 2 ) {
				$out[] = $net;
			} else {
				$out = array_merge( $out, $members );
			}
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * Trusted proxies with $add merged in, de-duplicated. Only valid addresses and ranges no wider
	 * than {@see valid_entry()} allows are kept, the stored ones included: the same click may turn
	 * "Trust proxy" on, and must not switch on a stale catch-all entry with it. Addresses are kept
	 * as spelled, because the firewall compares them with REMOTE_ADDR as it arrives.
	 *
	 * @param string[] $current Stored list.
	 * @param string[] $add     Entries to add.
	 * @return string[]
	 */
	public static function merged( array $current, array $add ): array {
		$out = array();
		foreach ( array_merge( $current, $add ) as $entry ) {
			$entry = trim( (string) $entry );
			if ( self::valid_entry( $entry ) && ! in_array( $entry, $out, true ) ) {
				$out[] = $entry;
			}
		}
		return $out;
	}

	/**
	 * Stored Trusted proxies entries that {@see merged()} would drop.
	 *
	 * @param string[] $current Stored list.
	 * @return string[]
	 */
	public static function rejected( array $current ): array {
		$out = array();
		foreach ( $current as $entry ) {
			$entry = trim( (string) $entry );
			if ( '' !== $entry && ! self::valid_entry( $entry ) ) {
				$out[] = $entry;
			}
		}
		return $out;
	}

	/**
	 * An address, or a range no wider than /8 (IPv4) or /16 (IPv6; Cloudflare publishes a /29).
	 */
	public static function valid_entry( string $entry ): bool {
		if ( false === strpos( $entry, '/' ) ) {
			return Ip::is_valid( $entry );
		}
		[ $base, $bits ] = explode( '/', $entry, 2 );
		if ( ! Ip::is_valid( $base ) || ! ctype_digit( $bits ) ) {
			return false;
		}
		$v4 = false !== filter_var( $base, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );
		return $v4 ? ( (int) $bits >= 8 && (int) $bits <= 32 ) : ( (int) $bits >= 16 && (int) $bits <= 128 );
	}

	/**
	 * The /24 (IPv4) or /48 (IPv6) holding an address, '' when invalid.
	 */
	private static function network_of( string $ip ): string {
		$bin = @inet_pton( Ip::canonical( $ip ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an invalid address has no network.
		if ( false === $bin ) {
			return '';
		}
		if ( 4 === strlen( $bin ) ) {
			return inet_ntop( substr( $bin, 0, 3 ) . "\0" ) . '/24';
		}
		return inet_ntop( substr( $bin, 0, 6 ) . str_repeat( "\0", 10 ) ) . '/48';
	}

	/**
	 * Trusted proxies as stored.
	 *
	 * @return string[]
	 */
	public static function configured( \LoyalSecurity\Core\Settings $settings ): array {
		return array_values( array_filter( array_map( 'trim', array_map( 'strval', (array) $settings->get( 'firewall', 'trusted_proxies', array() ) ) ) ) );
	}
}
