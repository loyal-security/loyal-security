<?php
/**
 * IP address utilities — parsing, CIDR matching, and proxy-aware client resolution.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Stateless helpers for working with IPv4/IPv6 addresses. No WordPress dependency,
 * so the WAF prepend layer can use it too.
 */
final class Ip {

	/**
	 * Headers that may carry the real client IP behind a reverse proxy / CDN.
	 * Only trusted when explicitly enabled, to prevent spoofing. Which one wins is decided in
	 * {@see client_ip()}, not by this order; the list is what gets read and logged.
	 */
	public const PROXY_HEADERS = array(
		'HTTP_CF_CONNECTING_IP', // Cloudflare.
		'HTTP_TRUE_CLIENT_IP',   // Akamai / Cloudflare Enterprise.
		'HTTP_X_REAL_IP',        // Nginx.
		'HTTP_X_FORWARDED_FOR',  // Generic (comma list, left-most = client).
	);

	/**
	 * Cloudflare's published edge ranges (https://www.cloudflare.com/ips/, checked 2026-10-10).
	 * Bundled rather than fetched so resolving an IP never makes a remote request. Only a
	 * request whose direct peer is inside these ranges has its CF-Connecting-IP believed.
	 */
	public const CLOUDFLARE_RANGES = array(
		'173.245.48.0/20',
		'103.21.244.0/22',
		'103.22.200.0/22',
		'103.31.4.0/22',
		'141.101.64.0/18',
		'108.162.192.0/18',
		'190.93.240.0/20',
		'188.114.96.0/20',
		'197.234.240.0/22',
		'198.41.128.0/17',
		'162.158.0.0/15',
		'104.16.0.0/13',
		'104.24.0.0/14',
		'172.64.0.0/13',
		'131.0.72.0/22',
		'2400:cb00::/32',
		'2606:4700::/32',
		'2803:f800::/32',
		'2405:b500::/32',
		'2405:8100::/32',
		'2a06:98c0::/29',
		'2c0f:f248::/32',
	);

	/**
	 * The proxy trust actually applied, from the firewall settings: the configured trusted
	 * proxies when "Trust proxy" is on, plus Cloudflare's ranges when "Trust Cloudflare" is on.
	 *
	 * @param bool     $trust_proxy      Firewall "trust_proxy" setting.
	 * @param string[] $trusted_proxies  Firewall "trusted_proxies" setting.
	 * @param bool     $trust_cloudflare Firewall "trust_cloudflare" setting.
	 * @return array{0: bool, 1: string[]} Arguments for {@see client_ip()}.
	 */
	public static function effective_trust( bool $trust_proxy, array $trusted_proxies, bool $trust_cloudflare ): array {
		$ranges = $trust_proxy ? array_values( array_filter( array_map( 'trim', array_map( 'strval', $trusted_proxies ) ) ) ) : array();
		if ( $trust_cloudflare ) {
			$ranges = array_values( array_unique( array_merge( $ranges, self::CLOUDFLARE_RANGES ) ) );
		}
		return array( ! empty( $ranges ), $ranges );
	}

	/**
	 * Whether an address belongs to Cloudflare's edge.
	 */
	public static function is_cloudflare( string $ip ): bool {
		return self::is_valid( $ip ) && self::in_ranges( $ip, self::CLOUDFLARE_RANGES );
	}

	/**
	 * Resolve the client IP from a $_SERVER-like array.
	 *
	 * @param array       $server          Server superglobal (or copy).
	 * @param bool        $trust_proxy     Whether to honour forwarded headers.
	 * @param string[]    $trusted_proxies CIDR list of proxies allowed to set headers.
	 * @return string Best-effort client IP, or '0.0.0.0' if none valid.
	 */
	public static function client_ip( array $server, bool $trust_proxy = false, array $trusted_proxies = array() ): string {
		$remote = isset( $server['REMOTE_ADDR'] ) ? trim( (string) $server['REMOTE_ADDR'] ) : '';

		// Forwarded headers are honoured ONLY when the direct peer (REMOTE_ADDR) is a configured
		// trusted proxy. An empty trusted_proxies list no longer means "trust everyone": doing so
		// let any client spoof X-Forwarded-For to rotate their apparent IP (evading bans and
		// rate-limits) or to pin a victim's IP (getting a legitimate visitor banned). With no
		// trusted ranges we fall through to REMOTE_ADDR — the only value an attacker cannot forge.
		// (Admin\Notices warns when trust_proxy is on but no ranges are set, so this fallback is
		// visible rather than a silent behaviour change.)
		if ( $trust_proxy && ! empty( $trusted_proxies ) && self::in_ranges( $remote, $trusted_proxies ) ) {
			$xff = isset( $server['HTTP_X_FORWARDED_FOR'] ) ? trim( (string) $server['HTTP_X_FORWARDED_FOR'] ) : '';
			[ $from_xff, $hop ] = '' !== $xff ? self::forwarded_for_walk( $xff, $remote, $trusted_proxies ) : array( '', $remote );

			// CF-Connecting-IP is written (overwritten) by Cloudflare itself, so it is believed only
			// when the request reached our trusted chain from a Cloudflare edge: the peer, or the
			// last trusted hop in X-Forwarded-For (Cloudflare -> local nginx -> PHP, where the peer
			// is 127.0.0.1 and the edge is listed in X-Forwarded-For). From any other proxy it is
			// just a header the client may have sent.
			if ( ! empty( $server['HTTP_CF_CONNECTING_IP'] ) && self::is_cloudflare( $hop ) ) {
				$candidate = self::forwarded_candidate( (string) $server['HTTP_CF_CONNECTING_IP'] );
				if ( self::is_valid( $candidate ) ) {
					return $candidate;
				}
			}

			// Generic proxies: X-Forwarded-For, read right to left, is the only header whose
			// proxy-written part can be told apart from what the client sent. Load balancers that
			// set only X-Forwarded-For (Azure, AWS ALB, GCP, DigitalOcean) pass a client's own
			// X-Real-IP / True-Client-IP straight through, so those count only without it.
			if ( '' !== $xff ) {
				return self::is_valid( $from_xff ) ? $from_xff : ( self::is_valid( $remote ) ? $remote : '0.0.0.0' );
			}
			foreach ( array( 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_REAL_IP' ) as $header ) {
				if ( empty( $server[ $header ] ) ) {
					continue;
				}
				$candidate = self::forwarded_candidate( (string) $server[ $header ] );
				if ( self::is_valid( $candidate ) ) {
					return $candidate;
				}
			}
		}

		return self::is_valid( $remote ) ? $remote : '0.0.0.0';
	}

	/**
	 * Walk an X-Forwarded-For chain; see {@see forwarded_for_client()}.
	 *
	 * @param string   $value           Raw X-Forwarded-For value.
	 * @param string   $peer            The direct peer (already known to be trusted).
	 * @param string[] $trusted_proxies Trusted proxy CIDRs / IPs.
	 * @return array{0: string, 1: string} The client ('' when none can be trusted) and the last
	 *                                     trusted hop the request passed through (the peer when
	 *                                     the chain has no trusted entries).
	 */
	private static function forwarded_for_walk( string $value, string $peer, array $trusted_proxies ): array {
		$hop = $peer;
		foreach ( array_reverse( explode( ',', $value ) ) as $entry ) {
			$ip = self::strip_port( $entry );
			if ( '' === $ip ) {
				continue; // Empty element from a stray comma.
			}
			if ( ! self::is_valid( $ip ) ) {
				return array( '', $hop );
			}
			if ( ! self::in_ranges( $ip, $trusted_proxies ) ) {
				return array( $ip, $hop );
			}
			$hop = $ip;
		}
		// Every entry is trusted: the left-most one is as far back as the chain goes.
		return array( $hop === $peer ? '' : $hop, $hop );
	}

	/**
	 * The client address in an X-Forwarded-For chain. Each proxy appends the address it received
	 * the request from, so only the right-hand end is written by proxies we trust; anything to the
	 * left may have been sent by the client itself. Walk right to left, skip entries inside the
	 * trusted ranges (the same test applied to the direct peer), and return the first one that is
	 * not trusted. If every entry is trusted, return the left-most valid one. An unreadable entry
	 * reached before that stops the walk: what lies to its left cannot be vouched for, so '' is
	 * returned and the caller falls back to the peer.
	 *
	 * @param string   $value           Raw X-Forwarded-For value.
	 * @param string[] $trusted_proxies Trusted proxy CIDRs / IPs.
	 * @return string The client address, or '' when none can be trusted.
	 */
	public static function forwarded_for_client( string $value, array $trusted_proxies ): string {
		return self::forwarded_for_walk( $value, '', $trusted_proxies )[0];
	}

	/**
	 * The address a single-value forwarded header names for the client: its left-most entry (comma lists),
	 * with any port removed by {@see strip_port()}. Not validated; the caller does that.
	 *
	 * @param string $value Raw header value.
	 */
	public static function forwarded_candidate( string $value ): string {
		if ( false !== strpos( $value, ',' ) ) {
			$parts = explode( ',', $value, 2 );
			$value = $parts[0];
		}
		return self::strip_port( $value );
	}

	/**
	 * Remove a port from an address as some proxies write it: `a.b.c.d:port` (Azure App Service
	 * does this in X-Forwarded-For), `[v6]:port`, and a bracketed `[v6]` without a port. A bare
	 * IPv6 address such as `2001:db8::1` is returned as it is: its last group is not a port.
	 * Anything else is returned trimmed and unchanged, to be rejected by {@see is_valid()}.
	 *
	 * @param string $value Address, possibly with a port.
	 */
	public static function strip_port( string $value ): string {
		$value = trim( $value );
		if ( 1 === preg_match( '/^\[([0-9a-fA-F:.]+)\](?::\d{1,5})?$/', $value, $m ) ) {
			return $m[1];
		}
		if ( 1 === preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d{1,5}$/', $value, $m ) ) {
			return $m[1];
		}
		return $value;
	}

	/**
	 * Whether an address is internal: loopback, private or reserved. Nobody on the internet can
	 * connect from one, so a request from it was relayed by something on the host's own network.
	 */
	public static function is_internal( string $ip ): bool {
		return self::is_valid( $ip ) && false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * Whether the resolved visitor address is really an unconfigured proxy: the request came from
	 * an internal address (a load balancer, a container's ingress, nginx in front of Apache) and
	 * carries a forwarding header, and that proxy is not in Trusted proxies, so every visitor
	 * shares its address. IP-keyed decisions (bans, rate limits, sign-in lockouts, the admin
	 * allowlist) must not be taken on it, or one visitor's limit applies to everyone.
	 *
	 * @param string               $resolved The address the firewall resolved for this request.
	 * @param array<string, mixed> $server   Server variables (REMOTE_ADDR and the forwarding headers).
	 */
	public static function behind_unknown_proxy( string $resolved, array $server ): bool {
		$remote = trim( (string) ( $server['REMOTE_ADDR'] ?? '' ) );
		if ( '' === $resolved || $resolved !== $remote || ! self::is_internal( $remote ) ) {
			return false;
		}
		return ! empty( $server['HTTP_X_FORWARDED_FOR'] ) || ! empty( $server['HTTP_X_REAL_IP'] );
	}

	/**
	 * Validate an IP address (v4 or v6).
	 */
	public static function is_valid( string $ip ): bool {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP );
	}

	/**
	 * One spelling per address, for storing and comparing: `2001:db8::1`, `2001:DB8:0:0:0:0:0:1`
	 * and `2001:0db8:0000:0000:0000:0000:0000:0001` are the same address, and a ban entered in one
	 * form must match a request seen in another. IPv6 comes back compressed and in lower case
	 * (inet_ntop()); IPv4 comes back as it was, only trimmed.
	 *
	 * An IPv4-mapped IPv6 address (`::ffff:1.2.3.4`) is canonicalised to the IPv4 address: on a
	 * dual-stack socket REMOTE_ADDR can arrive in either form for the same visitor, and a ban or
	 * allowlist entry for 1.2.3.4 has to hold both ways. Invalid input is returned trimmed and
	 * otherwise unchanged (never an exception), so callers keep validating with {@see is_valid()}.
	 * Used by the pre-WordPress prepend too, so it must stay free of WordPress functions.
	 *
	 * @param string $ip Address as typed or received.
	 */
	public static function canonical( string $ip ): string {
		$ip = trim( $ip );
		if ( ! self::is_valid( $ip ) ) {
			return $ip;
		}
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated above; a failure just keeps the input.
		if ( false === $bin ) {
			return $ip;
		}
		if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			$bin = substr( $bin, 12 );
		}
		$out = @inet_ntop( $bin ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- the packed form came from inet_pton().
		return false === $out ? $ip : strtolower( $out );
	}

	/**
	 * {@see canonical()} for a CIDR range: the address part canonicalised, the prefix kept. An
	 * IPv4-mapped range with a prefix of 96 or more becomes the IPv4 range it covers (so it
	 * matches the IPv4 form {@see canonical()} gives the request address); anything that is not a
	 * well-formed range is returned trimmed and unchanged. A plain address goes to canonical().
	 *
	 * @param string $cidr Range such as `2001:DB8::/32`.
	 */
	public static function canonical_cidr( string $cidr ): string {
		$cidr = trim( $cidr );
		if ( false === strpos( $cidr, '/' ) ) {
			return self::canonical( $cidr );
		}
		[ $base, $bits ] = explode( '/', $cidr, 2 );
		if ( ! self::is_valid( $base ) || ! ctype_digit( $bits ) ) {
			return $cidr;
		}
		$bits = (int) $bits;
		$bin  = @inet_pton( $base ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated above.
		if ( false === $bin || $bits > strlen( $bin ) * 8 ) {
			return $cidr;
		}
		$mapped = 16 === strlen( $bin ) && 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 );
		if ( $mapped && $bits < 96 ) {
			// Wider than the mapped block: keep it an IPv6 range, only re-spelled.
			$out = @inet_ntop( $bin ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			return false === $out ? $cidr : strtolower( $out ) . '/' . $bits;
		}
		return self::canonical( $base ) . '/' . ( $mapped ? $bits - 96 : $bits );
	}

	/**
	 * Test whether an IP falls within any of the given CIDR ranges or exact IPs.
	 *
	 * @param string   $ip     Candidate IP.
	 * @param string[] $ranges List of CIDR strings or plain IPs.
	 */
	public static function in_ranges( string $ip, array $ranges ): bool {
		foreach ( $ranges as $range ) {
			$range = trim( $range );
			if ( '' === $range ) {
				continue;
			}
			if ( false === strpos( $range, '/' ) ) {
				if ( $ip === $range ) {
					return true;
				}
				continue;
			}
			if ( self::cidr_match( $ip, $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Narrowest prefix an allowed-IP (firewall whitelist) range may have (KAN-159): IPv4 /16, IPv6 /32. An entry
	 * on that list skips the whole firewall, so the Settings screen and the Setup Wizard refuse anything wider when
	 * it is saved (class BotTrust's "wide" floor, kept equal); this is the same floor again at match time, so an
	 * option edited by hand can never make "allowed" mean "everybody". A prefix of 0 never matches.
	 */
	public const WHITELIST_MIN_BITS_V4 = 16;
	public const WHITELIST_MIN_BITS_V6 = 32;

	/**
	 * Whether an address is inside one of a list of CIDR ranges, with a floor on how wide a range may be: an
	 * entry that is malformed, has no prefix, or has a prefix shorter than the floor for its family is skipped
	 * (never matches). Any IPv6 spelling matches, an IPv4-mapped IPv6 address is looked up as the IPv4 address
	 * it carries, and a prefix that is not on a byte boundary (`/29`) is compared bit by bit. An invalid address
	 * matches nothing. No WordPress, no DNS, no data file: the same answer in Standard Mode and in the
	 * Optimized-Mode copy.
	 *
	 * @param string            $ip           Client address, any valid spelling.
	 * @param array<int,mixed>  $ranges       CIDR text (`203.0.113.0/24`, `2001:db8::/32`); other values are skipped.
	 * @param int               $min_bits_v4  Narrowest allowed IPv4 prefix length.
	 * @param int               $min_bits_v6  Narrowest allowed IPv6 prefix length.
	 */
	public static function in_range_list( string $ip, array $ranges, int $min_bits_v4, int $min_bits_v6 ): bool {
		if ( ! $ranges || false === filter_var( trim( $ip ), FILTER_VALIDATE_IP ) ) {
			return false;
		}
		$ip  = self::canonical( $ip );
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated above.
		if ( false === $bin ) {
			return false;
		}
		$is_v4 = 4 === strlen( $bin );
		foreach ( $ranges as $range ) {
			if ( ! is_string( $range ) ) {
				continue;
			}
			$range = trim( $range );
			$slash = strpos( $range, '/' );
			if ( false === $slash ) {
				continue;
			}
			$bits_text = substr( $range, $slash + 1 );
			if ( '' === $bits_text || ! ctype_digit( $bits_text ) ) {
				continue;
			}
			$cidr = self::canonical_cidr( $range );
			$base = substr( $cidr, 0, (int) strpos( $cidr . '/', '/' ) );
			$net  = @inet_pton( $base ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- malformed entries are skipped.
			if ( false === $net || ( 4 === strlen( $net ) ) !== $is_v4 ) {
				continue;
			}
			$bits = (int) substr( $cidr, (int) strpos( $cidr . '/', '/' ) + 1 );
			if ( $bits < ( $is_v4 ? $min_bits_v4 : $min_bits_v6 ) || $bits > 8 * strlen( $net ) ) {
				continue;
			}
			if ( self::cidr_match( $ip, $base . '/' . $bits ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a visitor's address is on the firewall's allowed-IP list (KAN-159): equal to an entry (any spelling of
	 * an IPv6 address; an IPv4-mapped IPv6 address is its IPv4 address) or inside an entry that is a CIDR range no
	 * wider than {@see WHITELIST_MIN_BITS_V4} / {@see WHITELIST_MIN_BITS_V6}. Entries that are not valid are skipped.
	 *
	 * @param string           $ip      Client address.
	 * @param array<int,mixed> $entries The list: plain addresses and ranges.
	 */
	public static function in_whitelist( string $ip, array $entries ): bool {
		$ip = self::canonical( $ip );
		if ( ! self::is_valid( $ip ) ) {
			return false;
		}
		$ranges = array();
		foreach ( $entries as $entry ) {
			if ( ! is_string( $entry ) ) {
				continue;
			}
			if ( false === strpos( $entry, '/' ) ) {
				if ( self::canonical( $entry ) === $ip ) {
					return true;
				}
				continue;
			}
			$ranges[] = $entry;
		}
		return $ranges && self::in_range_list( $ip, $ranges, self::WHITELIST_MIN_BITS_V4, self::WHITELIST_MIN_BITS_V6 );
	}

	/**
	 * Whether an allowed-IP entry is a well-formed CIDR range that is wider than the floor (so the matcher ignores
	 * it), including a `/0`. A plain address, a range within the floor and text that is not a range are all false.
	 *
	 * @param string $entry One stored entry.
	 */
	public static function whitelist_range_too_wide( string $entry ): bool {
		$entry = trim( $entry );
		$slash = strpos( $entry, '/' );
		if ( false === $slash ) {
			return false;
		}
		$base = substr( $entry, 0, $slash );
		$bits = substr( $entry, $slash + 1 );
		if ( ! self::is_valid( $base ) || '' === $bits || ! ctype_digit( $bits ) ) {
			return false;
		}
		$cidr = self::canonical_cidr( $entry );
		$bits = (int) substr( $cidr, (int) strpos( $cidr . '/', '/' ) + 1 );
		$v6   = false !== strpos( substr( $cidr, 0, (int) strpos( $cidr . '/', '/' ) ), ':' );
		if ( $bits > ( $v6 ? 128 : 32 ) ) {
			return false;
		}
		return $bits < ( $v6 ? self::WHITELIST_MIN_BITS_V6 : self::WHITELIST_MIN_BITS_V4 );
	}

	/**
	 * Build a lookup index from CIDR ranges and plain IPs: per address family, the ranges as
	 * sorted, merged [first, last] pairs of fixed-width hex, so {@see in_range_index()} can
	 * binary-search them. Checking an IP against thousands of ranges then takes a dozen string
	 * comparisons instead of one CIDR match per range on every request.
	 *
	 * @param string[] $ranges CIDR strings or plain IPs.
	 * @return array{v4: array<int, array{0: string, 1: string}>, v6: array<int, array{0: string, 1: string}>}
	 */
	public static function build_range_index( array $ranges ): array {
		$spans = array( 'v4' => array(), 'v6' => array() );
		foreach ( $ranges as $range ) {
			$span = self::range_span( trim( (string) $range ) );
			if ( null !== $span ) {
				$spans[ 4 === strlen( $span[0] ) ? 'v4' : 'v6' ][] = $span;
			}
		}
		$index = array( 'v4' => array(), 'v6' => array() );
		foreach ( $spans as $family => $list ) {
			usort( $list, static fn( $a, $b ) => strcmp( $a[0], $b[0] ) );
			$merged = array();
			foreach ( $list as $span ) {
				$last = count( $merged ) - 1;
				if ( $last >= 0 && strcmp( $span[0], $merged[ $last ][1] ) <= 0 ) {
					if ( strcmp( $span[1], $merged[ $last ][1] ) > 0 ) {
						$merged[ $last ][1] = $span[1];
					}
					continue;
				}
				$merged[] = $span;
			}
			foreach ( $merged as $span ) {
				$index[ $family ][] = array( bin2hex( $span[0] ), bin2hex( $span[1] ) );
			}
		}
		return $index;
	}

	/**
	 * Whether an IP falls inside an index from {@see build_range_index()}.
	 *
	 * @param string $ip    Candidate IP.
	 * @param array  $index The index.
	 */
	public static function in_range_index( string $ip, array $index ): bool {
		$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an invalid address is simply "not in range".
		if ( false === $bin ) {
			return false;
		}
		$list = 4 === strlen( $bin ) ? ( $index['v4'] ?? array() ) : ( $index['v6'] ?? array() );
		$hex  = bin2hex( $bin );
		$lo   = 0;
		$hi   = count( $list ) - 1;
		while ( $lo <= $hi ) {
			$mid = ( $lo + $hi ) >> 1;
			if ( strcmp( $hex, (string) $list[ $mid ][0] ) < 0 ) {
				$hi = $mid - 1;
			} elseif ( strcmp( $hex, (string) $list[ $mid ][1] ) > 0 ) {
				$lo = $mid + 1;
			} else {
				return true;
			}
		}
		return false;
	}

	/**
	 * First and last address (binary) of a CIDR range or plain IP, or null if invalid.
	 *
	 * @return array{0: string, 1: string}|null
	 */
	private static function range_span( string $range ): ?array {
		if ( '' === $range ) {
			return null;
		}
		$parts = explode( '/', $range, 2 );
		$bin   = @inet_pton( $parts[0] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- invalid entries are skipped.
		if ( false === $bin ) {
			return null;
		}
		$width = strlen( $bin ) * 8;
		$bits  = isset( $parts[1] ) ? (int) $parts[1] : $width;
		if ( $bits < 0 || $bits > $width || ( isset( $parts[1] ) && ! ctype_digit( $parts[1] ) ) ) {
			return null;
		}
		$first = '';
		$last  = '';
		for ( $i = 0, $n = strlen( $bin ); $i < $n; $i++ ) {
			$keep   = max( 0, min( 8, $bits - $i * 8 ) );
			$mask   = ( 0xff << ( 8 - $keep ) ) & 0xff;
			$byte   = ord( $bin[ $i ] );
			$first .= chr( $byte & $mask );
			$last  .= chr( ( $byte & $mask ) | ( ~$mask & 0xff ) );
		}
		return array( $first, $last );
	}

	/**
	 * Match an IP against a single CIDR block (handles v4 and v6).
	 */
	public static function cidr_match( string $ip, string $cidr ): bool {
		[ $subnet, $bits ] = array_pad( explode( '/', $cidr, 2 ), 2, null );

		if ( null === $bits ) {
			return $ip === $subnet;
		}

		$ip_bin     = @inet_pton( $ip );
		$subnet_bin = @inet_pton( $subnet );
		if ( false === $ip_bin || false === $subnet_bin || strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			return false;
		}

		$bits      = (int) $bits;
		$whole     = intdiv( $bits, 8 );
		$remainder = $bits % 8;

		if ( $whole > 0 && 0 !== substr_compare( $ip_bin, $subnet_bin, 0, $whole ) ) {
			return false;
		}

		if ( $remainder > 0 ) {
			$mask     = chr( 0xff << ( 8 - $remainder ) & 0xff );
			$ip_byte  = ord( $ip_bin[ $whole ] ) & ord( $mask );
			$net_byte = ord( $subnet_bin[ $whole ] ) & ord( $mask );
			if ( $ip_byte !== $net_byte ) {
				return false;
			}
		}

		return true;
	}
}
