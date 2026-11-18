<?php
/**
 * Validation of the firewall's allowed-IP list when it is saved (KAN-159).
 *
 * An entry on that list skips the whole firewall (inspection, rate limits and bans), so a CIDR range is checked
 * strictly: a prefix wider than IPv4 /16 or IPv6 /32 (and `/0`) is refused, host bits are cleared
 * (`203.0.113.77/24` is stored as `203.0.113.0/24`), a single-address range (`/32`, `/128`) is stored as the plain
 * address, an IPv4-mapped IPv6 range is stored as the IPv4 range it covers, and at most {@see MAX_RANGES} ranges
 * are kept. The same floor is enforced again where the list is matched ({@see \LoyalSecurity\Support\Ip::in_whitelist()}),
 * so a hand-edited option cannot allow everybody. Plain entries (no slash) are left exactly as they were: the
 * Settings screen has always stored them as typed and the Setup Wizard checks them itself.
 *
 * Parsing is the Bot Rules one ({@see BotTrust::parse_range()}); only the messages are specific to this list.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * Save-time checks for allowed-IP ranges.
 */
final class WhitelistRanges {

	/** Most ranges the list keeps (the list is read on every request in Optimized Mode). */
	public const MAX_RANGES = 50;

	/**
	 * Check and normalise one entry that has a slash. An entry without one is returned as it came
	 * (`error` null): the caller validates plain addresses.
	 *
	 * @param string $entry One submitted entry.
	 * @return array{value:string,error:?string,message:string,is_range:bool}
	 */
	public static function check_entry( string $entry ): array {
		$entry = trim( $entry );
		if ( false === strpos( $entry, '/' ) ) {
			return array( 'value' => $entry, 'error' => null, 'message' => '', 'is_range' => false );
		}
		$res = BotTrust::parse_range( $entry );
		if ( null !== $res['error'] ) {
			return array( 'value' => '', 'error' => (string) $res['error'], 'message' => self::message( (string) $res['error'], $entry, $res ), 'is_range' => true );
		}
		// A range of exactly one address is that address.
		$cidr = (string) $res['cidr'];
		$full = $res['v6'] ? 128 : 32;
		if ( $res['bits'] === $full ) {
			$cidr = substr( $cidr, 0, (int) strrpos( $cidr, '/' ) );
		}
		$is_range = $res['bits'] !== $full;
		// A range in loopback / unspecified space (0.0.0.0/8, 127.0.0.0/8, ::/n) or one that overlaps the IPv4-mapped
		// block ::ffff:0:0/96 is never a set of visitors: refused (the first would match the 0.0.0.0 "unknown address"
		// fallback, the second is stored in a spelling no visitor is ever compared in).
		if ( $is_range && self::is_reserved_range( $cidr ) ) {
			return array(
				'value'    => '',
				'error'    => 'reserved_range',
				/* translators: %s: the range the owner typed. */
				'message'  => sprintf( __( 'The range "%s" lies in reserved address space (loopback, unspecified or IPv4-mapped), which holds no visitors. Enter the real addresses you connect from.', 'loyal-security' ), strlen( $entry ) > 60 ? substr( $entry, 0, 57 ) . '...' : $entry ),
				'is_range' => true,
			);
		}
		// A range that overlaps a proxy or CDN in front of the site (Cloudflare, a trusted proxy) would exempt every
		// visitor routed through it: the same refusal a single proxy address gets.
		if ( $is_range && BanStore::is_proxy_address( substr( $cidr, 0, (int) strrpos( $cidr, '/' ) ), $cidr ) ) {
			return array(
				'value'    => '',
				'error'    => 'proxy_range',
				/* translators: %s: the range the owner typed. */
				'message'  => sprintf( __( 'The range "%s" overlaps a proxy or CDN in front of your site (such as Cloudflare), so allowing it would let every visitor through. Use a range that holds only your own addresses.', 'loyal-security' ), strlen( $entry ) > 60 ? substr( $entry, 0, 57 ) . '...' : $entry ),
				'is_range' => true,
			);
		}
		return array( 'value' => $cidr, 'error' => null, 'message' => '', 'is_range' => $is_range );
	}

	/**
	 * Whether a normalised range lies in loopback / unspecified space or overlaps ::ffff:0:0/96.
	 *
	 * @param string $cidr Normalised range (`address/bits`, host bits cleared).
	 */
	private static function is_reserved_range( string $cidr ): bool {
		$slash = (int) strrpos( $cidr, '/' );
		$bin   = @inet_pton( substr( $cidr, 0, $slash ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- parsed already.
		$bits  = (int) substr( $cidr, $slash + 1 );
		if ( false === $bin ) {
			return false;
		}
		if ( 4 === strlen( $bin ) ) {
			$first = ord( $bin[0] );
			return 0 === $first || 127 === $first; // A prefix of /16 or longer is wholly inside the /8.
		}
		if ( str_repeat( "\0", 16 ) === $bin ) {
			return true; // ::/n holds :: and ::1.
		}
		// An IPv6 prefix shorter than /96 overlaps the mapped block when it equals that block's first bits.
		$mapped = str_repeat( "\0", 10 ) . "\xff\xff" . str_repeat( "\0", 4 );
		if ( $bits < 96 ) {
			for ( $i = 0; $i < 12; $i++ ) {
				$keep = max( 0, min( 8, $bits - $i * 8 ) );
				$mask = ( 0xff << ( 8 - $keep ) ) & 0xff;
				if ( ( ord( $bin[ $i ] ) & $mask ) !== ( ord( $mapped[ $i ] ) & $mask ) ) {
					return false;
				}
			}
			return true;
		}
		return false;
	}

	/**
	 * Check and normalise a submitted list. Returns the list to store, or every problem at once: `error` is the
	 * code of the first one and `message` has the words for all of them, so the owner fixes the list in one go.
	 *
	 * @param array<int|string,mixed> $submitted The submitted `ip_whitelist`.
	 * @return array{list:array<int,mixed>,error:?string,message:string}
	 */
	public static function check_list( array $submitted ): array {
		$out      = array();
		$ranges   = 0;
		$seen     = array();
		$errors   = array();
		$messages = array();
		foreach ( $submitted as $entry ) {
			if ( ! is_string( $entry ) ) {
				$out[] = $entry; // Not text: left for the generic setting handling, as before.
				continue;
			}
			$res = self::check_entry( $entry );
			if ( null !== $res['error'] ) {
				$errors[]   = $res['error'];
				$messages[] = $res['message'];
				continue;
			}
			if ( $res['is_range'] ) {
				if ( isset( $seen[ $res['value'] ] ) ) {
					continue; // The same range twice (another spelling): one entry.
				}
				$seen[ $res['value'] ] = true;
				++$ranges;
				if ( $ranges === self::MAX_RANGES + 1 ) { // Said once, however many ranges are over.
					$errors[] = 'too_many_ranges';
					/* translators: %d: the most IP ranges the allowed list can hold. */
					$messages[] = sprintf( __( 'Too many IP ranges. The allowed list can hold at most %d ranges; use fewer, narrower ones.', 'loyal-security' ), self::MAX_RANGES );
				}
			}
			$out[] = '' === $res['value'] ? $entry : $res['value'];
		}
		if ( $errors ) {
			$shown = array_slice( $messages, 0, 10 );
			if ( count( $messages ) > 10 ) {
				/* translators: %d: number of further refused entries that are not listed. */
				$shown[] = sprintf( __( 'And %d more entries were refused.', 'loyal-security' ), count( $messages ) - 10 );
			}
			return array( 'list' => array(), 'error' => $errors[0], 'message' => implode( ' ', $shown ) );
		}
		return array( 'list' => $out, 'error' => null, 'message' => '' );
	}

	/**
	 * The words for a refused entry.
	 *
	 * @param string                                                   $code  Error code of BotTrust::parse_range().
	 * @param string                                                   $input What was typed.
	 * @param array{cidr: string, error: ?string, bits: int, v6: bool} $res   The parse result.
	 */
	private static function message( string $code, string $input, array $res ): string {
		$input = strlen( $input ) > 60 ? substr( $input, 0, 57 ) . '...' : $input;
		switch ( $code ) {
			case 'bad_prefix':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" has an invalid prefix length. After the slash use a whole number, for example 203.0.113.0/24 or 2001:db8::/32.', 'loyal-security' ), $input );
			case 'prefix_too_long':
				/* translators: 1: the text the owner typed, 2: the largest prefix length for that kind of address. */
				return sprintf( __( '"%1$s": the prefix length is too large. It can be at most %2$d for this kind of address.', 'loyal-security' ), $input, $res['v6'] ? 128 : 32 );
			case 'zero_prefix':
			case 'too_wide':
			case 'wide_range':
				/* translators: 1: the text the owner typed, 2: the narrowest IPv4 prefix length allowed, 3: the narrowest IPv6 one. */
				return sprintf( __( '"%1$s" is too wide. Every address in an allowed range skips the firewall, so a range can be no wider than /%2$d for IPv4 or /%3$d for IPv6. Use the smallest range that covers your addresses.', 'loyal-security' ), $input, \LoyalSecurity\Support\Ip::WHITELIST_MIN_BITS_V4, \LoyalSecurity\Support\Ip::WHITELIST_MIN_BITS_V6 );
			default:
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" is not a valid IP address or range.', 'loyal-security' ), $input );
		}
	}
}
