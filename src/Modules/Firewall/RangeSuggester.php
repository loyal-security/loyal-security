<?php
/**
 * Suggests banning a network range when one bot campaign keeps coming from many addresses of it.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Core\RebuildLock;
use LoyalSecurity\Modules\Audit\Logger;
use LoyalSecurity\Support\Ip;
use LoyalSecurity\Waf\BotSignatures;
use LoyalSecurity\Waf\FileStore;
use LoyalSecurity\Waf\Impact;

/**
 * A bot that walks the shop filters often rotates through the addresses of one network. Banning one address or one range by hand
 * does not help while its neighbours keep coming. This reads the "Too many filters" and campaign-limit refusals of the last day
 * and, where many different addresses of one range were refused, SUGGESTS a range ban to the owner. It bans nothing by itself:
 * the Firewall screen shows the range with what it would affect, and the owner confirms with the ordinary Add ban request.
 *
 * Candidate ranges: an IPv4 /24 with at least MIN_ADDRESSES refused addresses, or the whole /16 when it holds at least
 * MIN_ADDRESSES_16; an IPv6 /48 (never narrower) with at least MIN_ADDRESSES refused addresses.
 *
 * Left out, never suggested: a range that is already banned (an address already banned or inside a banned range is not counted
 * either), that overlaps the allowed list or an admin's allowed address, a proxy or CDN range, a published crawler range, or one
 * the person looking at the screen is on.
 *
 * Impact, so the owner can judge: distinct addresses, refused requests, successful sign-ins from the range in the last 7 days,
 * whether a signed-in visitor or a paying customer was seen behind one of its addresses, and whether one of its addresses passed
 * the reverse-DNS check of a good bot. When any of the last three is true the item carries a warning and NO ban button.
 *
 * Cost: two capped reads of the audit table (event_type and created_at indexes), one of the bans table, kept in a transient for
 * ten minutes. Exclusions that depend on who is looking are applied when it is read.
 */
class RangeSuggester {

	/** Refused addresses needed in one /24 (IPv4) or /48 (IPv6). */
	public const MIN_ADDRESSES = 20;

	/** Refused addresses needed in one /16 for the whole /16 to be suggested instead of its /24s. */
	public const MIN_ADDRESSES_16 = 100;

	/** The refusals counted: the last this many hours. */
	public const WINDOW_HOURS = 24;

	/** Sign-ins and customers are looked for over this many days. */
	public const IMPACT_DAYS = 7;

	/** At most this many of the newest refusals are read. */
	public const ROW_CAP = 5000;

	/** At most this many distinct addresses are considered. */
	public const ADDRESS_CAP = 2000;

	/** Sign-in rows read for one range: more distinct addresses than this and the range is not proven clean. */
	public const LOGIN_ROW_CAP = 2000;

	/** At most this many ranges are shown. */
	public const MAX_SHOWN = 5;

	/** Addresses of one range that are checked for a signed-in visitor, a customer or a good bot. */
	public const CHECK_PER_RANGE = 25;

	/** Seconds the result is kept. */
	public const CACHE_SECONDS = 600;

	/** Transient holding the candidates. */
	public const TRANSIENT = 'loyalsec_range_suggestions';

	/** The ban's reason, as the owner will see it in the ban list. */
	public const BAN_REASON = 'bot abusing filters';

	/** The ban lasts this many seconds unless the owner picks another length. */
	public const DEFAULT_TTL = 7 * DAY_IN_SECONDS;

	/**
	 * The ranges to suggest to the person on the Firewall screen.
	 *
	 * @param string $current_ip The address of the person looking ('' when unknown): a range holding it is never offered.
	 * @return array<int, array<string, mixed>>
	 */
	public static function for_user( string $current_ip = '' ): array {
		$list = self::candidates();
		$me   = Ip::canonical( $current_ip );
		$out  = array();
		foreach ( $list as $item ) {
			if ( '' !== $me && Ip::is_valid( $me ) && Ip::cidr_match( $me, (string) $item['range'] ) ) {
				continue;
			}
			$out[] = $item;
		}
		return $out;
	}

	/**
	 * Cached candidates.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function candidates(): array {
		$cached = get_transient( self::TRANSIENT );
		if ( is_array( $cached ) ) {
			return $cached;
		}
		// One request rebuilds; the others show nothing this time rather than all running the same reads.
		if ( ! RebuildLock::acquire( 'range_suggest' ) ) {
			return array();
		}
		try {
			$list = self::scan();
			set_transient( self::TRANSIENT, $list, self::CACHE_SECONDS );
		} finally {
			RebuildLock::release( 'range_suggest' );
		}
		return $list;
	}

	/**
	 * Read the refusals and the facts around them, then judge.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function scan(): array {
		global $wpdb;

		/**
		 * Filters how many refused addresses in one /24 (or IPv6 /48) make the Firewall screen suggest banning the range.
		 *
		 * @since 1.6.2
		 *
		 * @param int $addresses Distinct addresses in the last 24 hours (default 20).
		 */
		$min = max( 2, (int) apply_filters( 'loyalsec_range_suggest_min_addresses', self::MIN_ADDRESSES ) );
		/**
		 * Filters how many refused addresses in one /16 make the screen suggest the whole /16.
		 *
		 * @since 1.6.2
		 *
		 * @param int $addresses Distinct addresses in the last 24 hours (default 100).
		 */
		$min16 = max( $min, (int) apply_filters( 'loyalsec_range_suggest_min_addresses_16', self::MIN_ADDRESSES_16 ) );
		/**
		 * Filters how many of the newest refusals are read (the cap on the cost of the check).
		 *
		 * @since 1.6.2
		 *
		 * @param int $rows Rows (default 5000).
		 */
		$cap = max( 100, min( 20000, (int) apply_filters( 'loyalsec_range_suggest_row_cap', self::ROW_CAP ) ) );

		$since = gmdate( 'Y-m-d H:i:s', time() - self::WINDOW_HOURS * HOUR_IN_SECONDS );
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table; capped read cached for ten minutes by the caller.
			$wpdb->prepare(
				'SELECT ip, context FROM %i WHERE event_type IN ( %s, %s ) AND created_at >= %s ORDER BY id DESC LIMIT %d',
				Logger::table(),
				EventCatalog::WAF_FILTER_CAP,
				EventCatalog::WAF_CAMPAIGN_LIMIT,
				$since,
				$cap
			),
			ARRAY_A
		);
		$rows = is_array( $rows ) ? $rows : array();
		if ( ! $rows ) {
			return array();
		}

		return self::build( $rows, self::environment(), $min, $min16 );
	}

	/**
	 * Judge refusals against what the site knows. Pure given its inputs: no database, no clock.
	 *
	 * $env keys (each a plain value or a callable):
	 *  - banned( string[] $ips ): string[]       those of the addresses that are banned (directly or inside a banned range);
	 *  - whitelist: string[]                     allowed addresses and ranges (manual and admin);
	 *  - proxy( string $cidr ): bool             the range overlaps a proxy or CDN;
	 *  - crawler( string $ip ): bool             the address is inside a published (or the owner's trusted) crawler range;
	 *  - verified_bot( string $ip ): bool        the address passed a good bot's reverse-DNS check;
	 *  - logins: array<string,int>|callable( string $cidr ): ?int
 *                                            successful sign-ins in the last 7 days, by address or for one range
 *                                            (null = could not be checked: the range then gets no ban button);
	 *  - customer( string $ip ): bool            a signed-in visitor or a paying customer was seen behind the address.
	 *
	 * @param array<int, array{ip?: string, context?: string}> $rows  Refusal events.
	 * @param array<string, mixed>                             $env   What the site knows.
	 * @param int                                              $min   Addresses needed in a /24 or /48.
	 * @param int                                              $min16 Addresses needed in a /16.
	 * @return array<int, array<string, mixed>>
	 */
	public static function build( array $rows, array $env, int $min = self::MIN_ADDRESSES, int $min16 = self::MIN_ADDRESSES_16 ): array {
		$refused = self::refusals( $rows );
		if ( ! $refused ) {
			return array();
		}
		if ( count( $refused ) > self::ADDRESS_CAP ) {
			arsort( $refused );
			$refused = array_slice( $refused, 0, self::ADDRESS_CAP, true );
		}

		// An address that is already banned, or sits in a banned range, is not part of the problem any more.
		if ( isset( $env['banned'] ) && is_callable( $env['banned'] ) ) {
			foreach ( (array) call_user_func( $env['banned'], array_map( 'strval', array_keys( $refused ) ) ) as $ip ) {
				unset( $refused[ (string) $ip ] );
			}
		}
		if ( ! $refused ) {
			return array();
		}

		// Biggest first, and the work below (crawler ranges, sign-ins, customers, bots) stops as soon as MAX_SHOWN ranges are accepted.
		$groups = self::group( $refused, $min, $min16 );
		usort(
			$groups,
			static fn( $a, $b ) => array( count( $b['members'] ), array_sum( $b['members'] ) ) <=> array( count( $a['members'] ), array_sum( $a['members'] ) )
		);
		$whitelist = array_values( array_filter( array_map( 'strval', (array) ( $env['whitelist'] ?? array() ) ) ) );
		$logins    = $env['logins'] ?? array();
		$out       = array();
		foreach ( $groups as $g ) {
			if ( count( $out ) >= self::MAX_SHOWN ) {
				break;
			}
			$cidr = $g['range'];
			if ( isset( $env['proxy'] ) && is_callable( $env['proxy'] ) && call_user_func( $env['proxy'], $cidr ) ) {
				continue;
			}
			if ( self::overlaps( $cidr, $whitelist ) ) {
				continue;
			}
			$samples = $g['members'];
			arsort( $samples );
			$check = array_slice( array_keys( $samples ), 0, self::CHECK_PER_RANGE );
			if ( isset( $env['crawler'] ) && is_callable( $env['crawler'] ) ) {
				$hit = (bool) call_user_func( $env['crawler'], explode( '/', $cidr, 2 )[0] );
				foreach ( $check as $ip ) {
					if ( $hit ) {
						break;
					}
					$hit = (bool) call_user_func( $env['crawler'], (string) $ip );
				}
				if ( $hit ) {
					continue;
				}
			}

			// Sign-ins: by address from a list, or asked for this one range (null = could not be checked).
			$sign_ins = 0;
			$checked  = true;
			if ( is_callable( $logins ) ) {
				$n        = call_user_func( $logins, $cidr );
				$checked  = null !== $n;
				$sign_ins = (int) $n;
			} else {
				foreach ( (array) $logins as $ip => $n ) {
					if ( Ip::is_valid( (string) $ip ) && Ip::cidr_match( Ip::canonical( (string) $ip ), $cidr ) ) {
						$sign_ins += (int) $n;
					}
				}
			}
			$customer = false;
			$bot      = false;
			foreach ( $check as $ip ) {
				if ( ! $customer && isset( $env['customer'] ) && is_callable( $env['customer'] ) ) {
					$customer = (bool) call_user_func( $env['customer'], (string) $ip );
				}
				if ( ! $bot && isset( $env['verified_bot'] ) && is_callable( $env['verified_bot'] ) ) {
					$bot = (bool) call_user_func( $env['verified_bot'], (string) $ip );
				}
				if ( $customer && $bot ) {
					break;
				}
			}
			$warnings = array();
			if ( $sign_ins > 0 ) {
				$warnings[] = 'signin';
			}
			if ( $customer ) {
				$warnings[] = 'customer';
			}
			if ( $bot ) {
				$warnings[] = 'bot';
			}
			if ( ! $checked ) {
				$warnings[] = 'unchecked'; // Not proven clean: no ban button.
			}

			$out[] = array(
				'range'     => $cidr,
				'bits'      => $g['bits'],
				'addresses' => count( $g['members'] ),
				'refused'   => array_sum( $g['members'] ),
				'samples'   => array_slice( array_map( 'strval', array_keys( $samples ) ), 0, 3 ),
				'sign_ins'  => $sign_ins,
				'checked'   => $checked,
				'customer'  => $customer,
				'bot'       => $bot,
				'warnings'  => $warnings,
				'can_ban'   => ! $warnings,
				// A /16 holds up to 65,536 addresses: a day first, the owner can pick longer.
				'ttl'       => $g['bits'] <= 16 ? DAY_IN_SECONDS : self::DEFAULT_TTL,
			);
		}
		usort(
			$out,
			static fn( $a, $b ) => array( $b['addresses'], $b['refused'] ) <=> array( $a['addresses'], $a['refused'] )
		);
		return array_slice( $out, 0, self::MAX_SHOWN );
	}

	/**
	 * Refused addresses with how many requests each had refused. Only real, public addresses count: markup, names, private and
	 * reserved addresses are dropped. A row of the firewall's "suppressed N similar events" kind stands for N refusals;
	 * detection-only rows (nothing was refused) are not counted.
	 *
	 * @param array<int, array{ip?: string, context?: string}> $rows Rows.
	 * @return array<string, int> Address => refused requests.
	 */
	public static function refusals( array $rows ): array {
		$out = array();
		foreach ( $rows as $row ) {
			$ip = Ip::canonical( trim( (string) ( $row['ip'] ?? '' ) ) );
			if ( ! self::is_public( $ip ) ) {
				continue;
			}
			$ctx = json_decode( (string) ( $row['context'] ?? '' ), true );
			$ctx = is_array( $ctx ) ? $ctx : array();
			if ( ! empty( $ctx['audit_only'] ) ) {
				continue;
			}
			$weight = ! empty( $ctx['throttle_summary'] ) ? max( 0, min( 1000000, (int) ( $ctx['suppressed'] ?? 0 ) ) ) : 1;
			if ( $weight < 1 ) {
				continue;
			}
			$out[ $ip ] = ( $out[ $ip ] ?? 0 ) + $weight;
		}
		return $out;
	}

	/** Ranges that are never a bot's own network: shared (carrier-grade NAT), documentation, benchmarking and multicast. */
	private const NOT_PUBLIC = array(
		'100.64.0.0/10',
		'192.0.0.0/24',
		'192.0.2.0/24',
		'198.18.0.0/15',
		'198.51.100.0/24',
		'203.0.113.0/24',
		'224.0.0.0/4',
		'2001:db8::/32',
		'ff00::/8',
	);

	/**
	 * Whether an address is a real, public one a bot could use: valid, not private or reserved, and not in {@see NOT_PUBLIC}.
	 *
	 * @param string $ip Address in its canonical spelling.
	 */
	public static function is_public( string $ip ): bool {
		if ( ! Ip::is_valid( $ip ) || false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			return false;
		}
		foreach ( self::NOT_PUBLIC as $range ) {
			if ( Ip::cidr_match( $ip, $range ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Candidate ranges from refused addresses.
	 *
	 * @param array<string, int> $refused Address => refused requests.
	 * @param int                $min     Addresses needed in a /24 or /48.
	 * @param int                $min16   Addresses needed in a /16.
	 * @return array<int, array{range: string, bits: int, members: array<string,int>}>
	 */
	private static function group( array $refused, int $min, int $min16 ): array {
		$by16 = array();
		$by24 = array();
		$by48 = array();
		foreach ( $refused as $ip => $n ) {
			$bin = @inet_pton( (string) $ip );
			if ( false === $bin ) {
				continue;
			}
			if ( 4 === strlen( $bin ) ) {
				$by16[ bin2hex( substr( $bin, 0, 2 ) ) ][ (string) $ip ] = $n;
				$by24[ bin2hex( substr( $bin, 0, 3 ) ) ][ (string) $ip ] = $n;
			} else {
				$by48[ bin2hex( substr( $bin, 0, 6 ) ) ][ (string) $ip ] = $n;
			}
		}
		$out  = array();
		$done = array();
		foreach ( $by16 as $key => $members ) {
			if ( count( $members ) >= $min16 ) {
				$out[]        = array( 'range' => self::network( (string) hex2bin( $key ), 4 ), 'bits' => 16, 'members' => $members );
				$done[ $key ] = true;
			}
		}
		foreach ( $by24 as $key => $members ) {
			if ( isset( $done[ substr( $key, 0, 4 ) ] ) || count( $members ) < $min ) {
				continue;
			}
			$out[] = array( 'range' => self::network( (string) hex2bin( $key ), 4 ), 'bits' => 24, 'members' => $members );
		}
		foreach ( $by48 as $key => $members ) {
			if ( count( $members ) >= $min ) {
				$out[] = array( 'range' => self::network( (string) hex2bin( $key ), 16 ), 'bits' => 48, 'members' => $members );
			}
		}
		return $out;
	}

	/**
	 * The CIDR text of a prefix.
	 *
	 * @param string $prefix Leading bytes of the address.
	 * @param int    $length Address length in bytes (4 or 16).
	 */
	private static function network( string $prefix, int $length ): string {
		$bin  = str_pad( $prefix, $length, "\0" );
		$text = (string) inet_ntop( $bin );
		return Ip::canonical_cidr( $text . '/' . ( strlen( $prefix ) * 8 ) );
	}

	/**
	 * Whether a range overlaps any allowed address or range.
	 *
	 * @param string   $cidr    The candidate.
	 * @param string[] $entries Allowed addresses and ranges.
	 */
	public static function overlaps( string $cidr, array $entries ): bool {
		$base = explode( '/', $cidr, 2 )[0];
		foreach ( $entries as $entry ) {
			$entry = Ip::canonical_cidr( trim( (string) $entry ) );
			$start = explode( '/', $entry, 2 )[0];
			if ( ! Ip::is_valid( $start ) ) {
				continue;
			}
			if ( Ip::cidr_match( $start, $cidr ) ) {
				return true; // The entry starts inside the candidate.
			}
			if ( false !== strpos( $entry, '/' ) && Ip::cidr_match( $base, $entry ) ) {
				return true; // The candidate starts inside the entry.
			}
		}
		return false;
	}

	/**
	 * What the site knows, read from the database, the settings and the firewall's own files.
	 *
	 * @return array<string, mixed>
	 */
	private static function environment(): array {
		global $wpdb;
		$settings = null;
		try {
			$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		} catch ( \Throwable $e ) {
			unset( $e );
		}
		$dir   = BanStore::storage_dir();
		$store = '' !== $dir ? new FileStore( $dir ) : null;

		$whitelist = array();
		if ( $settings ) {
			$whitelist = array_map( 'strval', (array) $settings->get( 'firewall', 'ip_whitelist', array() ) );
			$cutoff    = time() - (int) apply_filters( 'loyalsec_auto_whitelist_ttl', 30 * DAY_IN_SECONDS );
			foreach ( (array) $settings->get( 'firewall', 'auto_whitelist_ips', array() ) as $ip => $ts ) {
				if ( (int) $ts >= $cutoff ) {
					$whitelist[] = (string) $ip;
				}
			}
		}

		// Active bans: the ranges once, the addresses in chunks.
		$bans_table = $wpdb->prefix . 'loyalsec_bans';
		$now        = gmdate( 'Y-m-d H:i:s' );
		$ranges     = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table; cached by the caller.
			$wpdb->prepare(
				"SELECT cidr FROM %i WHERE cidr IS NOT NULL AND cidr <> '' AND ( type = %s OR expires_at IS NULL OR expires_at > %s )",
				$bans_table,
				'permanent',
				$now
			)
		);
		$ranges = array_map( 'strval', is_array( $ranges ) ? $ranges : array() );

		$key = (string) get_option( TrustCookie::KEY_OPTION, '' ); // Read only: never creates the key.

		return array(
			'whitelist'    => $whitelist,
			'logins'       => static fn( string $cidr ): ?int => self::sign_ins_in( $cidr ),
			'banned'       => static function ( array $ips ) use ( $wpdb, $bans_table, $now, $ranges ): array {
				$banned = array();
				foreach ( $ips as $ip ) {
					if ( $ranges && Ip::in_ranges( (string) $ip, $ranges ) ) {
						$banned[] = (string) $ip;
					}
				}
				$rest = array_values( array_diff( $ips, $banned ) );
				foreach ( array_chunk( $rest, 200 ) as $chunk ) {
					$found = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one placeholder per address; cached by the caller.
						$wpdb->prepare(
							'SELECT ip FROM %i WHERE ip IN (' . implode( ',', array_fill( 0, count( $chunk ), '%s' ) ) . ') AND ( type = %s OR expires_at IS NULL OR expires_at > %s )',
							...array_merge( array( $bans_table ), $chunk, array( 'permanent', $now ) )
						)
					);
					foreach ( is_array( $found ) ? $found : array() as $ip ) {
						$banned[] = (string) $ip;
					}
				}
				return $banned;
			},
			'proxy'        => static fn( string $cidr ): bool => BanStore::is_proxy_address( explode( '/', $cidr, 2 )[0], $cidr ),
			'crawler'      => static fn( string $ip ): bool => self::in_crawler_range( $ip ),
			'verified_bot' => static fn( string $ip ): bool => $store ? BotVerifier::dns_verified_address( $ip, $store ) : false,
			'customer'     => self::customer_checker( $dir, $key ),
		);
	}

	/**
	 * Successful sign-ins in the last 7 days from one range, asked for that range alone: one indexed read (event type, then the
	 * address prefix) instead of one capped list for the whole site, so a busy site cannot push a range's sign-ins out of it.
	 *
	 * @param string $cidr The candidate range.
	 * @return int|null The number of sign-ins; null when it cannot be told (an unusual IPv6 prefix, or more addresses than
	 *                  {@see LOGIN_ROW_CAP} signed in and none of them were in the range), so the range is not offered.
	 */
	public static function sign_ins_in( string $cidr ): ?int {
		global $wpdb;
		$prefix = self::address_prefix( $cidr );
		if ( '' === $prefix ) {
			return null;
		}
		$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table; cached by the caller.
			$wpdb->prepare(
				'SELECT ip, COUNT(*) AS n FROM %i WHERE event_type IN ( %s, %s ) AND created_at >= %s AND ip LIKE %s GROUP BY ip LIMIT %d',
				Logger::table(),
				EventCatalog::LOGIN_SUCCESS,
				EventCatalog::PASSKEY_LOGIN_SUCCESS,
				gmdate( 'Y-m-d H:i:s', time() - self::IMPACT_DAYS * DAY_IN_SECONDS ),
				$wpdb->esc_like( $prefix ) . '%',
				self::LOGIN_ROW_CAP
			),
			ARRAY_A
		);
		$rows = is_array( $rows ) ? $rows : array();
		$sum  = 0;
		foreach ( $rows as $r ) {
			$ip = Ip::canonical( (string) ( $r['ip'] ?? '' ) );
			if ( Ip::is_valid( $ip ) && Ip::cidr_match( $ip, $cidr ) ) {
				$sum += (int) ( $r['n'] ?? 0 );
			}
		}
		return ( 0 === $sum && count( $rows ) >= self::LOGIN_ROW_CAP ) ? null : $sum;
	}

	/**
	 * The leading text every address of a range starts with, for a LIKE on the address column ('' when there is none to rely on).
	 * IPv4: the first two or three numbers. IPv6: the first two groups, when neither is zero (a zero group may be written as
	 * "::", so no fixed text can be relied on). A prefix can be wider than the range (an IPv6 /48 is searched by its /32); the
	 * caller keeps only the addresses inside the range.
	 *
	 * @param string $cidr Range.
	 */
	public static function address_prefix( string $cidr ): string {
		[ $base, $bits ] = array_pad( explode( '/', $cidr, 2 ), 2, '' );
		if ( ! Ip::is_valid( $base ) ) {
			return '';
		}
		if ( false === strpos( $base, ':' ) ) {
			$parts = explode( '.', $base );
			return 16 === (int) $bits ? $parts[0] . '.' . $parts[1] . '.' : $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.';
		}
		$parts = explode( ':', $base );
		if ( count( $parts ) < 3 || '' === $parts[0] || '' === $parts[1] || 0 === hexdec( $parts[0] ) || 0 === hexdec( $parts[1] ) ) {
			return '';
		}
		return $parts[0] . ':' . $parts[1] . ':';
	}

	/**
	 * A lookup "was a signed-in visitor or a paying customer seen behind this address" that reads each impact file ONCE, however
	 * many addresses are asked about (the firewall's own lookup reads the whole file every time). The files hold keyed hashes of
	 * addresses, never the addresses; the entry format is the one {@see FileStore::impact_lookup()} reads.
	 *
	 * @param string   $dir Private storage directory ('' = none).
	 * @param string   $key Site key the addresses are hashed with (empty or short = nothing was ever recorded).
	 * @param int|null $now Clock, for tests.
	 * @return callable( string ): bool
	 */
	public static function customer_checker( string $dir, string $key, ?int $now = null ): callable {
		$files = array();
		if ( '' !== $dir && strlen( $key ) >= 32 ) {
			foreach ( array( 'cust', 'seen' ) as $kind ) {
				$file = $dir . '/impact/' . $kind . '.json';
				$raw  = is_file( $file ) ? (string) file_get_contents( $file ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file in the plugin's private storage.
				if ( '' !== $raw ) {
					$files[ $kind ] = array( 'raw' => $raw, 'data' => null );
				}
			}
		}
		$now = $now ?? time();
		return static function ( string $ip ) use ( &$files, $key, $now ): bool {
			if ( ! $files ) {
				return false;
			}
			$id = Impact::address_key( $ip, $key );
			foreach ( $files as $kind => $f ) {
				if ( false === strpos( $f['raw'], '"' . $id . '"' ) ) {
					continue; // The common case: not in the file, no decoding.
				}
				if ( null === $files[ $kind ]['data'] ) {
					$decoded                = json_decode( $f['raw'], true );
					$files[ $kind ]['data'] = is_array( $decoded ) ? $decoded : array();
				}
				$entry = $files[ $kind ]['data'][ $id ] ?? null;
				if ( is_array( $entry ) && (int) ( $entry[0] ?? 0 ) > $now ) {
					return true;
				}
			}
			return false;
		};
	}

	/**
	 * Whether an address is inside a published crawler range or one of the owner's trusted bot ranges. No DNS, no network.
	 *
	 * @param string $ip Address.
	 */
	private static function in_crawler_range( string $ip ): bool {
		foreach ( array_keys( BotSignatures::GROUPS ) as $group ) {
			if ( BotSignatures::has_ranges( (string) $group ) && null !== BotSignatures::match_range( $ip, (string) $group ) ) {
				return true;
			}
		}
		try {
			foreach ( ( new CustomBotRules() )->active() as $rule ) {
				$ranges = CustomBotRules::ranges_of( $rule );
				if ( $ranges && BotSignatures::in_custom_ranges( $ip, $ranges ) ) {
					return true;
				}
			}
		} catch ( \Throwable $e ) {
			unset( $e );
		}
		return false;
	}

	/**
	 * The suggestions as the Firewall screen gets them, never failing the request they ride on.
	 *
	 * @param string $current_ip The address of the person looking.
	 * @return array<string, mixed>
	 */
	public static function for_screen( string $current_ip = '' ): array {
		$items = array();
		try {
			$items = self::for_user( $current_ip );
		} catch ( \Throwable $e ) {
			unset( $e );
		}
		return array(
			'items'   => $items,
			'hours'   => self::WINDOW_HOURS,
			'days'    => self::IMPACT_DAYS,
			'reason'  => self::BAN_REASON,
			'ttl'     => self::DEFAULT_TTL,
		);
	}
}
