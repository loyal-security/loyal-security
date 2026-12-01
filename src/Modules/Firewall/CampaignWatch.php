<?php
/**
 * What the firewall sees of filtered page views, for the owner and for Sentinel (KAN-206).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Waf\FileStore;

/**
 * Turns the firewall's per-minute campaign view ({@see FileStore::campaign_window()}) into the
 * busiest filtered pages, each with the client fingerprints that asked for it, and flags the
 * fingerprints that look like a distributed bot:
 *
 *  - at least MIN_HITS filtered page views in the window;
 *  - spread: at least MIN_IPS sampled addresses and few page views per address;
 *  - a spike: far above what that fingerprint normally sends to that page ({@see update_baseline()},
 *    hourly). On most shops nobody signs in to browse, so "not signed in" alone describes real
 *    shoppers too; their fingerprints are there every day, a campaign's appears or jumps;
 *  - not used by several signed-in customers. This is counted in distinct USERS, not requests: a
 *    bot holding one customer account cannot veto the flag by signing some requests in.
 *
 * The same test runs per page on the "headers contradict the browser" group, for bots that
 * randomise their fingerprint.
 *
 * Until the baseline is a day old the flags are marked as "learning". The flags are advice for the
 * owner (and input for Sentinel). Nothing is limited until a rule exists, and a rule starts in
 * shadow mode unless the owner chooses otherwise.
 */
class CampaignWatch {

	public const MIN_HITS   = 60;
	public const MIN_IPS    = 8;
	public const MAX_PER_IP = 15;

	/** Distinct signed-in users on a fingerprint that make it look like real customers. */
	public const MIN_REAL_USERS = 2;

	/** Option holding the per-page, per-fingerprint baseline (page views per 15 minutes). */
	public const BASELINE_OPTION = 'loyalsec_campaign_baseline';

	/** Option holding the baseline part of {@see known()} (small, autoloaded, rewritten hourly). */
	public const KNOWN_OPTION = 'loyalsec_campaign_known';

	/** Baseline key of a page's "headers contradict the browser" group. */
	public const INCONSISTENT = 'inconsistent';

	/** Baseline entries kept. */
	private const BASELINE_MAX = 300;

	/** Pages and fingerprints per page in the reserved list the firewall config carries. */
	private const KNOWN_FAMILIES = 30;
	private const KNOWN_FPS      = 6;

	/**
	 * Summary of the last $minutes minutes.
	 *
	 * @param FileStore                      $store   Firewall storage.
	 * @param array<int,array<string,mixed>> $rules   All campaign rules (CampaignRuleStore::all()).
	 * @param int                            $minutes Window.
	 * @return array<string,mixed>
	 */
	public static function summary( FileStore $store, array $rules, int $minutes = 15 ): array {
		$view     = $store->campaign_window( $minutes );
		$baseline = self::baseline();
		$scale    = max( 1, $minutes ) / 15;
		$families = array();
		foreach ( array_slice( (array) $view['families'], 0, 10, true ) as $family => $f ) {
			$family = (string) $family;
			$fps    = array();
			foreach ( array_slice( (array) $f['fps'], 0, 6, true ) as $fp => $p ) {
				$fps[] = self::fingerprint_row( (string) $fp, $p, (float) ( $baseline['b'][ $family ][ (string) $fp ] ?? 0 ) * $scale );
			}
			$x_base     = (float) ( $baseline['b'][ $family ][ self::INCONSISTENT ] ?? 0 ) * $scale;
			$families[] = array(
				'family'                 => $family,
				'hits'                   => (int) $f['h'],
				'unproven'               => (int) $f['u'],
				'inconsistent'           => (int) $f['x'],
				'inconsistent_baseline'  => round( $x_base, 1 ),
				'ips'                    => (int) $f['ips'],
				'fingerprints'           => $fps,
				'suspected'              => (bool) array_filter( $fps, static fn( $r ) => $r['suspected'] ),
				// The group is judged like a fingerprint; signed-in users are not tracked per group.
				'inconsistent_suspected' => '*' !== $family && self::suspected( (int) $f['x'], (int) $f['x'], (int) $f['ips'], $x_base, 0 ),
			);
		}
		$stats = (array) $view['rules'];
		$out   = array();
		foreach ( $rules as $r ) {
			$r['stats'] = $stats[ (string) ( $r['id'] ?? '' ) ] ?? array( 'm' => 0, 'p' => 0, 'w' => 0, 'l' => 0, 'users' => 0 );
			$r['ended'] = (int) ( $r['until'] ?? 0 ) <= time();
			$out[]      = $r;
		}
		return array(
			'minutes'  => (int) $view['minutes'],
			'families' => $families,
			'rules'    => $out,
			'overflow' => (int) ( $view['families']['*']['h'] ?? 0 ),
			'learning' => (int) ( $baseline['since'] ?? 0 ) <= 0 || time() - (int) $baseline['since'] < DAY_IN_SECONDS,
		);
	}

	/**
	 * One fingerprint row with its suspicion flag.
	 *
	 * @param string             $fp   Fingerprint ('*' = the overflow of many small ones).
	 * @param array<string,int>  $p    Counts: h, u, x, ips, users.
	 * @param float              $base Its normal page views over the same window.
	 * @return array<string,mixed>
	 */
	public static function fingerprint_row( string $fp, array $p, float $base = 0.0 ): array {
		$hits   = (int) ( $p['h'] ?? 0 );
		$unprov = (int) ( $p['u'] ?? 0 );
		$ips    = (int) ( $p['ips'] ?? 0 );
		$users  = (int) ( $p['users'] ?? 0 );
		$proven = $hits > 0 ? ( $hits - $unprov ) / $hits : 0.0;
		return array(
			'fp'           => $fp,
			'hits'         => $hits,
			'unproven'     => $unprov,
			'inconsistent' => (int) ( $p['x'] ?? 0 ),
			'ips'          => $ips,
			'users'        => $users,
			'proven_share' => round( $proven, 4 ),
			'baseline'     => round( $base, 1 ),
			'suspected'    => '*' !== $fp && self::suspected( $hits, $unprov, $ips, $base, $users ),
		);
	}

	/**
	 * Whether counts look like a distributed bot (see the class comment).
	 *
	 * @param int   $hits   Filtered page views.
	 * @param int   $unprov Of them unproven (kept for callers; the user count decides).
	 * @param int   $ips    Sampled distinct addresses (a lower bound).
	 * @param float $base   Normal page views of this fingerprint on this page over the same window.
	 * @param int   $users  Distinct signed-in users seen on it (a lower bound).
	 */
	public static function suspected( int $hits, int $unprov, int $ips, float $base = 0.0, int $users = 0 ): bool {
		unset( $unprov );
		if ( $hits < self::MIN_HITS || $ips < self::MIN_IPS ) {
			return false;
		}
		if ( $hits <= max( 4 * $base, $base + 40 ) ) {
			return false;
		}
		if ( $users >= self::MIN_REAL_USERS ) {
			return false;
		}
		// The address sample is capped, so a large spread shows as a capped count: judge the spread
		// only when the sample is not full, otherwise it is at least that spread.
		$full = $ips >= FileStore::CM_IPS_FP;
		return $full || $hits / max( 1, $ips ) <= self::MAX_PER_IP;
	}

	/**
	 * The stored baseline: array{since:int, at:int, b: array<string, array<string, float>>}.
	 *
	 * @return array<string,mixed>
	 */
	public static function baseline(): array {
		$b = get_option( self::BASELINE_OPTION, array() );
		return is_array( $b ) ? $b + array( 'since' => 0, 'at' => 0, 'b' => array() ) : array( 'since' => 0, 'at' => 0, 'b' => array() );
	}

	/**
	 * Pages and fingerprints that always get their own slot in the campaign view, so a flood of
	 * junk pages or clients cannot push them into the shared '*' entry: the busiest of the
	 * baseline plus everything a live rule names. Carried in the firewall config (bounded).
	 *
	 * @param array<int,array<string,mixed>> $rules Live rules.
	 * @return array<string, string[]>
	 */
	public static function known( array $rules ): array {
		$out = get_option( self::KNOWN_OPTION, array() );
		$out = is_array( $out ) ? $out : array();
		foreach ( $rules as $r ) {
			$family = (string) ( $r['family'] ?? '' );
			$fp     = (string) ( $r['fp'] ?? '' );
			if ( '' === $family ) {
				continue;
			}
			$out[ $family ] = $out[ $family ] ?? array();
			if ( '' !== $fp && self::INCONSISTENT !== $fp && ! in_array( $fp, $out[ $family ], true ) ) {
				$out[ $family ][] = $fp;
			}
		}
		return $out;
	}

	/**
	 * Fold the last hour into the baseline (hourly, from the firewall GC).
	 *
	 * Learned slowly upward and faster downward, from zero for anything new: a value moves a tenth
	 * of the way up toward this hour (a third of the way down). A bot that ramps up hour by hour
	 * stays well above four times what was learned, so it cannot teach the baseline that it is
	 * normal. A fingerprint matched by a live rule is not learned; one that is suspected right now
	 * is learned only (and at half the pace) when its headers fit the browser it claims, see below.
	 * Entries that fade below half a page view are dropped.
	 *
	 * @param FileStore                      $store Firewall storage.
	 * @param array<int,array<string,mixed>> $rules Live rules (CampaignRuleStore::active()).
	 * @return bool Whether the reserved-slot list changed (the firewall config must then be rewritten,
	 *              or Optimized Mode keeps reserving yesterday's pages).
	 */
	public static function update_baseline( FileStore $store, array $rules ): bool {
		$old = self::baseline();
		$now = time();
		if ( $now - (int) $old['at'] < 50 * MINUTE_IN_SECONDS ) {
			return false;
		}
		$view  = $store->campaign_window( 60 );
		$ruled = array();
		foreach ( $rules as $r ) {
			$fp = (string) ( $r['fp'] ?? '' );
			$ruled[ (string) ( $r['family'] ?? '' ) . "\0" . ( '' === $fp ? '*all' : $fp ) ] = true;
		}
		$new = array();
		foreach ( (array) $old['b'] as $family => $fps ) {
			foreach ( (array) $fps as $fp => $v ) {
				$new[ (string) $family ][ (string) $fp ] = (float) $v;
			}
		}
		$seen = array();
		foreach ( (array) $view['families'] as $family => $f ) {
			$family = (string) $family;
			if ( '*' === $family ) {
				continue;
			}
			$rows = array();
			foreach ( (array) $f['fps'] as $fp => $p ) {
				$rows[ (string) $fp ] = array( (int) $p['h'], (int) $p['ips'], (int) ( $p['users'] ?? 0 ), (int) $p['x'] );
			}
			$rows[ self::INCONSISTENT ] = array( (int) $f['x'], (int) $f['ips'], 0, (int) $f['x'] );
			foreach ( $rows as $fp => $row ) {
				$fp = (string) $fp;
				if ( '*' === $fp ) {
					continue;
				}
				$seen[ $family . "\0" . $fp ] = true;
				if ( ! empty( $ruled[ $family . "\0" . $fp ] ) || ! empty( $ruled[ $family . "\0*all" ] ) ) {
					continue;
				}
				$prev  = (float) ( $old['b'][ $family ][ $fp ] ?? 0 );
				$per15 = $row[0] / 4;
				$rate = 0.1;
				if ( self::suspected( (int) round( $per15 ), (int) round( $per15 ), $row[1], $prev, $row[2] ) ) {
					// A client whose headers fit the browser it claims may be every real Chrome or
					// Firefox user after a browser update changed what they send: learn it, slowly,
					// so it stops being flagged within a day. One that contradicts its browser is not
					// learned while it is flagged.
					if ( $row[0] <= 0 || $row[3] / $row[0] >= 0.5 ) {
						continue;
					}
					$rate = 0.05;
				}
				$new[ $family ][ $fp ] = $per15 > $prev ? $prev + $rate * ( $per15 - $prev ) : $prev - ( $prev - $per15 ) / 3;
			}
		}
		// Not seen at all this hour: a third of the way toward zero.
		foreach ( $new as $family => $fps ) {
			foreach ( $fps as $fp => $v ) {
				if ( empty( $seen[ $family . "\0" . $fp ] ) ) {
					$new[ $family ][ $fp ] = $v * 2 / 3;
				}
			}
		}
		$flat = array();
		foreach ( $new as $family => $fps ) {
			foreach ( $fps as $fp => $v ) {
				if ( $v >= 0.5 ) {
					$flat[] = array( (string) $family, (string) $fp, round( $v, 2 ) );
				}
			}
		}
		usort( $flat, static fn( $a, $b ) => $b[2] <=> $a[2] );
		$out = array();
		foreach ( array_slice( $flat, 0, self::BASELINE_MAX ) as $row ) {
			$out[ $row[0] ][ $row[1] ] = $row[2];
		}
		update_option(
			self::BASELINE_OPTION,
			array(
				'since' => (int) $old['since'] > 0 ? (int) $old['since'] : $now,
				'at'    => $now,
				'b'     => $out,
			),
			false
		);
		// The busiest pages and their busiest clients keep their own slot in the campaign view.
		$known = array();
		$b     = $out;
		uasort( $b, static fn( $x, $y ) => array_sum( (array) $y ) <=> array_sum( (array) $x ) );
		foreach ( array_slice( $b, 0, self::KNOWN_FAMILIES, true ) as $family => $fps ) {
			$fps = (array) $fps;
			unset( $fps[ self::INCONSISTENT ] );
			arsort( $fps );
			$known[ (string) $family ] = array_map( 'strval', array_slice( array_keys( $fps ), 0, self::KNOWN_FPS ) );
		}
		$before = get_option( self::KNOWN_OPTION, array() );
		if ( $before === $known ) {
			return false;
		}
		update_option( self::KNOWN_OPTION, $known, true );
		return true;
	}
}
