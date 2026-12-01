<?php
/**
 * Campaign rules: one shared budget for a page family and client fingerprint, whatever addresses.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * Decides, for one filtered page view, whether an active campaign rule limits it (KAN-206), and
 * records what the firewall saw for the campaign view. Shared by Standard Mode and the prepend.
 *
 * A rule names a page family ({@see Campaign::family()}), optionally a client fingerprint (or
 * "inconsistent" for requests whose headers contradict their User-Agent), a budget of page views
 * per minute, an end time, and a mode:
 *
 *  - shadow: nothing is limited; the firewall only counts what the rule WOULD have limited and how
 *    many proven visitors it matched, so the owner sees the effect before switching it on;
 *  - enforce: requests over the budget get a short "very busy" page (429, Retry-After 60).
 *
 * Two lanes. Unproven requests matching a rule share ONE budget across all addresses, so a bot
 * spread over thousands of addresses gets the budget in total, not per address. Proven visitors
 * (signed in: Standard Mode asks WordPress, Optimized Mode reads the user's pass, see
 * {@see Campaign::pass_user()}) never use that budget: each USER gets a generous allowance of
 * their own, so one customer account shared across a botnet is still one allowance.
 */
class CampaignRules {

	/** Shards of each rule's shared budget (spreads the file lock; each holds budget / SHARDS). */
	public const SHARDS = 4;

	/** Filtered page views per minute one signed-in user may make on a limited page. */
	public const PASS_BUDGET = 120;

	/** Rule modes the firewall acts on. */
	public const MODES = array( 'shadow', 'enforce' );

	/**
	 * The active rule matching a request, or null. A specific fingerprint wins over the
	 * "inconsistent" group, which wins over a whole-family rule.
	 *
	 * @param array<int,array<string,mixed>> $rules       Rules from the config.
	 * @param string                         $family      Page family.
	 * @param string                         $fingerprint Client fingerprint.
	 * @param bool                           $consistent  Whether the headers fit the User-Agent.
	 * @param int                            $now         Current Unix time.
	 * @return array<string,mixed>|null
	 */
	public static function match( array $rules, string $family, string $fingerprint, bool $consistent, int $now ): ?array {
		$best      = null;
		$best_rank = -1;
		foreach ( $rules as $rule ) {
			if ( ! is_array( $rule ) || ! in_array( (string) ( $rule['mode'] ?? '' ), self::MODES, true ) ) {
				continue;
			}
			if ( (int) ( $rule['until'] ?? 0 ) < $now || (string) ( $rule['family'] ?? '' ) !== $family ) {
				continue;
			}
			$fp   = (string) ( $rule['fp'] ?? '' );
			$rank = -1;
			if ( '' === $fp ) {
				$rank = 0;
			} elseif ( 'inconsistent' === $fp && ! $consistent ) {
				$rank = 1;
			} elseif ( $fp === $fingerprint ) {
				$rank = 2;
			}
			if ( $rank > $best_rank ) {
				$best      = $rule;
				$best_rank = $rank;
			}
		}
		return $best;
	}

	/**
	 * Watch and, where a rule says so, limit one filtered page view.
	 *
	 * @param FileStore            $store   Firewall storage.
	 * @param RequestContext       $req     Request.
	 * @param array<string,mixed>  $config  `campaign` part of the firewall config: 'watch' (bool),
	 *                                      'key' (pass secret), 'rules' (list), 'known' (families and
	 *                                      fingerprints that always get their own slot).
	 * @param int                  $user_id Signed-in user known to WordPress (Standard Mode), else 0:
	 *                                      then the pass cookie decides.
	 * @param bool                 $ip_ok   Whether the client address is resolved (else it is not
	 *                                      used for counting distinct addresses).
	 * @param int|null             $now     Clock override (tests).
	 * @return array{action:string,rule:array<string,mixed>|null,family:string,fingerprint:string}
	 *         action: 'none' | 'shadow' (would have limited) | 'limit'.
	 */
	public static function evaluate( FileStore $store, RequestContext $req, array $config, int $user_id, bool $ip_ok, ?int $now = null ): array {
		$now         = $now ?? time();
		$family      = Campaign::family( $req );
		$fingerprint = Campaign::fingerprint( $req );
		$consistent  = Campaign::consistent( $req );
		$user_id     = $user_id > 0 ? $user_id : Campaign::pass_user( $req, (string) ( $config['key'] ?? '' ), $now );
		$rule        = self::match( (array) ( $config['rules'] ?? array() ), $family, $fingerprint, $consistent, $now );
		$action      = 'none';
		if ( null !== $rule ) {
			$over = false;
			if ( $user_id > 0 ) {
				$over = ! empty( $store->hit_rate( 'cuser:' . $user_id, self::PASS_BUDGET, 60 )['exceeded'] );
			} else {
				$budget = max( 1, (int) ( $rule['budget'] ?? 60 ) );
				$shard  = $ip_ok ? abs( crc32( $req->ip ) ) % self::SHARDS : mt_rand( 0, self::SHARDS - 1 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rand_mt_rand
				$per    = (int) ceil( $budget / self::SHARDS );
				$over   = ! empty( $store->hit_rate( 'crule:' . (string) ( $rule['id'] ?? '' ) . ':' . $shard, $per, 60 )['exceeded'] );
			}
			if ( $over ) {
				$action = 'enforce' === (string) ( $rule['mode'] ?? '' ) ? 'limit' : 'shadow';
			}
		}
		if ( ! empty( $config['watch'] ) || null !== $rule ) {
			$known    = (array) ( $config['known'] ?? array() );
			$reserved = isset( $known[ $family ] ) && is_array( $known[ $family ] );
			$store->record_campaign(
				$family,
				$fingerprint,
				$consistent,
				$ip_ok ? $req->ip : '',
				$user_id,
				null === $rule ? '' : (string) ( $rule['id'] ?? '' ),
				$action,
				$reserved,
				$reserved && in_array( $fingerprint, $known[ $family ], true )
			);
		}
		return array(
			'action'      => $action,
			'rule'        => $rule,
			'family'      => $family,
			'fingerprint' => $fingerprint,
		);
	}
}
