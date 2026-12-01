<?php
/**
 * Application-layer DDoS / burst shield.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\Settings;

/**
 * Detects abnormal request bursts from a single IP within a very short window (distinct
 * from the steady-state rate limiter) and escalates to a temporary ban. This mitigates
 * application-layer floods that slip under per-minute thresholds.
 */
class DdosShield {

	/** Option (autoloaded) holding when the last throttle ends, so a request pays nothing to ask whether any is running. */
	public const THROTTLE_UNTIL_OPTION = 'loyalsec_throttle_until';

	private Settings $settings;
	private RateLimiter $limiter;
	private BanStore $bans;

	/**
	 * What the last {@see evaluate()} learned about a burst it did not simply ban: `impact` (the score) and `would` (what the
	 * browser check would have done, in shadow mode). Empty when there was no burst. The caller adds it to the event.
	 *
	 * @var array<string, mixed>
	 */
	public array $info = array();

	public function __construct( Settings $settings, RateLimiter $limiter, BanStore $bans ) {
		$this->settings = $settings;
		$this->limiter  = $limiter;
		$this->bans     = $bans;
	}

	/**
	 * @param string              $ip    Client address.
	 * @param array<string, mixed> $facts What the caller knows about the visitor: `pass` (a signed-in user is making the
	 *                                   request), `verified_bot` (a verified crawler) and `request` (the request, for the
	 *                                   browser check).
	 * @return string|null Reason if the request should be blocked: `ddos_burst:N` (the address was banned) or
	 *                     `ddos_throttle:N` (real customers are probably behind it, so it was throttled instead, KAN-217).
	 */
	public function evaluate( string $ip, array $facts = array() ): ?string {
		if ( ! $this->settings->get( 'firewall', 'ddos_enabled', true ) ) {
			return null;
		}

		// One burst counter per address, whatever its spelling (the key below is namespaced, so
		// the rate store cannot canonicalise it itself).
		$ip     = \LoyalSecurity\Support\Ip::canonical( $ip );
		$burst  = FirewallLimits::get( $this->settings, 'ddos_burst' );  // requests…
		$window = FirewallLimits::get( $this->settings, 'ddos_window' ); // …per N seconds.

		$result = $this->limiter->hit( 'ddos:' . $ip, $burst, $window );
		if ( ! empty( $result['exceeded'] ) ) {
			// Detection only (audit) mode: the caller logs the burst and lets the request through, so
			// nothing may be banned here either (a stored ban is enforced by the ban check, the ban
			// file and the web-server layer whatever the mode). The repeat-offence counter below is
			// not advanced either: it counts bans actually made, as in the Optimized-Mode prepend.
			if ( $this->settings->get( 'firewall', 'detection_only', false ) ) {
				return 'ddos_burst:' . $result['count'];
			}

			// Real customers are probably behind this address (a signed-in visit, an order, several signed-in users lately, a
			// verified crawler): throttle it instead of banning it, or ask the browser check when the impact is only medium
			// (slice D of docs/42), unless the burst is far beyond the limit.
			$this->info = array();
			if ( $this->settings->get( 'firewall', 'response_scaling_enabled', true ) ) {
				$plan = $this->respond( $ip, $facts, (int) $result['count'], $burst );
				if ( null !== $plan ) {
					$this->info = array( 'impact' => $plan['impact'], 'would' => $plan['would'] );
					if ( 'throttle' === $plan['action'] ) {
						return 'ddos_throttle:' . $result['count'];
					}
					if ( 'challenge' === $plan['action'] ) {
						return 'ddos_challenge:' . $result['count'];
					}
					if ( 'let_through' === $plan['action'] ) {
						return null; // The visitor answered the browser check: served, at the tight rate.
					}
				}
			}

			$ban_secs = FirewallLimits::get( $this->settings, 'ddos_ban' );

			// Temporary escalating ban: a repeat offender inside the memory window is banned for
			// base x multiplier^(offences-1), capped. The ban check runs before this shield (step
			// 1 of inspect_request), so a banned IP never reaches here again until its ban lapses
			// — the offence counter therefore advances once per ban, not once per request. Mirrors
			// the Optimized-Mode prepend so both modes escalate identically.
			if ( $this->settings->get( 'firewall', 'ddos_escalation_enabled', true ) ) {
				$mult   = max( 1, (int) $this->settings->get( 'firewall', 'ddos_escalation_multiplier', 2 ) );
				$memory = max( 1, (int) $this->settings->get( 'firewall', 'ddos_escalation_window', WEEK_IN_SECONDS ) );
				$cap    = max( $ban_secs, (int) $this->settings->get( 'firewall', 'ddos_escalation_cap', DAY_IN_SECONDS ) );
				$offense = (int) ( $this->limiter->hit( 'ddosesc:' . $ip, PHP_INT_MAX, $memory )['count'] ?? 1 );
				if ( $offense > 1 ) {
					$ban_secs = (int) min( $cap, $ban_secs * ( $mult ** min( $offense - 1, 20 ) ) );
				}
			}

			$this->bans->add( $ip, __( 'DDoS burst protection', 'loyal-security' ), 'temporary', $ban_secs, 'ddos' );
			return 'ddos_burst:' . $result['count'];
		}
		return null;
	}

	/**
	 * Decide what a burst is answered with ({@see \LoyalSecurity\Waf\Impact::burst_plan()}) and carry out the throttle part.
	 *
	 * @param string               $ip    Client address.
	 * @param array<string, mixed> $facts See {@see evaluate()}.
	 * @param int                  $count Requests the address made in the window.
	 * @param int                  $burst The burst limit.
	 * @return array{action:string, impact:int, would:string}|null Null when the Free classes this needs are missing or the key is not set (the burst is banned as before).
	 */
	private function respond( string $ip, array $facts, int $count, int $burst ): ?array {
		if ( ! class_exists( '\LoyalSecurity\Waf\Impact' ) ) {
			return null;
		}
		$key = TrustCookie::key();
		if ( '' === $key ) {
			return null;
		}
		$store = new \LoyalSecurity\Waf\FileStore( BanStore::storage_dir() );
		$high  = FirewallLimits::get( $this->settings, 'impact_high' );
		$req   = isset( $facts['request'] ) && $facts['request'] instanceof \LoyalSecurity\Waf\RequestContext ? $facts['request'] : null;
		$mode  = null !== $req && class_exists( '\LoyalSecurity\Waf\Challenge' ) && method_exists( '\LoyalSecurity\Waf\Impact', 'burst_plan' )
			? \LoyalSecurity\Waf\Challenge::mode( $this->settings->get( 'firewall', 'challenge_mode', 'shadow' ) )
			: 'off';
		$challenged = false;
		if ( 'on' === $mode ) {
			// A visitor who answered the browser check carries a pass (or the answer, which is turned into a pass here).
			$check      = \LoyalSecurity\Waf\Challenge::check( $req, $key, time() );
			$challenged = $check['ok'];
			if ( '' !== $check['pass'] && ! headers_sent() ) {
				$secure = \LoyalSecurity\Waf\Challenge::is_https( $req );
				header( \LoyalSecurity\Waf\Challenge::cookie_line( \LoyalSecurity\Waf\Challenge::PASS_COOKIE, $check['pass'], $check['expires'], $secure ), false );
				header( \LoyalSecurity\Waf\Challenge::cookie_line( \LoyalSecurity\Waf\Challenge::SOLUTION_COOKIE, 'x', time() - 3600, $secure, false ), false );
			}
		}
		if ( $store->is_throttled( $ip ) && ! ( method_exists( $store, 'is_soft_throttle' ) && $store->is_soft_throttle( $ip ) ) ) {
			// Already throttled because customers were seen behind it: it stays so while the burst lasts (until the burst is
			// far beyond the limit), and the impact files are not read again for every request of a flood. A throttle that was
			// NOT earned at high impact (a visitor who answered the check, an API call) says nothing about who else is behind
			// the address, so the score is worked out again.
			$score = $high;
		} else {
			$seen  = $store->impact_lookup( 'seen', $ip, $key );
			$cust  = $store->impact_lookup( 'cust', $ip, $key );
			$score = \LoyalSecurity\Waf\Impact::score( ! empty( $facts['pass'] ), (int) $seen['users'], (bool) $cust['has'], ! empty( $facts['verified_bot'] ) );
		}
		$hard = FirewallLimits::get( $this->settings, 'ddos_hard_multiplier' );
		if ( 'off' === $mode ) {
			$plan = array( 'action' => \LoyalSecurity\Waf\Impact::throttle_instead_of_ban( $score, $high, $count, $burst, $hard ) ? 'throttle' : 'ban', 'would' => '' );
		} else {
			$plan = \LoyalSecurity\Waf\Impact::burst_plan(
				$score,
				FirewallLimits::get( $this->settings, 'impact_medium' ),
				$high,
				$count,
				$burst,
				$hard,
				\LoyalSecurity\Waf\Challenge::is_navigation( $req ),
				$challenged,
				$mode
			);
		}
		if ( 'challenge' === $plan['action'] ) {
			// A client that keeps ignoring the page (a script, or a browser that cannot run it) is not asked again and again:
			// after three pages in a minute it is slowed down instead, which also lets a real visitor in at the tight rate.
			$shown = $this->limiter->hit( \LoyalSecurity\Support\Ip::canonical( $ip ) . '|chal', 3, 60 );
			if ( ! empty( $shown['exceeded'] ) ) {
				$plan['action'] = 'throttle';
			}
		}
		$out = array( 'action' => $plan['action'], 'impact' => $score, 'would' => $plan['would'] );
		if ( 'throttle' === $plan['action'] || 'let_through' === $plan['action'] ) {
			$ttl = FirewallLimits::get( $this->settings, 'throttle_minutes' ) * 60;
			if ( ! $store->add_throttle( $ip, $ttl, $score < $high ) ) {
				// Could not throttle: a burst is banned rather than let through unanswered, but a visitor who answered the
				// check is served.
				$out['action'] = 'let_through' === $plan['action'] ? 'let_through' : 'ban';
				return $out;
			}
			// The option is renewed only when less than half of a throttle is left (it is autoloaded: a write per request of
			// a flood would be a write per request).
			$until = time() + $ttl;
			if ( (int) get_option( self::THROTTLE_UNTIL_OPTION, 0 ) < time() + intdiv( $ttl, 2 ) ) {
				update_option( self::THROTTLE_UNTIL_OPTION, $until, true );
			}
		}
		return $out;
	}
}
