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

	private Settings $settings;
	private RateLimiter $limiter;
	private BanStore $bans;

	public function __construct( Settings $settings, RateLimiter $limiter, BanStore $bans ) {
		$this->settings = $settings;
		$this->limiter  = $limiter;
		$this->bans     = $bans;
	}

	/**
	 * @return string|null Reason if the request should be blocked.
	 */
	public function evaluate( string $ip ): ?string {
		if ( ! $this->settings->get( 'firewall', 'ddos_enabled', true ) ) {
			return null;
		}

		// One burst counter per address, whatever its spelling (the key below is namespaced, so
		// the rate store cannot canonicalise it itself).
		$ip     = \LoyalSecurity\Support\Ip::canonical( $ip );
		$burst  = (int) $this->settings->get( 'firewall', 'ddos_burst', 60 );  // requests…
		$window = (int) $this->settings->get( 'firewall', 'ddos_window', 10 ); // …per N seconds.

		$result = $this->limiter->hit( 'ddos:' . $ip, $burst, $window );
		if ( ! empty( $result['exceeded'] ) ) {
			// Detection only (audit) mode: the caller logs the burst and lets the request through, so
			// nothing may be banned here either (a stored ban is enforced by the ban check, the ban
			// file and the web-server layer whatever the mode). The repeat-offence counter below is
			// not advanced either: it counts bans actually made, as in the Optimized-Mode prepend.
			if ( $this->settings->get( 'firewall', 'detection_only', false ) ) {
				return 'ddos_burst:' . $result['count'];
			}

			$ban_secs = (int) $this->settings->get( 'firewall', 'ddos_ban', 900 );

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
}
