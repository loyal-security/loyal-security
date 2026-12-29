<?php
/**
 * The ranges of the firewall's volume limits.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * The firewall's volume limits (the request rate limit, the burst shield and the query-cardinality limiter) used to be
 * stored as whatever whole number arrived: a typo (a burst of 1, a window of 0) could lock real customers out, and a
 * limit with no range cannot be adjusted safely by anyone else, Sentinel's suggestions included (KAN-216).
 *
 * Every limit now has a default (the value it always had, so a site that never opens the screen behaves as before), a
 * lowest and a highest value, and a PHP filter. Precedence, lowest to highest: the default, the saved value kept inside
 * its range whenever it is read or saved, the filter `loyalsec_firewall_limit` (`$value, $key`), kept inside the range
 * again. The same function feeds the request path in Standard Mode and the config file the Optimized Mode firewall
 * reads, so the two modes cannot disagree.
 */
final class FirewallLimits {

	/**
	 * Count limit => the window setting it is counted over. A window outside its range is moved into it, and the count
	 * is scaled with it so the RATE the owner chose stays (200 requests in 300 seconds is not turned into 200 in 60).
	 */
	private const WINDOW_OF = array(
		'rate_limit_requests'   => 'rate_limit_window',
		'ddos_burst'            => 'ddos_window',
		'query_cardinality_max' => 'query_cardinality_window',
	);

	/**
	 * Setting key => default, lowest, highest, unit.
	 *
	 * @var array<string, array{0:int, 1:int, 2:int, 3:string}>
	 */
	public const FIELDS = array(
		// Requests one address may make per window before it gets a 429.
		'rate_limit_requests'      => array( 240, 30, 5000, 'requests' ),
		'rate_limit_window'        => array( 60, 10, 3600, 'seconds' ),
		// The burst shield: requests inside a short window that earn a temporary ban.
		'ddos_burst'               => array( 60, 10, 1000, 'requests' ),
		'ddos_window'              => array( 10, 1, 60, 'seconds' ),
		'ddos_ban'                 => array( 900, 60, 86400, 'seconds' ),
		// Distinct filter / search combinations one address may ask for.
		'query_cardinality_max'    => array( 120, 10, 2000, 'combinations' ),
		'query_cardinality_window' => array( 600, 60, 3600, 'seconds' ),
		// Protecting real customers (KAN-217): an address that real customers are probably behind is throttled, not banned,
		// for a burst. The throttle: requests a minute, and for how long.
		'throttle_requests'        => array( 30, 5, 240, 'requests' ),
		'throttle_minutes'         => array( 15, 1, 240, 'minutes' ),
		// A burst this many times the burst limit is banned whatever the impact (availability comes first).
		'ddos_hard_multiplier'     => array( 3, 2, 10, 'times' ),
		// From which score the impact counts as high (see Waf\Impact), and how long an order / a signed-in visit is remembered.
		'impact_high'              => array( 50, 20, 100, 'points' ),
		// From which score the impact counts as medium: an address like that is asked the browser check (KAN-218).
		'impact_medium'            => array( 35, 10, 90, 'points' ),
		'impact_customer_days'     => array( 30, 1, 180, 'days' ),
		'impact_seen_hours'        => array( 24, 1, 72, 'hours' ),
		// Checkout protection (KAN-289, see CheckoutGuard). One address (IPv4, or an IPv6 /64) earns a checkout pause only
		// with an attack pattern: (a) this many card failures in an hour from at least `checkout_identities` different
		// billing emails, (b) `checkout_failures` failures in an hour whatever the emails, or (c) `checkout_attempts` UNPAID
		// attempts in 30 minutes. The lowest values are the owner rule "never a customer who mistypes a card a few times":
		// no setting can pause one shopper (one email) below 10 failures or 10 unpaid attempts, nor several emails below
		// 5 failures from 3 of them. The defaults of (a) leave room for a family or an office behind one carrier NAT, and for
		// one shopper who retypes an email a few times. The budgets double for an address real customers are behind and for
		// a signed-in customer who has paid before; (a) does not apply at all to such an address (CheckoutGuard).
		'checkout_identity_failures' => array( 8, 5, 200, 'failures' ),
		'checkout_identities'        => array( 5, 3, 50, 'emails' ),
		'checkout_failures'          => array( 10, 10, 200, 'failures' ),
		'checkout_attempts'          => array( 20, 10, 500, 'attempts' ),
		// How long a pause lasts (and the window a "would pause" is reported once in).
		'checkout_pause_minutes'     => array( 15, 5, 120, 'minutes' ),
		// The shop-wide brake: unpaid attempts in 30 minutes of at least max( floor, multiplier x the usual unpaid attempts
		// for this hour ) that are also at least `checkout_brake_ratio` percent of all attempts, with declines from at least
		// CheckoutGuard::BRAKE_MIN_ADDRESSES different addresses (one address alone never brakes the shop). It lasts
		// `checkout_brake_minutes`.
		'checkout_brake_floor'       => array( 10, 10, 5000, 'attempts' ),
		'checkout_brake_multiplier'  => array( 4, 2, 20, 'times' ),
		'checkout_brake_ratio'       => array( 50, 50, 100, 'percent' ),
		'checkout_brake_minutes'     => array( 60, 15, 240, 'minutes' ),
		// Password guessing spread over many addresses (see LoginStuffing): failures of one username in an hour from several
		// addresses, or failures across the site in 10 minutes, after which sign-ins need verification for a while. The
		// lowest values keep a person who mistypes a password a few times far below both.
		'login_stuffing_account_failures' => array( 10, 10, 200, 'failures' ),
		'login_stuffing_site_failures'    => array( 50, 20, 5000, 'failures' ),
		'login_stuffing_minutes'          => array( 30, 5, 240, 'minutes' ),
	);

	/**
	 * Whether a key is one of the volume limits.
	 *
	 * @param string $key Setting key.
	 */
	public static function is_limit( string $key ): bool {
		return isset( self::FIELDS[ $key ] );
	}

	/**
	 * The default of a limit.
	 *
	 * @param string $key Setting key.
	 */
	public static function default_for( string $key ): int {
		return self::FIELDS[ $key ][0] ?? 0;
	}

	/**
	 * A submitted or stored value as a whole number inside the range. A value that is not a number gives the default
	 * (never "off"); a number outside the range goes to the nearest end.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Raw value.
	 */
	public static function clamp( string $key, $value ): int {
		if ( ! isset( self::FIELDS[ $key ] ) ) {
			return 0;
		}
		list( $default, $min, $max ) = self::FIELDS[ $key ];
		if ( ! is_numeric( $value ) || ! is_finite( (float) $value ) ) {
			return $default;
		}
		return (int) min( (float) $max, max( (float) $min, round( (float) $value ) ) );
	}

	/**
	 * Whether a submitted value is a number (anything else leaves the stored value alone on the settings route).
	 *
	 * @param mixed $value Raw value.
	 */
	public static function is_input( $value ): bool {
		return is_numeric( $value ) && is_finite( (float) $value );
	}

	/**
	 * The value saved for a limit, kept inside its range (no filter).
	 *
	 * @param object $settings Anything with `get( module, key, default )` (the plugin's Settings).
	 * @param string $key      Setting key.
	 */
	public static function saved( $settings, string $key ): int {
		if ( ! isset( self::FIELDS[ $key ] ) ) {
			return 0;
		}
		$raw = $settings->get( 'firewall', $key, self::FIELDS[ $key ][0] );
		if ( isset( self::WINDOW_OF[ $key ] ) && is_numeric( $raw ) && is_finite( (float) $raw ) ) {
			$wkey = self::WINDOW_OF[ $key ];
			$rw   = $settings->get( 'firewall', $wkey, self::FIELDS[ $wkey ][0] );
			if ( is_numeric( $rw ) && is_finite( (float) $rw ) && (float) $rw > 0 && self::clamp( $wkey, $rw ) !== (int) round( (float) $rw ) ) {
				$raw = (float) $raw * self::clamp( $wkey, $rw ) / (float) $rw; // Same rate over the window that is allowed.
			}
		}
		return self::clamp( $key, $raw );
	}

	/**
	 * What the firewall uses: the saved value, then the filter, kept inside the range.
	 *
	 * @param object $settings Anything with `get( module, key, default )`.
	 * @param string $key      Setting key.
	 */
	public static function get( $settings, string $key ): int {
		$value = self::saved( $settings, $key );
		if ( ! function_exists( 'apply_filters' ) ) {
			return $value;
		}
		/**
		 * Change one of the firewall's volume limits in code. The result is kept inside the limit's range.
		 *
		 * @param int    $value The saved (or default) value.
		 * @param string $key   Setting key, e.g. `rate_limit_requests`.
		 */
		return self::clamp( $key, apply_filters( 'loyalsec_firewall_limit', $value, $key ) );
	}

	/**
	 * Everything a screen or an advisor needs: value, default, range, unit, and whether a filter changes the saved value.
	 *
	 * @param object $settings Anything with `get( module, key, default )`.
	 * @return array<string, array<string, mixed>>
	 */
	public static function describe( $settings ): array {
		$out = array();
		foreach ( self::FIELDS as $key => $f ) {
			$saved       = self::saved( $settings, $key );
			$effective   = self::get( $settings, $key );
			$out[ $key ] = array(
				'value'      => $saved,
				'default'    => $f[0],
				'min'        => $f[1],
				'max'        => $f[2],
				'unit'       => $f[3],
				'effective'  => $effective,
				'overridden' => $effective !== $saved,
			);
		}
		return $out;
	}
}
