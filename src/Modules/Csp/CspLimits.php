<?php
/**
 * The owner-tunable limits of the public CSP report endpoint and the pending-review list.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

/**
 * Every number that decides how many CSP reports the site accepts, in one place, so a shop behind a CDN and a quiet
 * blog are not held to the same hard-coded figures (KAN-213).
 *
 * The order of precedence, lowest to highest:
 *
 *   1. the default (equal to the value that was a constant before 1.6.1, so a site that never opens the screen behaves
 *      exactly as before),
 *   2. the value saved on the CSP screen, kept inside its range whenever it is read, so a hand-edited option can never
 *      put the code out of range,
 *   3. the PHP filter `loyalsec_csp_limit` (`$value, $key`), kept inside the range again.
 *
 * Every limit only ever DROPS or DEFERS reports: nothing here blocks a visitor. A limit that is reached answers the
 * browser 204 like any other report, and the Optimized Mode firewall hands an address over its report limit on to its
 * ordinary steps instead of banning it on this alone.
 *
 * In Optimized Mode the saved values are written into the firewall's config file when settings are saved, so a limit
 * changed only by a PHP filter reaches that firewall the next time the settings are saved. Lowering the list size does
 * not shrink a list that is already larger: it only stops it from growing.
 */
final class CspLimits {

	/**
	 * Setting key => default, lowest, highest, unit.
	 *
	 * @var array<string, array{0:int, 1:int, 2:int, 3:string}>
	 */
	public const FIELDS = array(
		// Reports one address (an IPv6 address counts as its /64) may send per minute.
		'limit_reports_per_minute'   => array( 120, 30, 2000, 'reports' ),
		// New (not yet tracked) violations one address may start per minute.
		'limit_new_keys_per_minute'  => array( 40, 5, 500, 'violations' ),
		// Never-seen domains one address may add to the review list per hour.
		'limit_new_domains_per_hour' => array( 25, 5, 500, 'domains' ),
		// How many times larger the shared allowance is, for visitors the plugin cannot tell apart (a proxy it is not set up to trust).
		'limit_shared_scale'         => array( 10, 1, 50, 'times' ),
		// Domains the review list holds at most.
		'limit_pending_max'          => array( 500, 100, 5000, 'domains' ),
		// Largest report body read.
		'limit_report_bytes'         => array( 16384, 2048, 65536, 'bytes' ),
		// Reports the pre-WordPress firewall keeps per address in five minutes (Optimized Mode); the rest are counted, not kept.
		'limit_kept_per_5min'        => array( 30, 10, 500, 'reports' ),
	);

	/**
	 * The default of a limit.
	 *
	 * @param string $key Setting key.
	 */
	public static function default_for( string $key ): int {
		return self::FIELDS[ $key ][0] ?? 0;
	}

	/**
	 * Defaults of every limit, ready to merge into the module's default settings.
	 *
	 * @return array<string, int>
	 */
	public static function defaults(): array {
		$out = array();
		foreach ( self::FIELDS as $key => $f ) {
			$out[ $key ] = $f[0];
		}
		return $out;
	}

	/**
	 * Whether a key is one of the limits.
	 *
	 * @param string $key Setting key.
	 */
	public static function is_limit( string $key ): bool {
		return isset( self::FIELDS[ $key ] );
	}

	/**
	 * A submitted or stored value as a whole number inside the range. A value that is not a number gives the default
	 * (it is not a request to switch a limit off); a number outside the range is moved to the nearest end.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Raw value.
	 */
	public static function clamp( string $key, $value ): int {
		if ( ! isset( self::FIELDS[ $key ] ) ) {
			return 0;
		}
		list( $default, $min, $max ) = self::FIELDS[ $key ];
		if ( ! is_numeric( $value ) ) {
			return $default;
		}
		// Floats until inside the range: casting an overflowing number such as "1e400" straight to int gives 0.
		return (int) min( (float) $max, max( (float) $min, round( (float) $value ) ) );
	}

	/**
	 * Whether a submitted value is a number (anything else is refused, not silently defaulted, on the screen's own route).
	 *
	 * @param mixed $value Raw value.
	 */
	public static function is_input( $value ): bool {
		return is_numeric( $value ) && is_finite( (float) $value );
	}

	/**
	 * The value saved for a limit, kept inside its range (no filter).
	 *
	 * @param string $key Setting key.
	 */
	public static function saved( string $key ): int {
		if ( ! isset( self::FIELDS[ $key ] ) ) {
			return 0;
		}
		$all = function_exists( 'get_option' ) ? get_option( defined( 'LOYALSEC_OPTION_SETTINGS' ) ? LOYALSEC_OPTION_SETTINGS : 'loyalsec_settings', array() ) : array();
		$csp = is_array( $all ) && is_array( $all['csp'] ?? null ) ? $all['csp'] : array();
		return array_key_exists( $key, $csp ) ? self::clamp( $key, $csp[ $key ] ) : self::FIELDS[ $key ][0];
	}

	/**
	 * What the code uses: the saved value, then the filter `loyalsec_csp_limit`, kept inside the range.
	 *
	 * @param string $key Setting key.
	 */
	public static function get( string $key ): int {
		$value = self::saved( $key );
		if ( ! function_exists( 'apply_filters' ) ) {
			return $value;
		}
		/**
		 * Change one of the CSP report limits in code. The result is kept inside the limit's range.
		 *
		 * @param int    $value The saved (or default) value.
		 * @param string $key   Setting key, e.g. `limit_reports_per_minute`.
		 */
		return self::clamp( $key, apply_filters( 'loyalsec_csp_limit', $value, $key ) );
	}

	/**
	 * Everything the screen needs: value, default, range, unit and whether a filter changes the saved value.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function describe(): array {
		$out = array();
		foreach ( self::FIELDS as $key => $f ) {
			$saved       = self::saved( $key );
			$effective   = self::get( $key );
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
