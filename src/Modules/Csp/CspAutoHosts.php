<?php
/**
 * The custom CSP sources the plugin added on its own.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

/**
 * KAN-184. While the Google Analytics service is on, the Pending Review screen adds Google's country sites
 * (www.google.co.uk ...) to the custom img-src / connect-src sources by itself
 * ({@see \LoyalSecurity\Rest\Controllers\CspController::auto_allow_google_pending()}). They belong to that service,
 * so this list remembers exactly which ones the plugin added, and {@see reconcile()} takes them out of the policy
 * again once the service is switched off and puts their entries back on the Pending Review list.
 *
 * A source the owner typed in, approved or added from the violation log is never on the list, and a listed source
 * the owner removed by hand, approved by hand or added again from the log is taken off it ({@see forget()}): only
 * what the plugin added and nobody touched since is ever removed.
 *
 * Storage: one small non-autoloaded option, `directive => list of hosts`.
 */
class CspAutoHosts {

	/** Option holding the list. */
	public const OPTION = 'loyalsec_csp_auto_hosts';

	/** The service whose country sites are added automatically. */
	public const GOOGLE_PRESET = 'google-analytics';

	/** Most hosts remembered per directive (the automatic adds stop at 40 per directive). */
	private const MAX_PER_DIRECTIVE = 100;

	/**
	 * The remembered hosts.
	 *
	 * @return array<string, string[]> Directive => hosts.
	 */
	public static function all(): array {
		$raw = get_option( self::OPTION, array() );
		if ( ! is_array( $raw ) ) {
			return array();
		}
		$out = array();
		foreach ( $raw as $directive => $hosts ) {
			if ( ! is_string( $directive ) || ! is_array( $hosts ) ) {
				continue;
			}
			$hosts = array_values( array_unique( array_filter( $hosts, 'is_string' ) ) );
			if ( $hosts ) {
				$out[ $directive ] = $hosts;
			}
		}
		return $out;
	}

	/**
	 * Remember hosts the plugin just added to the policy.
	 *
	 * @param array<string, string[]> $added Directive => hosts added.
	 */
	public static function remember( array $added ): void {
		if ( ! $added ) {
			return;
		}
		$all = self::all();
		foreach ( $added as $directive => $hosts ) {
			$list = array_values( array_unique( array_merge( $all[ $directive ] ?? array(), array_filter( (array) $hosts, 'is_string' ) ) ) );
			$all[ (string) $directive ] = array_slice( $list, -self::MAX_PER_DIRECTIVE );
		}
		self::save( $all );
	}

	/**
	 * Stop treating sources as automatic: the owner chose them (approved, added from the violation log).
	 *
	 * @param array<string, string[]> $sources Directive => hosts.
	 */
	public static function forget( array $sources ): void {
		$all = self::all();
		if ( ! $all || ! $sources ) {
			return;
		}
		$changed = false;
		foreach ( $sources as $directive => $hosts ) {
			if ( ! isset( $all[ $directive ] ) ) {
				continue;
			}
			$keep = array_values( array_diff( $all[ $directive ], (array) $hosts ) );
			if ( count( $keep ) !== count( $all[ $directive ] ) ) {
				$changed = true;
				if ( $keep ) {
					$all[ $directive ] = $keep;
				} else {
					unset( $all[ $directive ] );
				}
			}
		}
		if ( $changed ) {
			self::save( $all );
		}
	}

	/**
	 * Settle the list against the CSP settings just saved: forget the hosts that are no longer in the policy (the
	 * owner removed them), and when the Google Analytics service is off, take the remembered hosts out of the policy.
	 *
	 * @param array<string, mixed> $csp The `csp` settings as saved.
	 * @return array<string, mixed>|null The custom sources without the automatic hosts, or null when nothing changes.
	 */
	public static function reconcile( array $csp ): ?array {
		$all = self::all();
		if ( ! $all ) {
			return null;
		}
		$custom  = is_array( $csp['custom_directives'] ?? null ) ? $csp['custom_directives'] : array();
		$presets = is_array( $csp['presets'] ?? null ) ? $csp['presets'] : array();

		// A remembered host that is not in the policy any more was removed by the owner: if they add it again later,
		// it is theirs.
		$present = array();
		foreach ( $all as $directive => $hosts ) {
			$list = isset( $custom[ $directive ] ) && is_array( $custom[ $directive ] ) ? $custom[ $directive ] : array();
			$keep = array_values( array_intersect( $hosts, $list ) );
			if ( $keep ) {
				$present[ $directive ] = $keep;
			}
		}

		if ( in_array( self::GOOGLE_PRESET, $presets, true ) ) {
			if ( $present !== $all ) {
				self::save( $present );
			}
			return null;
		}

		// The service is off: its country sites leave the policy, and the list is empty again.
		self::save( array() );
		if ( ! $present ) {
			return null;
		}
		$removed = array();
		foreach ( $present as $directive => $hosts ) {
			$custom[ $directive ] = array_values( array_diff( $custom[ $directive ], $hosts ) );
			if ( ! $custom[ $directive ] ) {
				unset( $custom[ $directive ] );
			}
			$removed = array_merge( $removed, $hosts );
		}
		// Their review entries were settled as "allowed" when they were added. A site that still loads one of them
		// (another tag manager, a theme) would now be blocked without anyone being told, so they go back on the review
		// list; the next check settles again any the policy still allows another way.
		( new CspPendingStore() )->reopen( $removed );
		return $custom;
	}

	/**
	 * Write the list (or delete the option when it is empty).
	 *
	 * @param array<string, string[]> $all Directive => hosts.
	 */
	private static function save( array $all ): void {
		if ( ! $all ) {
			delete_option( self::OPTION );
			return;
		}
		update_option( self::OPTION, $all, false );
	}
}
