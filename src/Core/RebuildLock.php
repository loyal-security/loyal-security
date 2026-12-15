<?php
/**
 * A short lock so that one request rebuilds a cached figure while the others wait for it.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Several requests that find an expired cache would each run the same (capped, but not free) database reads at once. The first one takes
 * the lock and rebuilds; the others skip the rebuild this time. The lock is an option written with add_option(), which stores one row and
 * fails when it exists, so only one request wins even without an object cache. A lock older than its time to live (a request that died
 * half way) is taken over, so a figure can never be left unbuilt for long.
 */
final class RebuildLock {

	/** Seconds a lock is honoured. */
	public const TTL = 60;

	/**
	 * Try to take the lock.
	 *
	 * @param string $name Short name of the figure.
	 * @param int    $ttl  Seconds before a lock left behind is taken over.
	 * @return bool True when this request now holds the lock.
	 */
	public static function acquire( string $name, int $ttl = self::TTL ): bool {
		$key = self::key( $name );
		if ( add_option( $key, (string) time(), '', 'no' ) ) {
			return true;
		}
		if ( (int) get_option( $key, 0 ) < time() - max( 1, $ttl ) ) {
			update_option( $key, (string) time(), false );
			return true;
		}
		return false;
	}

	/**
	 * Give the lock back.
	 *
	 * @param string $name Short name of the figure.
	 */
	public static function release( string $name ): void {
		delete_option( self::key( $name ) );
	}

	/**
	 * Option name of a lock.
	 *
	 * @param string $name Short name.
	 */
	private static function key( string $name ): string {
		return 'loyalsec_lock_' . preg_replace( '/[^a-z0-9_]/', '', strtolower( $name ) );
	}
}
