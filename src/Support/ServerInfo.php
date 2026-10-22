<?php
/**
 * Web-server family detection shared by every feature that depends on .htaccess.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Support;

defined( 'ABSPATH' ) || exit;

/**
 * One place that decides "is this Nginx?" and "does this server read .htaccess?" from
 * SERVER_SOFTWARE (the server running PHP; an Nginx proxy in front of Apache reports Apache,
 * where .htaccess does work). Unknown servers are assumed to honour .htaccess, as before.
 */
class ServerInfo {

	/** Nginx and its forks, which take the same `location` configuration. */
	private const NGINX_FAMILY = array( 'nginx', 'openresty', 'angie', 'tengine' );

	/** Other servers that ignore .htaccess. */
	private const OTHER_NO_HTACCESS = array( 'caddy', 'microsoft-iis' );

	/**
	 * Lower-cased SERVER_SOFTWARE, or the override.
	 *
	 * @param string|null $software Override (tests); null reads the request.
	 */
	private static function software( ?string $software ): string {
		return strtolower( null === $software ? RequestVars::text( 'SERVER_SOFTWARE' ) : $software );
	}

	/**
	 * Whether the server is Nginx or an Nginx fork (OpenResty, Angie, Tengine).
	 *
	 * @param string|null $software Override for SERVER_SOFTWARE (tests).
	 */
	public static function is_nginx_family( ?string $software = null ): bool {
		$software = self::software( $software );
		foreach ( self::NGINX_FAMILY as $needle ) {
			if ( false !== strpos( $software, $needle ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the server reads .htaccess. False for the Nginx family, Caddy and IIS.
	 *
	 * @param string|null $software Override for SERVER_SOFTWARE (tests).
	 */
	public static function htaccess_honoured( ?string $software = null ): bool {
		$software = self::software( $software );
		if ( self::is_nginx_family( $software ) ) {
			return false;
		}
		foreach ( self::OTHER_NO_HTACCESS as $needle ) {
			if ( false !== strpos( $software, $needle ) ) {
				return false;
			}
		}
		return true;
	}
}
