<?php
/**
 * Server + PHP SAPI detection for WAF deployment.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

use LoyalSecurity\Support\ServerInfo;

defined( 'ABSPATH' ) || exit;

/**
 * Inspects the runtime to recommend how to deploy the `auto_prepend_file` directive:
 *   - mod_php (Apache):      via `php_value auto_prepend_file` in .htaccess
 *   - CGI/FastCGI/PHP-FPM:   via a `.user.ini` file in the web root
 *   - LiteSpeed:             behaves like Apache/.htaccess or .user.ini depending on handler
 *   - Other/unknown:         guided manual instructions
 */
class ServerProbe {

	/**
	 * @return array<string, mixed>
	 */
	public function detect(): array {
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( (string) $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		$sapi     = PHP_SAPI;

		// Nginx forks (OpenResty, Angie, Tengine) classify as 'nginx'; the shared ServerInfo
		// list is the one place that knows them. 'product' keeps the real name for display.
		$product = ServerInfo::nginx_product( $software );

		$server = 'unknown';
		if ( false !== strpos( $software, 'apache' ) ) {
			$server = 'apache';
		} elseif ( '' !== $product ) {
			$server = 'nginx';
		} elseif ( false !== strpos( $software, 'litespeed' ) ) {
			$server = 'litespeed';
		} elseif ( false !== strpos( $software, 'microsoft-iis' ) ) {
			$server = 'iis';
		}

		$is_mod_php = ( 'apache2handler' === $sapi );
		$is_fcgi    = in_array( $sapi, array( 'cgi-fcgi', 'fpm-fcgi', 'cgi' ), true );

		if ( $is_mod_php ) {
			$strategy = 'htaccess';
		} elseif ( $is_fcgi || 'litespeed' === $server ) {
			$strategy = 'user_ini';
		} else {
			$strategy = 'manual';
		}

		$user_ini_name = ini_get( 'user_ini.filename' ) ?: '.user.ini';

		return array(
			'server'        => $server,
			'product'       => '' !== $product ? $product : $server,
			'software'      => $software,
			'sapi'          => $sapi,
			'strategy'      => $strategy,
			'playground'    => self::is_playground(),
			'user_ini_name' => $user_ini_name,
			'doc_root'      => \LoyalSecurity\Support\RequestVars::text( 'DOCUMENT_ROOT' ),
			'abspath'       => \LoyalSecurity\Support\Paths::root(),
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.
			'htaccess_writable' => is_writable( \LoyalSecurity\Support\Paths::root() . '.htaccess' ) || is_writable( \LoyalSecurity\Support\Paths::root() ),
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.
			'userini_writable'  => is_writable( \LoyalSecurity\Support\Paths::root() . $user_ini_name ) || is_writable( \LoyalSecurity\Support\Paths::root() ),
			// Deployed under the private uploads storage dir, never inside the plugin directory
			// — see WafKernelBundler's docblock for why (WordPress.org Plugin Check compliance).
			'prepend_path'  => trailingslashit( ( new WafKernelBundler() )->deploy_dir() ) . 'loyalsec-waf.php',
		);
	}

	/**
	 * Whether this is WordPress Playground (PHP compiled to WebAssembly, in a browser or the
	 * WordPress.org Live Preview). Its PHP has no server config to add auto_prepend_file to,
	 * and Playground already uses that directive for its own setup file.
	 */
	public static function is_playground(): bool {
		return function_exists( 'php_uname' ) && 'Emscripten' === php_uname( 's' );
	}
}
