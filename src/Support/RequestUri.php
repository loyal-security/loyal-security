<?php
/**
 * Tidy request URLs for the audit log, alert emails and the dashboard.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Support;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress's own cron spawn requests `/wp-cron.php?doing_wp_cron=<microtime>`. The value is an
 * internal timestamp token: different on every spawn, meaningless to the site owner and to a
 * developer, and it made every cron request look like a different URL. This class removes it
 * from stored and displayed URLs and names a cron request for what it is.
 *
 * Pure string helpers (no database, no request state): the same functions serve new events
 * ({@see RequestVars::uri()}), rows stored by an older release (on display), emails, CSV and CLI.
 */
final class RequestUri {

	/** The query parameter WordPress core adds to its cron spawn. */
	private const CRON_PARAM = 'doing_wp_cron';

	/**
	 * Remove the `doing_wp_cron` query argument when it carries a cron token.
	 *
	 * Every other argument is kept, byte for byte and in order; a query that ends up empty loses
	 * its `?`. An argument counts as `doing_wp_cron` the way PHP (and so WordPress) reads it: the
	 * name is percent-decoded, an array suffix (`doing_wp_cron[]`) is ignored, and `.` or a space
	 * in the name reads as `_`. So `doing%5Fwp%5Fcron=1` and `doing.wp.cron=1` are the same
	 * parameter as far as WordPress is concerned, and are removed too.
	 *
	 * Only a token is removed: the value must be empty or a plain number (core sends
	 * `microtime( true )` to 22 decimals, other plugins send `1`). A `doing_wp_cron` that carries
	 * anything else (text, markup, an injection attempt) is evidence of what a visitor sent and
	 * stays in the log.
	 *
	 * @param string $uri Request URI (path and optional query), as stored.
	 * @return string The URI without the cron token.
	 */
	public static function strip_cron_token( string $uri ): string {
		$q = strpos( $uri, '?' );
		if ( false === $q ) {
			return $uri;
		}

		$fragment = '';
		$hash     = strpos( $uri, '#', $q );
		if ( false !== $hash ) {
			$fragment = substr( $uri, $hash );
			$query    = substr( $uri, $q + 1, $hash - $q - 1 );
		} else {
			$query = substr( $uri, $q + 1 );
		}
		$path = substr( $uri, 0, $q );

		$kept    = array();
		$dropped = false;
		foreach ( explode( '&', $query ) as $part ) {
			if ( self::is_cron_argument( $part ) ) {
				$dropped = true;
				continue;
			}
			$kept[] = $part;
		}
		if ( ! $dropped ) {
			return $uri;
		}

		// A removed argument can leave an empty piece behind (`?a=1&&b=2` style or a lone `&`).
		$kept = array_values(
			array_filter(
				$kept,
				static function ( $piece ) {
					return '' !== $piece;
				}
			)
		);

		return $path . ( $kept ? '?' . implode( '&', $kept ) : '' ) . $fragment;
	}

	/**
	 * Whether one `name=value` piece of a query string is the cron token argument.
	 *
	 * @param string $part A single piece of the query string (between `&`).
	 */
	private static function is_cron_argument( string $part ): bool {
		$eq    = strpos( $part, '=' );
		$name  = false === $eq ? $part : substr( $part, 0, $eq );
		$value = false === $eq ? '' : substr( $part, $eq + 1 );

		$name = urldecode( $name );
		$br   = strpos( $name, '[' );
		if ( false !== $br ) {
			$name = substr( $name, 0, $br );
		}
		$name = str_replace( array( ' ', '.' ), '_', ltrim( $name, ' ' ) );
		if ( self::CRON_PARAM !== $name ) {
			return false;
		}

		return 1 === preg_match( '/^[0-9]*(?:\.[0-9]+)?\z/', urldecode( $value ) );
	}

	/**
	 * The paths WordPress's own cron runner is served at on this site: the site address, the home
	 * address, and on a multisite network the network's main site (a subsite's `/sub/wp-cron.php`
	 * is its own site address).
	 *
	 * @return string[] Paths such as `/blog/wp-cron.php`.
	 */
	public static function own_cron_paths(): array {
		$paths = array();
		$urls  = array();
		if ( function_exists( 'site_url' ) ) {
			$urls[] = site_url( '/wp-cron.php' );
		}
		if ( function_exists( 'home_url' ) ) {
			$urls[] = home_url( '/wp-cron.php' );
		}
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'network_site_url' ) ) {
			$urls[] = network_site_url( '/wp-cron.php' );
		}
		foreach ( $urls as $url ) {
			$path = function_exists( 'wp_parse_url' ) ? wp_parse_url( (string) $url, PHP_URL_PATH ) : parse_url( (string) $url, PHP_URL_PATH ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- only used outside WordPress (tests).
			if ( is_string( $path ) && '' !== $path ) {
				$paths[] = $path;
			}
		}
		return array_values( array_unique( $paths ) );
	}

	/**
	 * Whether the URI is WordPress's own cron request: this site's `wp-cron.php` and nothing else
	 * once the cron token is removed. A `wp-cron.php` in another folder (an upload folder, say), an
	 * encoded or differently-cased spelling, a path after the file name or any other argument is
	 * an ordinary request for a URL and is shown as it is.
	 *
	 * @param string        $uri Request URI.
	 * @param string[]|null $own The site's own cron paths (null = {@see own_cron_paths()}).
	 */
	public static function is_cron( string $uri, ?array $own = null ): bool {
		$clean = self::strip_cron_token( $uri );
		if ( '' === $clean || false !== strpbrk( $clean, '?#' ) ) {
			return false;
		}
		return in_array( $clean, null === $own ? self::own_cron_paths() : $own, true );
	}

	/**
	 * The label shown for a cron request ('' when the URI is not one, see {@see is_cron()}).
	 *
	 * @param string        $uri Request URI.
	 * @param string[]|null $own The site's own cron paths (null = {@see own_cron_paths()}).
	 */
	public static function label( string $uri, ?array $own = null ): string {
		return self::is_cron( $uri, $own ) ? self::cron_label() : '';
	}

	/**
	 * The words for a WP-Cron run, also used for "Triggered by" when an event is logged from a
	 * cron run that has no URL (system cron through the CLI).
	 */
	public static function cron_label(): string {
		return __( 'Background task (WP-Cron)', 'loyal-security' );
	}

	/**
	 * One line for plain-text places (emails, CLI): a cron request reads
	 * "Background task (WP-Cron) — /blog/wp-cron.php", anything else is the cleaned URI.
	 *
	 * @param string $uri Request URI (cleaned or not).
	 */
	public static function display( string $uri ): string {
		$clean = self::strip_cron_token( $uri );
		if ( ! self::is_cron( $clean ) ) {
			return $clean;
		}
		/* translators: 1: "Background task (WP-Cron)", 2: the URL path of the cron request, e.g. /wp-cron.php. */
		return sprintf( __( '%1$s — %2$s', 'loyal-security' ), self::cron_label(), $clean );
	}
}
