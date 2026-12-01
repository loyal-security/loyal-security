<?php
/**
 * The page a visitor sees when the filter cap refuses a request.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * A shopper can reach the filter cap (KAN-206) by ticking far too many boxes, so the page says what
 * happened and links back to the same page without filters instead of a bare "Request blocked".
 * Shared by Standard Mode (inside wp_die()) and the Optimized-Mode prepend (no WordPress, so no
 * translation functions: Standard Mode passes translated strings in).
 */
class FilterCapPage {

	/**
	 * The same page without its query string, safe to put in a link: always a path on this site
	 * (one leading slash, so `//evil.example/` cannot become another host), no control
	 * characters, bounded length.
	 *
	 * @param string $path Request path as sent.
	 */
	public static function back_path( string $path ): string {
		$path = (string) preg_replace( '/[\x00-\x20\x7f\\\\]/', '', $path );
		$cut  = strcspn( $path, '?#' );
		$path = '/' . ltrim( substr( $path, 0, $cut ), '/' );
		return strlen( $path ) > 512 ? '/' : $path;
	}

	/**
	 * Body HTML (escaped here).
	 *
	 * @param string               $path Link target from {@see back_path()}.
	 * @param int                  $max  The cap that was exceeded.
	 * @param bool|array<string,string> $text True or an empty array for English; or translated
	 *                                   strings 'title', 'intro' (with %d for the cap) and 'back'.
	 */
	public static function body( string $path, int $max, $text = array() ): string {
		$text  = is_array( $text ) ? $text : array();
		$title = $text['title'] ?? 'Too many filters';
		$intro = $text['intro'] ?? 'This page was asked for with more filters than this site allows at once (%d). Please remove some filters and try again.';
		$back  = $text['back'] ?? 'Show the page without filters';
		$e     = static fn( string $s ): string => htmlspecialchars( $s, ENT_QUOTES, 'UTF-8' );
		return '<h1>' . $e( $title ) . '</h1>'
			. '<p>' . $e( sprintf( $intro, max( 0, $max ) ) ) . '</p>'
			. '<p><a href="' . $e( self::back_path( $path ) ) . '">' . $e( $back ) . '</a></p>';
	}
}
