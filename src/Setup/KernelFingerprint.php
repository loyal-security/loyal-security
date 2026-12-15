<?php
/**
 * Content fingerprint of the files the Optimized Mode firewall copy is built from.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Setup;

defined( 'ABSPATH' ) || exit;

/**
 * The firewall copy used to be stamped with the plugin version only, so a file-level deploy
 * that changed the bundled files without a version bump left the stamp unchanged and nothing
 * noticed (KAN-87). The build now writes `data/kernel-fingerprint.php`: a hash of every source
 * file the copy is rendered from. {@see stamp()} joins it to the version, and the resync that
 * keeps the copy current compares that one string.
 *
 * The cost per request is one `include` of a two-line file (opcache serves it from memory) and
 * one string compare. The hash is never recomputed while serving a request.
 *
 * The algorithm is duplicated in `docs/tests/build-zip.py` (`kernel_fingerprint()`), which writes
 * the data file. `docs/tests/kan87-fingerprint.php` proves both produce the same value.
 */
final class KernelFingerprint {

	/** The data file written by the build. */
	public const DATA_FILE = 'data/kernel-fingerprint.php';

	/** Cached result of {@see expected()}. */
	private static ?string $expected = null;

	/**
	 * Files, relative to the plugin folder, whose content decides what the firewall copy contains.
	 * `src/Waf/` is every PHP file in that folder.
	 *
	 * @return string[] Sorted relative paths.
	 */
	public static function source_files( string $plugin_path ): array {
		$files = array(
			'src/Support/Ip.php',
			'src/Setup/PrependBootstrapTemplate.php',
			'src/Setup/WafKernelBundler.php',
			'data/waf-signatures.php',
			'data/virtual-patches.php',
			'data/bot-ranges.php',
		);
		// Not glob(): it reads `[`, `*`, `?` and `{` in the plugin path as pattern characters (KAN-143).
		foreach ( \LoyalSecurity\Support\Filesystem::children( rtrim( $plugin_path, '/\\' ) . '/src/Waf', '', '.php', 'file' ) as $path ) {
			$files[] = 'src/Waf/' . basename( $path );
		}
		sort( $files, SORT_STRING );
		return $files;
	}

	/**
	 * Hash the source files. Line endings are normalised so a checkout with CRLF gives the
	 * same value. Used by the build and the tests, never while serving a request.
	 *
	 * @param string $plugin_path Plugin folder.
	 * @return string 32 hex characters, or '' when a source file cannot be read.
	 */
	public static function compute( string $plugin_path ): string {
		$plugin_path = rtrim( $plugin_path, '/\\' ) . '/';
		$outer       = hash_init( 'sha256' );
		foreach ( self::source_files( $plugin_path ) as $relative ) {
			$contents = file_get_contents( $plugin_path . $relative ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- hashing the plugin's own files, not a remote URL.
			if ( false === $contents ) {
				return '';
			}
			$inner = hash( 'sha256', str_replace( "\r\n", "\n", $contents ) );
			hash_update( $outer, $relative . "\0" . $inner . "\n" );
		}
		return substr( hash_final( $outer ), 0, 32 );
	}

	/**
	 * The fingerprint this build shipped, or '' when the data file is missing or malformed (a
	 * development checkout before the first build). An empty value means "unknown": the version
	 * alone decides, as before.
	 */
	public static function expected(): string {
		if ( null === self::$expected ) {
			self::$expected = '';
			$file           = LOYALSEC_PATH . self::DATA_FILE;
			if ( is_file( $file ) ) {
				$value = include $file;
				if ( is_string( $value ) && 1 === preg_match( '/\A[a-f0-9]{32}\z/', $value ) ) {
					self::$expected = $value;
				}
			}
		}
		return self::$expected;
	}

	/**
	 * Whether the firewall copy that ran on THIS request is not the one this plugin would write now,
	 * judged from the constants the copy declares (no file access). Only an own-namespace copy is
	 * judged: an older kind is the stale-copy guard's business. A copy that declares no fingerprint
	 * while this build ships one counts as different.
	 */
	public static function loaded_copy_differs(): bool {
		if ( ! defined( 'LOYALSEC_WAF_PREPEND' ) || ! defined( 'LOYALSEC_WAF_KERNEL_ISOLATED' ) || ! defined( 'LOYALSEC_WAF_KERNEL_VERSION' ) ) {
			return false;
		}
		if ( LOYALSEC_WAF_KERNEL_VERSION !== LOYALSEC_VERSION ) {
			return true;
		}
		$expected = self::expected();
		return '' !== $expected && ( ! defined( 'LOYALSEC_WAF_KERNEL_FINGERPRINT' ) || LOYALSEC_WAF_KERNEL_FINGERPRINT !== $expected );
	}

	/**
	 * What the copy on disk should be stamped with: the plugin version, plus the fingerprint
	 * when the build shipped one.
	 */
	public static function stamp(): string {
		$fingerprint = self::expected();
		return '' === $fingerprint ? LOYALSEC_VERSION : LOYALSEC_VERSION . '+' . $fingerprint;
	}
}
