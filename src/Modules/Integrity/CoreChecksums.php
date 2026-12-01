<?php
/**
 * WordPress core file integrity verification.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * Compares installed core files against the official WordPress.org checksums to detect
 * tampering (modified files), missing core files, and *unexpected* files planted in core
 * locations (the WP root, wp-admin, wp-includes) that are not part of the official
 * distribution. Uploaded content and wp-content are intentionally excluded (handled by
 * plugin/theme checks and the malware scanner).
 */
class CoreChecksums {

	/**
	 * Executable extensions worth flagging when found unexpectedly in a core location.
	 *
	 * @var string[]
	 */
	private const SCAN_EXTENSIONS = array( 'php', 'phtml', 'php5', 'php7', 'phps', 'phar', 'inc' );

	/**
	 * Files legitimately present in the WP root that are *not* in the checksum manifest
	 * (operator/installer-created), so they must not be reported as unknown.
	 *
	 * @var string[]
	 */
	private const ROOT_ALLOWLIST = array( 'wp-config.php' );

	/**
	 * Files that well-known plugins write into the WordPress root on purpose, keyed by file,
	 * with the plugin folder that writes them. Accepted only while that plugin is installed, so
	 * a leftover or a planted copy under the same name is still reported.
	 *
	 * @var array<string, string>
	 */
	private const PLUGIN_ROOT_FILES = array(
		'koko-analytics-collect.php' => 'koko-analytics',
		'wordfence-waf.php'          => 'wordfence',
	);

	/**
	 * Root files written by installed plugins (see PLUGIN_ROOT_FILES).
	 *
	 * @return string[]
	 */
	private function plugin_root_files(): array {
		$files = array();
		foreach ( self::PLUGIN_ROOT_FILES as $file => $plugin ) {
			if ( is_dir( trailingslashit( \LoyalSecurity\Support\Paths::plugins() ) . $plugin ) ) {
				$files[] = $file;
			}
		}
		/**
		 * Filters the files in the WordPress root that are expected although they are not part
		 * of WordPress, such as an analytics endpoint a plugin writes there.
		 *
		 * @since 1.5.1
		 *
		 * @param string[] $files File names relative to the WordPress root.
		 */
		return array_map( 'strval', (array) apply_filters( 'loyalsec_expected_root_files', $files ) );
	}

	/** Files checked per step when a verification is split into resumable steps. */
	public const CHUNK_FILES = 400;

	/** Areas {@see unknown_in()} walks, in the order {@see verify()} reports them. */
	public const UNKNOWN_AREAS = array( 'root', 'admin', 'includes' );

	/**
	 * Verify core files.
	 *
	 * Does in one call what a resumable integrity job does step by step with
	 * {@see fetch_manifest()}, {@see verify_chunk()} and {@see unknown_in()}.
	 *
	 * @return array{checked:int,modified:string[],missing:string[],unknown:string[],error:string}
	 */
	public function verify(): array {
		$checksums = $this->fetch_manifest();
		if ( null === $checksums ) {
			return self::failure();
		}

		$chunk = $this->verify_chunk( $checksums );

		return array(
			'checked'  => $chunk['checked'],
			'modified' => $chunk['modified'],
			'missing'  => $chunk['missing'],
			'unknown'  => $this->find_unknown( $checksums ),
			'error'    => '',
		);
	}

	/**
	 * The result for a site whose official checksums could not be fetched.
	 *
	 * @return array{checked:int,modified:string[],missing:string[],unknown:string[],error:string}
	 */
	public static function failure(): array {
		return array( 'checked' => 0, 'modified' => array(), 'missing' => array(), 'unknown' => array(), 'error' => __( 'Could not fetch core checksums.', 'loyal-security' ) );
	}

	/**
	 * The official checksums of the installed WordPress version and locale.
	 *
	 * @return array<string,string>|null Relative path => md5, or null when none could be fetched.
	 */
	public function fetch_manifest(): ?array {
		global $wp_version, $wp_local_package;

		if ( ! function_exists( 'get_core_checksums' ) ) {
			require_once ABSPATH . 'wp-admin/includes/update.php';
		}

		$locale    = isset( $wp_local_package ) ? $wp_local_package : 'en_US';
		$checksums = get_core_checksums( $wp_version, $locale );

		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			// Retry with default locale.
			$checksums = get_core_checksums( $wp_version, 'en_US' );
		}
		if ( ! is_array( $checksums ) || empty( $checksums ) ) {
			return null;
		}
		return $checksums;
	}

	/**
	 * Compare a part of the manifest with the files on disk.
	 *
	 * @param array<string,string> $checksums Relative path => md5 (the whole manifest, or a slice of it).
	 * @return array{checked:int,modified:string[],missing:string[]}
	 */
	public function verify_chunk( array $checksums ): array {
		$modified = array();
		$missing  = array();
		$checked  = 0;

		foreach ( $checksums as $file => $md5 ) {
			// Skip wp-content (user-managed) and language files.
			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				continue;
			}
			$path = \LoyalSecurity\Support\Paths::root() . $file;
			if ( ! file_exists( $path ) ) {
				// Only treat genuinely required files as missing (ignore optional samples).
				if ( ! preg_match( '/(readme\.html|wp-config-sample\.php|license\.txt)$/i', $file ) ) {
					$missing[] = $file;
				}
				continue;
			}
			$checked++;
			if ( md5_file( $path ) !== $md5 ) {
				$modified[] = $file;
			}
			IntegrityJob::tick(); // Keeps a long job's lock fresh (KAN-119).
		}

		return array(
			'checked'  => $checked,
			'modified' => $modified,
			'missing'  => $missing,
		);
	}

	/**
	 * Unexpected executable files in one core location.
	 *
	 * @param string               $area      One of {@see UNKNOWN_AREAS}: the WordPress root (top-level files only), wp-admin or wp-includes.
	 * @param array<string,string> $checksums Manifest keyed by relative path.
	 * @return string[] Relative paths of unexpected files.
	 */
	public function unknown_in( string $area, array $checksums ): array {
		$known   = $this->known_set( $checksums );
		$abspath = untrailingslashit( wp_normalize_path( \LoyalSecurity\Support\Paths::root() ) );

		if ( 'root' === $area ) {
			return $this->unknown_in_root( $known, $abspath );
		}
		if ( 'admin' === $area ) {
			return $this->unknown_in_tree( wp_normalize_path( \LoyalSecurity\Support\Paths::admin() ), $known, $abspath );
		}
		if ( 'includes' === $area ) {
			return $this->unknown_in_tree( wp_normalize_path( \LoyalSecurity\Support\Paths::includes() ), $known, $abspath );
		}
		return array();
	}

	/**
	 * Find executable files present in core locations (WP root, wp-admin, wp-includes) that
	 * are absent from the official checksum manifest — i.e. files an attacker dropped that
	 * the malware scanner intentionally skips (it defers core locations to this check).
	 *
	 * @param array<string,string> $checksums Manifest keyed by relative path.
	 * @return string[] Relative paths of unexpected files.
	 */
	private function find_unknown( array $checksums ): array {
		$known   = $this->known_set( $checksums );
		$abspath = untrailingslashit( wp_normalize_path( \LoyalSecurity\Support\Paths::root() ) );

		// Top-level WP root files only (do not recurse into wp-content/themes/plugins), then the
		// core directories — recursed fully; the manifest lists every legitimate file here.
		return array_merge(
			$this->unknown_in_root( $known, $abspath ),
			$this->unknown_in_tree( wp_normalize_path( \LoyalSecurity\Support\Paths::admin() ), $known, $abspath ),
			$this->unknown_in_tree( wp_normalize_path( \LoyalSecurity\Support\Paths::includes() ), $known, $abspath )
		);
	}

	/**
	 * Set of every legitimate relative path, normalised to forward slashes.
	 *
	 * @param array<string,string> $checksums Manifest keyed by relative path.
	 * @return array<string,bool>
	 */
	private function known_set( array $checksums ): array {
		$known = array();
		foreach ( $checksums as $file => $md5 ) {
			$known[ $file ] = true;
		}
		foreach ( self::ROOT_ALLOWLIST as $file ) {
			$known[ $file ] = true;
		}
		foreach ( $this->plugin_root_files() as $file ) {
			$known[ $file ] = true;
		}
		return $known;
	}

	/**
	 * @param array<string,bool> $known   Legitimate relative paths.
	 * @param string             $abspath WordPress root, normalised, no trailing slash.
	 * @return string[]
	 */
	private function unknown_in_root( array $known, string $abspath ): array {
		$unknown = array();
		$found = array();
		foreach ( self::SCAN_EXTENSIONS as $ext ) {
			foreach ( \LoyalSecurity\Support\Filesystem::children( $abspath, '', '.' . $ext ) as $path ) {
				$found[ $path ] = true;
			}
		}
		foreach ( array_keys( $found ) as $path ) {
			$rel = ltrim( str_replace( $abspath, '', wp_normalize_path( $path ) ), '/' );
			if ( '' !== $rel && ! isset( $known[ $rel ] ) ) {
				$unknown[] = $rel;
			}
		}
		return $unknown;
	}

	/**
	 * @param string             $root    Directory to walk, normalised.
	 * @param array<string,bool> $known   Legitimate relative paths.
	 * @param string             $abspath WordPress root, normalised, no trailing slash.
	 * @return string[]
	 */
	private function unknown_in_tree( string $root, array $known, string $abspath ): array {
		$unknown = array();
		if ( ! is_dir( $root ) ) {
			return $unknown;
		}
		$iter = new \RecursiveIteratorIterator(
			new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS ),
			\RecursiveIteratorIterator::LEAVES_ONLY
		);
		foreach ( $iter as $file ) {
			if ( ! $file->isFile() || ! in_array( strtolower( $file->getExtension() ), self::SCAN_EXTENSIONS, true ) ) {
				continue;
			}
			$rel = ltrim( str_replace( $abspath, '', wp_normalize_path( $file->getPathname() ) ), '/' );
			if ( '' !== $rel && ! isset( $known[ $rel ] ) ) {
				$unknown[] = $rel;
			}
		}
		return $unknown;
	}
}
