<?php
/**
 * wp-config.php hardening (constant injection).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

/**
 * Safely injects/removes hardening constants in wp-config.php inside a marked block placed
 * before the "stop editing" line. Always backs up before modifying.
 */
class ConfigHardener {

	private const MARK_BEGIN = '/* BEGIN Loyal Security */';
	private const MARK_END   = '/* END Loyal Security */';

	private const MARK_DEBUG_LOG_BEGIN = '/* BEGIN Loyal Security debug.log */';
	private const MARK_DEBUG_LOG_END   = '/* END Loyal Security debug.log */';

	/** Constants block markers. */
	private const MARKERS = array(
		array( self::MARK_BEGIN, self::MARK_END ),
	);

	/** debug.log block markers. */
	private const DEBUG_LOG_MARKERS = array(
		array( self::MARK_DEBUG_LOG_BEGIN, self::MARK_DEBUG_LOG_END ),
	);

	/** Constants this hardener manages. */
	private const MANAGED = array( 'DISALLOW_FILE_EDIT', 'DISALLOW_FILE_MODS', 'WP_AUTO_UPDATE_CORE', 'FORCE_SSL_ADMIN' );

	private function config_path(): string {
		// wp-config.php may live one level above the WordPress root.
		return \LoyalSecurity\Support\Paths::wp_config();
	}

	/**
	 * Current state of managed constants.
	 *
	 * @return array<string, mixed>
	 */
	public function status(): array {
		return array(
			'writable'           => $this->config_path() && is_writable( $this->config_path() ), // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.
			'DISALLOW_FILE_EDIT' => defined( 'DISALLOW_FILE_EDIT' ) ? DISALLOW_FILE_EDIT : false,
			'DISALLOW_FILE_MODS' => defined( 'DISALLOW_FILE_MODS' ) ? DISALLOW_FILE_MODS : false,
			'FORCE_SSL_ADMIN'    => defined( 'FORCE_SSL_ADMIN' ) ? FORCE_SSL_ADMIN : false,
			'block_present'      => $this->has_block(),
		);
	}

	/**
	 * Apply a set of constants.
	 *
	 * @param array<string, bool> $constants e.g. [ 'DISALLOW_FILE_EDIT' => true ].
	 * @return array{ok:bool,message:string}
	 */
	public function apply( array $constants ): array {
		$path = $this->config_path();
		if ( '' === $path || ! is_writable( $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.
			return array( 'ok' => false, 'message' => __( 'wp-config.php is not writable.', 'loyal-security' ) );
		}

		$lines = array( self::MARK_BEGIN );
		foreach ( $constants as $name => $value ) {
			if ( ! in_array( $name, self::MANAGED, true ) ) {
				continue;
			}
			if ( 'WP_AUTO_UPDATE_CORE' === $name ) {
				$lines[] = "if ( ! defined( '{$name}' ) ) define( '{$name}', " . ( $value ? 'true' : "'minor'" ) . ' );';
			} else {
				$lines[] = "if ( ! defined( '{$name}' ) ) define( '{$name}', " . ( $value ? 'true' : 'false' ) . ' );';
			}
		}
		$lines[] = self::MARK_END;
		$block   = implode( "\n", $lines ) . "\n";

		$content = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$this->backup( $path, $content );
		$content = $this->strip( $content );

		// Insert before the "stop editing" marker, else after the opening <?php.
		$anchor = "/* That's all, stop editing! Happy publishing. */";
		if ( false !== strpos( $content, $anchor ) ) {
			// Whatever whitespace sits before the marker becomes exactly one blank line. Removing
			// the old block left its trailing blank line behind, so each Apply added another one.
			$content = (string) preg_replace( '/\s*' . preg_quote( $anchor, '/' ) . '/', "\n\n" . $block . "\n" . $anchor, $content, 1 );
		} elseif ( preg_match( '/^<\?php\s*/', $content ) ) {
			$content = preg_replace( '/^<\?php\s*/', "<?php\n" . $block . "\n", $content, 1 );
		} else {
			$content = "<?php\n" . $block . "\n" . $content;
		}

		if ( ! self::atomic_write( $path, $content ) ) {
			return array( 'ok' => false, 'message' => __( 'Could not write wp-config.php.', 'loyal-security' ) );
		}
		$this->flush_opcache( $path );
		return array( 'ok' => true, 'message' => __( 'wp-config.php hardened.', 'loyal-security' ) );
	}

	/**
	 * Remove the managed block.
	 */
	public function revert(): array {
		$path = $this->config_path();
		if ( '' === $path || ! is_writable( $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.
			return array( 'ok' => false, 'message' => __( 'wp-config.php is not writable.', 'loyal-security' ) );
		}
		$content = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$this->backup( $path, $content );
		if ( ! self::atomic_write( $path, $this->strip( $content ) ) ) {
			return array( 'ok' => false, 'message' => __( 'Could not write wp-config.php.', 'loyal-security' ) );
		}
		$this->flush_opcache( $path );
		return array( 'ok' => true, 'message' => __( 'wp-config.php hardening removed.', 'loyal-security' ) );
	}

	private function has_block(): bool {
		$path = $this->config_path();
		return '' !== $path && \LoyalSecurity\Support\Markers::present( (string) file_get_contents( $path ), self::MARKERS ); // phpcs:ignore WordPress.WP.AlternativeFunctions
	}

	private function backup( string $path, string $content ): void {
		// Stored under wp-content/uploads, never alongside wp-config.php itself — a same-
		// directory backup of it is a predictable-filename plaintext leak of the live DB
		// password and secret keys on any web server that doesn't specifically deny it. See
		// Filesystem::backup_config_file()'s own docblock for the full reasoning.
		\LoyalSecurity\Support\Filesystem::backup_config_file( $path, $content );
	}

	private function strip( string $content ): string {
		return \LoyalSecurity\Support\Markers::strip( $content, self::MARKERS );
	}

	/* ------------------------------------------------------------------ *
	 * debug.log relocation (separate managed block: a file path, not a bool constant).
	 * ------------------------------------------------------------------ */

	/**
	 * Point WP_DEBUG_LOG at an absolute path via a dedicated marked block, so it doesn't
	 * interfere with the boolean-constant block managed by apply()/revert().
	 *
	 * @return array{ok:bool,message:string}
	 */
	public function set_debug_log_path( string $target ): array {
		$path = $this->config_path();
		if ( '' === $path || ! is_writable( $path ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check, not a write.
			return array( 'ok' => false, 'message' => __( 'wp-config.php is not writable.', 'loyal-security' ) );
		}

		$content = (string) file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		$this->backup( $path, $content );
		$content = \LoyalSecurity\Support\Markers::strip( $content, self::DEBUG_LOG_MARKERS );

		// A constant can be defined only once, and the first definition wins, so a second
		// define() further down (what 1.5.3 and earlier wrote) never took effect and only raised
		// a warning. The site's own plain `define( 'WP_DEBUG_LOG', ... );` line is replaced in
		// place instead. Anything else (a conditional define, more than one) is left to the
		// owner rather than guessed at.
		$plain    = '/^[ \t]*define\(\s*([\'"])WP_DEBUG_LOG\1\s*,[^;\n]*\)\s*;[^\n]*(?:\n|$)/m';
		$plain_n  = (int) preg_match_all( $plain, $content );
		$mentions = (int) preg_match_all( '/define\(\s*[\'"]WP_DEBUG_LOG[\'"]/', $content );
		if ( $plain_n > 1 || $mentions !== $plain_n ) {
			return array(
				'ok'      => false,
				'message' => sprintf(
					/* translators: %s: the PHP line to use in wp-config.php. */
					__( 'wp-config.php sets WP_DEBUG_LOG in a way the plugin cannot change safely. Edit it by hand so the only definition is: %s', 'loyal-security' ),
					"define( 'WP_DEBUG_LOG', " . var_export( $target, true ) . ' );' // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- PHP literal shown to the owner.
				),
			);
		}

		$block = self::MARK_DEBUG_LOG_BEGIN . "\n"
			. "// Moved out of the public wp-content folder by Loyal Security (Hardening, Attack Surface Scan).\n"
			. ( 1 === $plain_n ? '' : "if ( ! defined( 'WP_DEBUG_LOG' ) ) " )
			. "define( 'WP_DEBUG_LOG', " . var_export( $target, true ) . " );\n" // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- deliberate PHP-literal serialization for the generated wp-config.php snippet, not debug output.
			. self::MARK_DEBUG_LOG_END . "\n";

		if ( 1 === $plain_n ) {
			$content = (string) preg_replace_callback(
				$plain,
				static function () use ( $block ): string {
					return $block;
				},
				$content,
				1
			);
			if ( ! self::atomic_write( $path, $content ) ) {
				return array( 'ok' => false, 'message' => __( 'Could not write wp-config.php.', 'loyal-security' ) );
			}
			$this->flush_opcache( $path );
			return array( 'ok' => true, 'message' => __( 'debug.log relocated to private storage.', 'loyal-security' ) );
		}

		$anchor = "/* That's all, stop editing! Happy publishing. */";
		if ( false !== strpos( $content, $anchor ) ) {
			// Whatever whitespace sits before the marker becomes exactly one blank line. Removing
			// the old block left its trailing blank line behind, so each Apply added another one.
			$content = (string) preg_replace( '/\s*' . preg_quote( $anchor, '/' ) . '/', "\n\n" . $block . "\n" . $anchor, $content, 1 );
		} elseif ( preg_match( '/^<\?php\s*/', $content ) ) {
			$content = preg_replace( '/^<\?php\s*/', "<?php\n" . $block . "\n", $content, 1 );
		} else {
			$content = "<?php\n" . $block . "\n" . $content;
		}

		if ( ! self::atomic_write( $path, $content ) ) {
			return array( 'ok' => false, 'message' => __( 'Could not write wp-config.php.', 'loyal-security' ) );
		}
		$this->flush_opcache( $path );
		return array( 'ok' => true, 'message' => __( 'debug.log relocated to private storage.', 'loyal-security' ) );
	}

	/**
	 * Replace wp-config.php without a moment where it is empty or half written: every request
	 * includes it, and file_put_contents() truncates before writing, so a request landing in
	 * between saw no database settings (database error or the install screen). The new
	 * contents go to a randomly named temporary file in the same folder, get the original's
	 * permissions, and are renamed over it in one step. Where only the file (not its folder)
	 * is writable, it falls back to writing in place.
	 */
	public static function atomic_write( string $path, string $content ): bool {
		$dir   = dirname( $path );
		$perms = @fileperms( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$token = \LoyalSecurity\Support\Storage::random_hex( 12 );
		if ( '' !== $token && is_writable( $dir ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- read-only pre-flight check.
			$tmp     = $dir . '/.' . basename( $path ) . '.loyalsec-' . $token . '.tmp';
			$written = file_put_contents( $tmp, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			if ( strlen( $content ) === $written ) {
				if ( $perms ) {
					@chmod( $tmp, $perms & 0777 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_chmod -- keep wp-config.php's own permissions.
				}
				if ( @rename( $tmp, $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.rename_rename -- atomic replace; see above.
					return true;
				}
			}
			if ( file_exists( $tmp ) ) {
				@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- never leave a copy of wp-config.php behind.
			}
		}
		return false !== file_put_contents( $path, $content, LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions
	}

	/**
	 * Drop wp-config.php from OPcache after writing it. With opcache.revalidate_freq above 0 the
	 * next requests keep running the cached copy for a moment, so the dashboard's status check
	 * right after "Apply" still reported the old constants.
	 */
	private function flush_opcache( string $path ): void {
		if ( function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $path, true );
		}
	}
}
