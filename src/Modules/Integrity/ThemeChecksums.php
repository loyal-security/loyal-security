<?php
/**
 * Theme integrity verification.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Integrity;

defined( 'ABSPATH' ) || exit;

/**
 * WordPress.org does not expose per-file theme checksums, so theme integrity relies on the
 * custom {@see Baseline}: the operator snapshots each theme, and subsequent runs report any
 * drift. This wrapper provides a theme-oriented API over the baseline.
 */
class ThemeChecksums {

	private Baseline $baseline;

	public function __construct( ?Baseline $baseline = null ) {
		$this->baseline = $baseline ?? new Baseline();
	}

	/**
	 * Snapshot all installed themes.
	 *
	 * @return int Total files recorded.
	 */
	public function snapshot_all(): int {
		$total = 0;
		foreach ( $this->theme_roots() as $source => $root ) {
			$total += $this->snapshot_source( $source, $root );
		}
		return $total;
	}

	/**
	 * Snapshot one theme.
	 *
	 * @param string $source Source key, as in {@see roots()}.
	 * @param string $root   Theme directory.
	 * @return int Files recorded.
	 */
	public function snapshot_source( string $source, string $root ): int {
		return $this->baseline->snapshot( $source, $root );
	}

	/**
	 * Re-take a theme's baseline after WordPress itself updated it, if it has one.
	 *
	 * @param string $stylesheet Theme directory name.
	 * @return int Files recorded (0 when the theme had no baseline).
	 */
	public function refresh_baseline( string $stylesheet ): int {
		$roots  = $this->theme_roots();
		$source = 'theme:' . $stylesheet;
		if ( ! isset( $roots[ $source ] ) || ! $this->baseline->has( $source ) ) {
			return 0;
		}
		return $this->baseline->snapshot( $source, $roots[ $source ] );
	}

	/**
	 * Diff all themes against their baselines.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public function verify_all(): array {
		$out = array();
		foreach ( $this->theme_roots() as $source => $root ) {
			$out[] = $this->verify_source( $source, $root );
		}
		return $out;
	}

	/**
	 * Diff one theme against its baseline.
	 *
	 * @param string $source Source key, as in {@see roots()}.
	 * @param string $root   Theme directory.
	 * @return array<string, mixed>
	 */
	public function verify_source( string $source, string $root ): array {
		$diff           = $this->baseline->diff( $source, $root );
		$diff['source'] = $source;
		return $diff;
	}

	/**
	 * Map of source-key => theme directory, for every installed theme.
	 *
	 * @return array<string, string>
	 */
	public function roots(): array {
		return $this->theme_roots();
	}

	/**
	 * Map of source-key => theme directory.
	 *
	 * @return array<string, string>
	 */
	private function theme_roots(): array {
		$roots = array();
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$roots[ 'theme:' . $stylesheet ] = $theme->get_stylesheet_directory();
		}
		return $roots;
	}
}
