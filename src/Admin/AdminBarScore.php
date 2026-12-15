<?php
/**
 * Admin-bar security score indicator.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Admin;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Core\HealthScore;

/**
 * Adds a small shield with the grade letter (A–F) inside it to the WordPress admin bar (front-end and back-end) showing the
 * site's current Security Health Score grade. Visible only to users with
 * the management capability. The numeric score is cached in a 10-minute transient so the node
 * does not recompute the posture checks (including a DB query) on every single page load, but
 * the cache is invalidated immediately on any event that could move the score (see
 * {@see AdminBarScore::INVALIDATING_HOOKS}), and whenever the app computes the live score for the sidebar and the
 * Dashboard it writes that same number here ({@see AdminBarScore::remember()}), so the bar always shows what the
 * app showed last.
 */
class AdminBarScore {

	/** Transient that caches the most recently computed health score. */
	private const CACHE_KEY = 'loyalsec_health_score_cache';

	/** Cache lifetime for the score (10 minutes): an upper bound for a change nothing below reports; real changes invalidate at once. */
	private const CACHE_TTL = 10 * MINUTE_IN_SECONDS;

	/**
	 * Events that change something HealthScore::compute() reads (or that a check added through the loyalsec_health_score_checks
	 * filter may read) without writing an audit event. Each only deletes one transient; none runs on a visitor's hot path.
	 *  - the plugin's settings option (a module switched on or off, two-factor enforcement) and the setup-complete flag;
	 *  - plugins activated or deactivated (the module list changes when Pro is switched on or off), the theme switched;
	 *  - an update finished (plugins, themes, core, translations) and the update-state records changing.
	 * The open findings and the quarantine count change through the audit events (loyalsec_event_logged).
	 */
	public const INVALIDATING_HOOKS = array(
		'loyalsec_event_logged',
		'add_option_loyalsec_setup_complete',
		'update_option_loyalsec_setup_complete',
		'activated_plugin',
		'deactivated_plugin',
		'switch_theme',
		'upgrader_process_complete',
		'set_site_transient_update_plugins',
		'set_site_transient_update_themes',
		'set_site_transient_update_core',
		'delete_site_transient_update_plugins',
		'delete_site_transient_update_themes',
		'delete_site_transient_update_core',
	);

	public function register_hooks(): void {
		add_action( 'admin_bar_menu', array( $this, 'add_node' ), 99 );
		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_style' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_style' ) );

		// Every settings change, scan completion, and finding status change (quarantine, fix,
		// ignore, whitelist, new finding, ...) logs an audit event through this generic hook —
		// it's the single choke point for "something HealthScore::compute() reads has changed".
		foreach ( self::INVALIDATING_HOOKS as $hook ) {
			add_action( $hook, array( $this, 'invalidate_cache' ) );
		}
		// The plugin's settings (modules on or off, two-factor enforcement), whatever way they are saved.
		if ( defined( 'LOYALSEC_OPTION_SETTINGS' ) ) {
			add_action( 'update_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'invalidate_cache' ) );
			add_action( 'add_option_' . LOYALSEC_OPTION_SETTINGS, array( $this, 'invalidate_cache' ) );
		}
	}

	/**
	 * Store the live score the app just computed (the sidebar and the Dashboard), so the next admin-bar render shows the same
	 * number and letter instead of an older one. Anything that is not a whole number from 0 to 100 is ignored.
	 *
	 * @param mixed $score The score from HealthScore::compute().
	 */
	public static function remember( $score ): void {
		if ( is_string( $score ) && 1 === preg_match( '/^[0-9]{1,3}$/', $score ) ) {
			$score = (int) $score;
		}
		if ( ! is_int( $score ) || $score < 0 || $score > 100 ) {
			return;
		}
		// Unchanged: write nothing, so a dashboard poll is not a database write and the expiry is not pushed out.
		$cached = get_transient( self::CACHE_KEY );
		if ( false !== $cached && (int) $cached === $score ) {
			return;
		}
		set_transient( self::CACHE_KEY, $score, self::CACHE_TTL );
	}

	/**
	 * Drop the cached score so the next admin-bar render recomputes it. Hooked to every audit event rather than
	 * pattern-matching event types (safer than keeping an allowlist in step with {@see HealthScore::compute()}), and to the
	 * events listed in {@see AdminBarScore::INVALIDATING_HOOKS}.
	 */
	public function invalidate_cache(): void {
		delete_transient( self::CACHE_KEY );
	}

	/**
	 * Style the grade node by attaching a few rules to core's admin-bar stylesheet.
	 */
	public function enqueue_style(): void {
		if ( ! is_admin_bar_showing() || ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) ) {
			return;
		}
		// The shield is filled with a light traffic-light colour and the letter inside it is dark, so the letter reads at 4.5:1
		// or better whatever the admin colour scheme (the bar itself is dark in most schemes and light in the Light one); the dark
		// outline keeps the shield visible on a light bar. Pairs are checked by docs/tests/free-162-batch-d1-js.test.mjs.
		$node = '#wpadminbar #wp-toolbar #wp-admin-bar-loyalsec-score';
		wp_add_inline_style(
			'admin-bar',
			$node . ' .loyalsec-shield{display:inline-block;vertical-align:middle;margin-top:-2px;line-height:0}'
			. $node . ' .loyalsec-shield svg{display:block;width:20px;height:24px}'
			. $node . ' .loyalsec-shield__body{stroke:#0f172a;stroke-width:1}'
			. $node . ' .loyalsec-shield__letter{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;font-size:13px;font-weight:800}'
			. $node . ' .loyalsec-grade--good .loyalsec-shield__body{fill:#4ade80}'
			. $node . ' .loyalsec-grade--good .loyalsec-shield__letter{fill:#052e16}'
			. $node . ' .loyalsec-grade--mid .loyalsec-shield__body{fill:#fbbf24}'
			. $node . ' .loyalsec-grade--mid .loyalsec-shield__letter{fill:#2b1700}'
			. $node . ' .loyalsec-grade--bad .loyalsec-shield__body{fill:#f87171}'
			. $node . ' .loyalsec-grade--bad .loyalsec-shield__letter{fill:#450a0a}'
		);
	}

	/**
	 * Register the score node.
	 *
	 * @param \WP_Admin_Bar $bar The admin-bar instance.
	 */
	public function add_node( $bar ): void {
		if ( ! ( $bar instanceof \WP_Admin_Bar ) ) {
			return;
		}
		// Only privileged users see (and can act on) the score.
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}

		$score = $this->cached_score();
		if ( null === $score ) {
			return; // The score could not be worked out here (an unusual site setup): no node, never a fatal.
		}
		$grade = ( new HealthScore() )->grade( $score );
		$title = self::shield_markup( $grade, $this->tone( $score ) );

		$bar->add_node(
			array(
				'id'    => 'loyalsec-score',
				'title' => $title,
				'href'  => esc_url( admin_url( 'admin.php?page=loyal-security' ) ),
				'meta'  => array(
					'title' => sprintf(
						/* translators: %1$s: brand name, %2$s: letter grade, %3$d: numeric score. */
						__( '%1$s: grade %2$s (%3$d/100)', 'loyal-security' ),
						\LoyalSecurity\Support\Brand::name(),
						$grade,
						$score
					),
				),
			)
		);
	}

	/**
	 * The admin-bar item: a shield with the grade letter centred inside it. The drawing is hidden from assistive technology and the
	 * accessible name is the screen-reader text ("Security grade C"), so the letter is not read twice.
	 *
	 * @param string $grade Letter grade, A to F.
	 * @param string $tone  good, mid or bad.
	 */
	public static function shield_markup( string $grade, string $tone ): string {
		return sprintf(
			'<span class="loyalsec-shield loyalsec-grade--%1$s" aria-hidden="true">'
				. '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 28" focusable="false">'
				. '<path class="loyalsec-shield__body" d="M12 1.5 22 5v8.2c0 6.2-4.2 10.9-10 13.3C6.2 24.1 2 19.4 2 13.2V5z"/>'
				. '<text class="loyalsec-shield__letter" x="12" y="17.6" text-anchor="middle">%2$s</text>'
				. '</svg></span>'
				. '<span class="screen-reader-text">%3$s</span>',
			esc_attr( $tone ),
			esc_html( $grade ),
			/* translators: %s: letter grade of the security score, A to F. */
			esc_html( sprintf( __( 'Security grade %s', 'loyal-security' ), $grade ) )
		);
	}

	/**
	 * Return the cached numeric score, recomputing and caching it on a miss (the same HealthScore::compute() the app uses, so the
	 * letter always matches). Null when it cannot be worked out.
	 */
	private function cached_score(): ?int {
		$cached = get_transient( self::CACHE_KEY );
		if ( false !== $cached && is_numeric( $cached ) && (int) $cached >= 0 && (int) $cached <= 100 ) {
			return (int) $cached;
		}

		try {
			$result = ( new HealthScore() )->compute();
		} catch ( \Throwable $e ) {
			unset( $e );
			return null;
		}
		$score = max( 0, min( 100, (int) ( $result['score'] ?? 0 ) ) );

		set_transient( self::CACHE_KEY, $score, self::CACHE_TTL );
		return $score;
	}

	/**
	 * Pick a traffic-light tone for the grade badge (styled in enqueue_style()).
	 */
	private function tone( int $score ): string {
		if ( $score >= 80 ) {
			return 'good';
		}
		if ( $score >= 65 ) {
			return 'mid';
		}
		return 'bad';
	}
}
