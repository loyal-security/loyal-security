<?php
/**
 * Admin asset enqueuing.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Enqueues the React dashboard. Uses WordPress core's bundled React (`wp-element`), so there is
 * no build step and no Node dependency. The dashboard source files are native ES modules loaded
 * through the Script Modules API; configuration (REST root, nonce, capabilities) is printed by a
 * small classic script before the modules run.
 */
class Assets {

	/** Module id of the dashboard entry point (assets/js/app.js). */
	private const ENTRY_MODULE = 'loyal-security-dashboard';

	/** Days after which the Attack Surface Scan result is called out as old (filterable). */
	private const EXPOSURE_STALE_DAYS = 7;

	/** Classic (non-module) scripts in assets/js that are enqueued on their own screens. */
	private const CLASSIC_SCRIPTS = array( 'app.js', '2fa-enroll-prompt.js', 'passkey-login.js', 'uninstall-prompt.js' );

	/** Admin page hook suffixes on which to load the dashboard. */
	private array $page_hooks = array();

	public function register_hooks(): void {
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );
	}

	/**
	 * Record the admin page hooks that should receive the assets.
	 *
	 * @param string ...$hooks Hook suffixes returned by add_menu_page/add_submenu_page.
	 */
	public function register_pages( string ...$hooks ): void {
		$this->page_hooks = array_merge( $this->page_hooks, $hooks );
	}

	/**
	 * @param string $hook Current admin page hook suffix.
	 */
	public function enqueue( string $hook ): void {
		if ( ! in_array( $hook, $this->page_hooks, true ) ) {
			return;
		}

		$ver = LOYALSEC_VERSION;
		$url = LOYALSEC_URL . 'assets/';

		wp_enqueue_style( 'loyalsec-admin', $url . 'css/admin.css', array(), $ver . '.' . (int) filemtime( LOYALSEC_PATH . 'assets/css/admin.css' ) );

		// The Notifications screen: one sheet for its tab bar and one for each tab.
		foreach ( array( 'tabs', 'overview', 'send', 'delivery', 'history' ) as $part ) {
			$css = 'css/notif-' . $part . '.css';
			wp_enqueue_style( 'loyalsec-notif-' . $part, $url . $css, array( 'loyalsec-admin' ), $ver . '.' . (int) filemtime( LOYALSEC_PATH . 'assets/' . $css ) );
		}

		// Vendor: QR code generator (MIT, qrcode-generator by kazuhikoarase).
		wp_enqueue_script( 'loyalsec-qrcode', $url . 'js/vendor/qrcode.js', array(), '1.4.4', true );

		// Classic handle that loads core React (wp-element) and prints the dashboard config
		// (window.LoyalSecurity) before the modules below run.
		wp_register_script( 'loyalsec-app', false, array( 'wp-element', 'wp-i18n', 'loyalsec-qrcode' ), $ver, true );

		// Initial value for the dashboard's wording of its pointers to Pro (see ProGate.js); the
		// dashboard re-reads it from /status/license. Nothing is enabled or disabled by it.
		$tier = 'free';
		try {
			$tier = \LoyalSecurity\Plugin::instance()->container()->make( 'pro_status' )->tier();
		} catch ( \Throwable $e ) {
			$tier = 'free';
		}

		$config = array(
			'root'    => esc_url_raw( rest_url( LOYALSEC_REST_NAMESPACE ) ),
			'nonce'   => wp_create_nonce( 'wp_rest' ),
			'caps'    => array(
				'manage' => \LoyalSecurity\Core\Capabilities::can_manage(),
			),
			'version'     => $ver,
			'assets'      => $url,
			'multisite'   => is_multisite(),
			// The Firewall screen shows its "Checkout protection" card only then (KAN-290).
			'woocommerce' => class_exists( 'WooCommerce' ),
			'telemetry'   => $this->telemetry_state(),
			'tier'        => $tier,
			'brand_name'  => \LoyalSecurity\Support\Brand::name(),
			// A domain that real visitors keep arriving under, offered as a domain alias (null when there is none).
			'domain_alias_suggestion' => class_exists( \LoyalSecurity\Modules\Hardening\DomainAliasSuggester::class ) ? \LoyalSecurity\Modules\Hardening\DomainAliasSuggester::for_dashboard() : null,
			/**
			 * Filters the age, in days, after which the Attack Surface Scan result is shown as old.
			 *
			 * @since 1.6.2
			 *
			 * @param int $days Days (default 7).
			 */
			'exposure_stale_days' => max( 1, (int) apply_filters( 'loyalsec_exposure_stale_days', self::EXPOSURE_STALE_DAYS ) ),
			// Role slug => WordPress's own translated role name, for the 2FA role lists.
			'roles'       => array_map( 'translate_user_role', wp_roles()->get_names() ),
			'upgrade_url'  => admin_url( 'admin.php?page=loyal-security' ) . '#/upgrade',
			'checkout_url' => 'https://licensekit.loyalsecuritywp.com/register',
			'pricing_url'  => 'https://licensekit.loyalsecuritywp.com/pricing',
		);

		wp_add_inline_script(
			'loyalsec-app',
			'window.LoyalSecurity = ' . wp_json_encode( $config ) . ';',
			'before'
		);

		wp_enqueue_script( 'loyalsec-app' );

		$this->enqueue_dashboard_modules( $ver );
	}

	/**
	 * Register every dashboard source file as a script module and enqueue the entry point.
	 *
	 * The modules import each other with relative paths (`./components/App.js`). Each file is
	 * registered under its own URL as the module id, so the import map WordPress prints maps
	 * that URL to the same URL with `?ver=` appended: the browser applies import-map entries to
	 * resolved relative imports too. The version includes each file's modification time, so a
	 * changed file always gets a new URL even when the plugin version does not change.
	 */
	private function enqueue_dashboard_modules( string $ver ): void {
		if ( ! function_exists( 'wp_enqueue_script_module' ) ) {
			return;
		}

		$dir  = LOYALSEC_PATH . 'assets/js/';
		$base = LOYALSEC_URL . 'assets/js/';
		$deps = array();
		$rels = array();
		foreach ( array_merge( \LoyalSecurity\Support\Filesystem::children( $dir, '', '.js', 'file' ), \LoyalSecurity\Support\Filesystem::children( $dir . 'components', '', '.js', 'file' ) ) as $file ) {
			$rel = ltrim( str_replace( '\\', '/', substr( (string) $file, strlen( $dir ) ) ), '/' );
			if ( '' === $rel || in_array( $rel, self::CLASSIC_SCRIPTS, true ) ) {
				continue;
			}
			$id = $base . $rel;
			wp_register_script_module( $id, $id, array(), $ver . '.' . (int) filemtime( (string) $file ) );
			$deps[] = $id;
			$rels[] = $rel;
		}

		$this->add_module_translations( $rels );

		wp_enqueue_script_module( self::ENTRY_MODULE, $base . 'app.js', $deps, $ver . '.' . (int) filemtime( $dir . 'app.js' ) );

		// Print the import map and module tags on this admin screen even on a WordPress
		// version whose Script Modules API does not already do so in wp-admin.
		$modules = wp_script_modules();
		if ( false === has_action( 'admin_print_footer_scripts', array( $modules, 'print_import_map' ) ) ) {
			add_action( 'admin_print_footer_scripts', array( $modules, 'print_import_map' ), 9 );
			add_action( 'admin_print_footer_scripts', array( $modules, 'print_enqueued_script_modules' ) );
		}
	}

	/**
	 * Hand the dashboard modules' translations to wp.i18n before the modules run.
	 *
	 * wp_set_script_translations() only works for classic scripts, and the dashboard is made of
	 * script modules. Translations for JavaScript come as one JSON file per source file, named
	 * after the md5 of the file's path inside the plugin (that is how translate.wordpress.org
	 * language packs ship them). load_script_textdomain() finds that file for a classic handle,
	 * so each module is registered under a throwaway classic handle just for the lookup, then
	 * deregistered: it is never enqueued. The JSON found is printed after the `loyalsec-app`
	 * script, which depends on wp-i18n and runs before the (deferred) modules, so strings in
	 * module-level constants are translated too.
	 *
	 * @param string[] $rels Module paths relative to assets/js/, e.g. `components/App.js`.
	 */
	private function add_module_translations( array $rels ): void {
		$chunks = array();
		foreach ( $rels as $rel ) {
			$handle = 'loyalsec-i18n-' . md5( $rel );
			wp_register_script( $handle, LOYALSEC_URL . 'assets/js/' . $rel, array(), LOYALSEC_VERSION, true );
			$json = load_script_textdomain( $handle, 'loyal-security', LOYALSEC_PATH . 'languages' );
			wp_deregister_script( $handle );
			if ( is_string( $json ) && '' !== $json ) {
				$chunks[] = $json;
			}
		}
		if ( ! $chunks ) {
			return;
		}

		// Same shape as the inline script wp_set_script_translations() prints, once per file.
		// setLocaleData() merges into the domain's existing data, so the files add up.
		wp_add_inline_script(
			'loyalsec-app',
			'( function ( domain, files ) {' .
				'files.forEach( function ( t ) {' .
					'var data = t.locale_data[ domain ] || t.locale_data.messages;' .
					'data[""].domain = domain;' .
					'wp.i18n.setLocaleData( data, domain );' .
				'} );' .
			'} )( "loyal-security", [' . implode( ',', $chunks ) . '] );',
			'after'
		);
	}

	/**
	 * Delete the assets/.htaccess that versions before 1.4.11 generated at runtime (the Script
	 * Modules import map now handles cache-busting). Called once on upgrade.
	 */
	public static function remove_legacy_htaccess(): void {
		$file = LOYALSEC_PATH . 'assets/.htaccess';
		if ( is_file( $file ) ) {
			wp_delete_file( $file );
		}
	}

	/**
	 * Bypass-telemetry consent state for the dashboard. Lets the app raise the first-load
	 * consent modal without an extra round-trip. Mirrors TelemetryController's logic.
	 *
	 * @return array{consent_given:bool,needs_consent:bool}
	 */
	private function telemetry_state(): array {
		$raw     = get_option( 'loyalsec_telemetry_consent', array() );
		$given   = is_array( $raw ) && ! empty( $raw['given'] );
		$ts      = is_array( $raw ) ? (int) ( $raw['timestamp'] ?? 0 ) : 0;
		$version = is_array( $raw ) ? (int) ( $raw['version'] ?? 0 ) : 0;

		$policy = class_exists( \LoyalSecurity\Rest\Controllers\TelemetryController::class )
			? \LoyalSecurity\Rest\Controllers\TelemetryController::POLICY_VERSION
			: 1;

		// Prompt when never answered or answered against an older policy version.
		$needs = ( $ts <= 0 ) || ( $version < $policy );

		return array(
			'consent_given' => $given,
			'needs_consent' => $needs,
		);
	}
}
