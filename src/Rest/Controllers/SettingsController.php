<?php
/**
 * Settings read/write endpoint.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Rest\Controllers;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Rest\AbstractController;
use LoyalSecurity\Core\Settings;
use LoyalSecurity\Modules\Audit\Logger;
use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Firewall\WhitelistRanges;
use WP_REST_Request;

/**
 * Exposes the defaults-merged settings tree and accepts per-module updates. Every change
 * is recorded in the audit log.
 */
class SettingsController extends AbstractController {

	public function register_routes(): void {
		register_rest_route(
			$this->namespace(),
			'/settings',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_settings' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$this->namespace(),
			'/settings/global',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_global' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'update_global' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$this->namespace(),
			'/preferences/view',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_view_preference' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'update_view_preference' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$this->namespace(),
			'/preferences/theme',
			array(
				array(
					'methods'             => 'GET',
					'callback'            => array( $this, 'get_theme_preference' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'update_theme_preference' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$this->namespace(),
			'/settings/batch',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'batch_update' ),
					'permission_callback' => array( $this, 'permission_check' ),
				),
			)
		);

		register_rest_route(
			$this->namespace(),
			'/settings/(?P<module>[a-z0-9_-]+)',
			array(
				array(
					'methods'             => 'POST',
					'callback'            => array( $this, 'update_settings' ),
					'permission_callback' => array( $this, 'permission_check' ),
					'args'                => array(
						'module' => array(
							'required' => true,
							'type'     => 'string',
						),
					),
				),
			)
		);
	}

	public function get_settings( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		/** @var Settings $settings */
		$settings = $this->container->make( 'settings' );
		return $this->ok( $this->mask_all_secrets( $this->without_retired_keys( $settings->all_merged() ) ) );
	}

	/**
	 * Settings that hold a secret (a licence key, an API key). Responses show only the last four
	 * characters behind a run of bullets; a save that sends that masked text back leaves the stored
	 * value alone, so opening a screen and saving never overwrites a key with its own mask.
	 *
	 * @var array<string, string[]>
	 */
	private const SECRET_KEYS = array(
		'threatintel' => array( 'license_key' ),
		'auth'        => array( 'captcha_secret_key' ),
		'hardening'   => array( 'safe_browsing_api_key' ),
	);

	/** The bullets every masked secret starts with. */
	private const MASK = '••••••••';

	/**
	 * A secret as shown in responses: bullets and its last four characters (all bullets when it is that short).
	 *
	 * @param mixed $value Stored value.
	 * @return string '' for an empty value.
	 */
	public static function mask_secret( $value ): string {
		$value = is_string( $value ) ? $value : '';
		if ( '' === $value ) {
			return '';
		}
		return self::MASK . ( strlen( $value ) > 8 ? substr( $value, -4 ) : '' );
	}

	/**
	 * Whether a submitted value is exactly the masked text this controller sends out for the stored secret
	 * (so it means "unchanged").
	 *
	 * @param mixed $value  Submitted value.
	 * @param mixed $stored Stored secret.
	 */
	private static function is_unchanged_mask( $value, $stored ): bool {
		return is_string( $value ) && '' !== $value && self::mask_secret( $stored ) === $value;
	}

	/**
	 * A submitted secret that starts with the bullets but is not the mask of the stored one: a key typed or
	 * pasted into a field that still showed the mask. Saving it would either keep the old key while saying "saved"
	 * or store the bullets, so the save is refused and the owner is told to clear the field first.
	 *
	 * @param string              $module Module id.
	 * @param array<string,mixed> $values Submitted values of that module.
	 * @param Settings            $settings Settings.
	 * @return \WP_Error|null
	 */
	private function check_secrets( string $module, array $values, $settings ) {
		foreach ( self::SECRET_KEYS[ $module ] ?? array() as $key ) {
			// Keys the plugin keeps itself are never written here, so a stale masked copy of one is no conflict.
			if ( in_array( $key, self::INTERNAL_KEYS[ $module ] ?? array(), true ) ) {
				continue;
			}
			// Any bullet inside the value means the hidden text was edited, not a real key.
			if ( ! array_key_exists( $key, $values ) || ! is_string( $values[ $key ] ) || false === strpos( $values[ $key ], '•' ) ) {
				continue;
			}
			if ( ! self::is_unchanged_mask( $values[ $key ], $settings->get( $module, $key, '' ) ) ) {
				return $this->fail( 'loyalsec_masked_secret', __( 'A secret key field still holds the hidden text. Clear the field, then paste the full key.', 'loyal-security' ), 400 );
			}
		}
		return null;
	}

	/**
	 * Mask every secret of one module's settings.
	 *
	 * @param string              $module Module id.
	 * @param array<string,mixed> $values That module's settings.
	 * @return array<string,mixed>
	 */
	private function mask_secrets( string $module, array $values ): array {
		foreach ( self::SECRET_KEYS[ $module ] ?? array() as $key ) {
			if ( array_key_exists( $key, $values ) ) {
				$values[ $key ] = self::mask_secret( $values[ $key ] );
			}
		}
		return $values;
	}

	/**
	 * Mask every secret of the merged settings of all modules.
	 *
	 * @param array<string, array<string, mixed>> $merged All settings.
	 * @return array<string, array<string, mixed>>
	 */
	private function mask_all_secrets( array $merged ): array {
		foreach ( array_keys( self::SECRET_KEYS ) as $module ) {
			if ( isset( $merged[ $module ] ) && is_array( $merged[ $module ] ) ) {
				$merged[ $module ] = $this->mask_secrets( $module, $merged[ $module ] );
			}
		}
		return $merged;
	}

	/**
	 * Settings that earlier versions defined and this version no longer uses. Values saved by an
	 * earlier version stay in the stored option (nothing is deleted) but are not shown or
	 * editable in the Settings screen.
	 *
	 * @var array<string, string[]>
	 */
	/**
	 * Bookkeeping the plugin maintains itself inside the settings option. The dashboard sends a
	 * whole module back on save, these included, so a save must leave them as they are: writing
	 * the browser's copy back once turned `auto_whitelist_ips` (IP => time) into a bare list of
	 * times, losing every IP. `license_key` is set by the Pro plugin through its own endpoint.
	 *
	 * @var array<string, string[]>
	 */
	private const INTERNAL_KEYS = array(
		'firewall'    => array( 'auto_whitelist_ips' ),
		'threatintel' => array( 'feed_versions', 'patch_gap_notified', 'last_sync', 'license_key' ),
	);

	private const RETIRED_KEYS = array(
		'firewall'      => array(
			'cloudflare_token',
			'cloudflare_zone_id',
			'cloudflare_sync',
			'geo_escalation_enabled',
			'geo_escalation_threshold',
			'geo_escalation_window_hours',
			'geo_escalation_block_hours',
		),
		'scanner'       => array( 'auto_quarantine', 'scan_schedule', 'scan_schedule_enabled' ),
		'notifications' => array(
			'webhook_enabled',
			'webhook_url',
			'webhook_min_severity',
			'pagerduty_enabled',
			'pagerduty_routing_key',
			'pagerduty_min_severity',
			'opsgenie_enabled',
			'opsgenie_api_key',
			'opsgenie_min_severity',
		),
	);

	/**
	 * @param array<string, array<string, mixed>> $merged
	 * @return array<string, array<string, mixed>>
	 */
	private function without_retired_keys( array $merged ): array {
		foreach ( self::RETIRED_KEYS as $module => $keys ) {
			if ( isset( $merged[ $module ] ) ) {
				$merged[ $module ] = array_diff_key( $merged[ $module ], array_flip( $keys ) );
			}
		}
		return $merged;
	}

	/**
	 * Read plugin-wide (non-module) settings stored as standalone WP options.
	 */
	public function get_global( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		return $this->ok(
			array(
				'delete_on_uninstall' => (bool) get_option( 'loyalsec_delete_on_uninstall', false ),
			)
		);
	}

	/**
	 * Persist plugin-wide settings. Only recognised keys are accepted.
	 */
	public function update_global( WP_REST_Request $request ) {
		$params = $request->get_json_params();
		if ( ! is_array( $params ) ) {
			$params = array();
		}

		if ( array_key_exists( 'delete_on_uninstall', $params ) ) {
			update_option( 'loyalsec_delete_on_uninstall', (bool) $params['delete_on_uninstall'], false );
		}

		return $this->ok(
			array(
				'delete_on_uninstall' => (bool) get_option( 'loyalsec_delete_on_uninstall', false ),
			)
		);
	}

	/** Per-admin-account (not per-site) preference — deliberately user_meta rather than a
	 *  site-wide option, so an agency operator and the site owner can each see the dashboard
	 *  at the density that suits them without fighting over one shared setting. Mirrors the
	 *  existing user_meta pattern used by the Auth modules (passkeys, trusted devices, 2FA
	 *  grace period) rather than introducing a new storage abstraction. */
	private const VIEW_META_KEY = 'loyalsec_ui_view';

	/**
	 * Read the current admin's Basic/Advanced dashboard view preference.
	 */
	public function get_view_preference() {
		$view = get_user_meta( get_current_user_id(), self::VIEW_META_KEY, true );
		return $this->ok( array( 'view' => 'basic' === $view ? 'basic' : 'advanced' ) );
	}

	/**
	 * Save the current admin's Basic/Advanced dashboard view preference.
	 */
	public function update_view_preference( WP_REST_Request $request ) {
		$view = 'basic' === $request->get_param( 'view' ) ? 'basic' : 'advanced';
		update_user_meta( get_current_user_id(), self::VIEW_META_KEY, $view );
		return $this->ok( array( 'view' => $view ) );
	}

	/** Per-admin light/dark/system display preference for the plugin UI only — independent of
	 *  both the visitor's OS setting and WordPress core's own admin color scheme, so a user can
	 *  explicitly override either of those just for this app. Same user_meta pattern as the
	 *  Basic/Advanced view preference above. */
	private const THEME_META_KEY = 'loyalsec_theme';
	private const VALID_THEMES   = array( 'system', 'light', 'dark' );

	/**
	 * Read the current admin's light/dark/system theme preference.
	 */
	public function get_theme_preference() {
		$theme = get_user_meta( get_current_user_id(), self::THEME_META_KEY, true );
		return $this->ok( array( 'theme' => in_array( $theme, self::VALID_THEMES, true ) ? $theme : 'system' ) );
	}

	/**
	 * Save the current admin's light/dark/system theme preference.
	 */
	public function update_theme_preference( WP_REST_Request $request ) {
		$theme = $request->get_param( 'theme' );
		$theme = in_array( $theme, self::VALID_THEMES, true ) ? $theme : 'system';
		update_user_meta( get_current_user_id(), self::THEME_META_KEY, $theme );
		return $this->ok( array( 'theme' => $theme ) );
	}

	/**
	 * Apply settings for multiple modules in one request.
	 *
	 * Accepts { settings: { module: { key: value } } }. Each module is validated against its
	 * known defaults (same whitelist as single-module save); unknown modules are skipped
	 * silently so the onboarding wizard never hard-fails on a missing module.
	 */
	public function batch_update( WP_REST_Request $request ) {
		/** @var Settings $settings */
		$settings = $this->container->make( 'settings' );
		$params   = $request->get_json_params();
		$values   = ( isset( $params['settings']['notifications'] ) && is_array( $params['settings']['notifications'] ) ) ? $params['settings']['notifications'] : null;
		if ( null === $values ) {
			return $this->apply_batch( $request );
		}
		return $this->with_settings_held(
			$values,
			$settings,
			function () use ( $request ) {
				return $this->apply_batch( $request );
			}
		);
	}

	private function apply_batch( WP_REST_Request $request ) {
		/** @var Settings $settings */
		$settings = $this->container->make( 'settings' );
		$params   = $request->get_json_params();
		$modules  = ( isset( $params['settings'] ) && is_array( $params['settings'] ) ) ? $params['settings'] : array();

		if ( empty( $modules ) ) {
			return $this->fail( 'loyalsec_empty_batch', __( 'No settings provided.', 'loyal-security' ), 422 );
		}

		// The allowed-IP list is checked first for the whole batch: a refused range applies nothing (KAN-159).
		foreach ( $modules as $module => $values ) {
			if ( is_string( $module ) && is_array( $values ) ) {
				$refusal = $this->check_whitelist( $module, $values ) ?? $this->check_domain_aliases( $module, $values ) ?? $this->check_recipients( $module, $values, $settings );
				if ( null !== $refusal ) {
					return $refusal;
				}
				$modules[ $module ] = $values;
			}
		}

		foreach ( $modules as $module => $values ) {
			if ( is_string( $module ) && is_array( $values ) ) {
				$conflict = $this->check_secrets( $module, $values, $settings );
				if ( null !== $conflict ) {
					return $conflict;
				}
			}
		}

		$applied = array();
		foreach ( $modules as $module => $values ) {
			if ( ! is_string( $module ) || ! is_array( $values ) ) {
				continue;
			}
			$known   = $settings->for_module( $module );
			$retired = array_merge( self::RETIRED_KEYS[ $module ] ?? array(), self::INTERNAL_KEYS[ $module ] ?? array() );
			if ( empty( $known ) ) {
				continue; // unknown module id — skip silently
			}
			$cleaned = array();
			foreach ( $values as $key => $value ) {
				// Keys the plugin keeps itself (and the retired ones) are never written through this route.
				if ( array_key_exists( $key, $known ) && ! in_array( $key, $retired, true )
					&& ! ( in_array( $key, self::SECRET_KEYS[ $module ] ?? array(), true ) && self::is_unchanged_mask( $value, $known[ $key ] ) ) ) {
					$cleaned[ $key ] = $this->coerce_setting( $module, $key, $known[ $key ], $value );
				}
			}
			if ( ! empty( $cleaned ) ) {
				$cleaned = $this->unmute_levelled( $module, $cleaned, $settings );
				$settings->update_module( $module, $cleaned );
				$applied[ $module ] = array_keys( $cleaned );
			}
		}

		if ( empty( $applied ) ) {
			return $this->fail( 'loyalsec_no_valid_keys', __( 'No recognised settings were provided.', 'loyal-security' ), 422 );
		}

		/** @var Logger $logger */
		$logger = $this->container->make( 'logger' );
		$logger->log( EventCatalog::SETTING_CHANGED, array( 'batch' => true, 'modules' => $applied ) );

		return $this->ok( array( 'applied' => $applied ) );
	}

	public function update_settings( WP_REST_Request $request ) {
		/** @var Settings $settings */
		$settings = $this->container->make( 'settings' );
		$module   = (string) $request['module'];

		$values = $request->get_json_params();
		if ( ! is_array( $values ) ) {
			$values = $request->get_params();
			unset( $values['module'] );
		}
		if ( 'notifications' !== $module ) {
			return $this->apply_settings( $module, $values, $settings );
		}
		return $this->with_settings_held(
			$values,
			$settings,
			function () use ( $module, $values, $settings ) {
				return $this->apply_settings( $module, $values, $settings );
			}
		);
	}

	/** The notification settings that say who gets what: a save of one of them can name the revision it was made from. */
	private const RECIPIENT_KEYS = array( 'email_to', 'main_levels', 'main_categories', 'recipients', 'main_language' );

	/**
	 * One save of the notification settings at a time, made from what is stored now: two at once would otherwise both
	 * start from the same copy and the second would drop what the first added. A save of the recipients that names a
	 * revision (`recipients_rev`) which is no longer the stored one is refused; its answer carries the new one.
	 *
	 * @param array<string,mixed> $values   Submitted notification values.
	 * @param Settings            $settings Settings.
	 * @param callable            $save     Does the save and returns its response.
	 * @return mixed The response, or a 409.
	 */
	private function with_settings_held( array $values, $settings, callable $save ) {
		global $wpdb;
		$lock  = 'loyalsec_ntf_' . md5( DB_NAME . $wpdb->options );
		$quiet = $wpdb->suppress_errors( true );
		// A database that has no named locks answers with nothing: the save then goes on as before.
		$held = (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK( %s, %d )', $lock, 5 ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a lock, not data.
		$wpdb->suppress_errors( $quiet );
		if ( '0' === $held ) {
			return $this->fail( 'loyalsec_settings_busy', __( 'The notification settings are being saved by someone else. Nothing was saved: try again in a moment.', 'loyal-security' ), 409 );
		}
		try {
			if ( method_exists( $settings, 'refresh_cache' ) ) {
				wp_cache_delete( 'alloptions', 'options' );
				wp_cache_delete( LOYALSEC_OPTION_SETTINGS, 'options' );
				wp_cache_delete( 'notoptions', 'options' );
				$settings->refresh_cache( null, get_option( LOYALSEC_OPTION_SETTINGS, array() ) );
			}
			$recipients = \LoyalSecurity\Modules\Notifications\Recipients::class;
			$named      = isset( $values['recipients_rev'] ) && array_intersect( self::RECIPIENT_KEYS, array_keys( $values ) ) && method_exists( $recipients, 'revision' );
			if ( $named && $recipients::revision( $settings->for_module( 'notifications' ) ) !== $values['recipients_rev'] ) {
				return $this->fail( 'loyalsec_recipients_conflict', __( 'The recipients were changed elsewhere in the meantime, so nothing was saved. Load them again and repeat your change.', 'loyal-security' ), 409 );
			}
			$response = $save();
			if ( $named && $response instanceof \WP_REST_Response ) {
				$body = $response->get_data();
				if ( is_array( $body['data'] ?? null ) ) {
					$body['data']['recipients_rev'] = $recipients::revision( $settings->for_module( 'notifications' ) );
					$response->set_data( $body );
				}
			}
			return $response;
		} finally {
			if ( '1' === $held ) {
				$wpdb->query( $wpdb->prepare( 'SELECT RELEASE_LOCK( %s )', $lock ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a lock, not data.
			}
		}
	}

	private function apply_settings( string $module, array $values, $settings ) {
		// The firewall's allowed-IP list: ranges are checked and normalised, a refused one is a 400 (KAN-159).
		$refusal = $this->check_whitelist( $module, $values ) ?? $this->check_domain_aliases( $module, $values ) ?? $this->check_recipients( $module, $values, $settings );
		if ( null !== $refusal ) {
			return $refusal;
		}

		$conflict = $this->check_secrets( $module, $values, $settings );
		if ( null !== $conflict ) {
			return $conflict;
		}

		// Only allow keys that already exist in the module's defaults (whitelist).
		$known   = $settings->for_module( $module );
		$retired = array_merge( self::RETIRED_KEYS[ $module ] ?? array(), self::INTERNAL_KEYS[ $module ] ?? array() );
		$cleaned = array();
		foreach ( $values as $key => $value ) {
			if ( array_key_exists( $key, $known ) && ! in_array( $key, $retired, true )
				&& ! ( in_array( $key, self::SECRET_KEYS[ $module ] ?? array(), true ) && self::is_unchanged_mask( $value, $known[ $key ] ) ) ) {
				$cleaned[ $key ] = $this->coerce_setting( $module, $key, $known[ $key ], $value );
			}
		}

		if ( empty( $cleaned ) ) {
			return $this->fail( 'loyalsec_no_valid_keys', __( 'No recognised settings were provided.', 'loyal-security' ), 422 );
		}

		$cleaned = $this->unmute_levelled( $module, $cleaned, $settings );
		$settings->update_module( $module, $cleaned );

		/** @var Logger $logger */
		$logger = $this->container->make( 'logger' );
		$logger->log( EventCatalog::SETTING_CHANGED, array( 'module' => $module, 'keys' => array_keys( $cleaned ) ) );

		// Same view as GET /settings: retired settings never come back, secrets stay masked.
		$shown = $this->without_retired_keys( array( $module => $settings->for_module( $module ) ) );
		return $this->ok( $this->mask_secrets( $module, $shown[ $module ] ) );
	}

	/**
	 * Check the firewall's allowed-IP list when one is submitted: every CIDR range must be within the floor the
	 * matcher enforces (IPv4 /16, IPv6 /32), is stored with its host bits cleared, and at most 50 are kept
	 * ({@see WhitelistRanges}). Plain entries pass as typed. The normalised list replaces the submitted one.
	 *
	 * @param string               $module Module id.
	 * @param array<string,mixed> &$values Submitted values of that module.
	 * @return WP_Error|null A 400 naming the entry, or null.
	 */
	private function check_whitelist( string $module, array &$values ) {
		if ( 'firewall' !== $module || ! array_key_exists( 'ip_whitelist', $values ) || ! is_array( $values['ip_whitelist'] ) ) {
			return null;
		}
		$res = WhitelistRanges::check_list( $values['ip_whitelist'] );
		if ( null !== $res['error'] ) {
			return $this->fail( 'loyalsec_bad_whitelist', $res['message'], 400 );
		}
		$values['ip_whitelist'] = $res['list'];
		return null;
	}

	/**
	 * Check the hardening Domain aliases when submitted: each entry must be a host name (optionally
	 * "*." first) or an IPv4 address; a pasted scheme or trailing slash is dropped, and the cleaned,
	 * de-duplicated list replaces the submitted one. A refused entry is a 400 naming it.
	 *
	 * @param string               $module Module id.
	 * @param array<string,mixed> &$values Submitted values of that module.
	 * @return WP_Error|null
	 */
	private function check_domain_aliases( string $module, array &$values ) {
		if ( 'hardening' !== $module || ! array_key_exists( 'domain_aliases', $values ) ) {
			return null;
		}
		if ( ! is_array( $values['domain_aliases'] ) ) {
			return $this->fail( 'loyalsec_bad_domain_alias', __( 'Domain aliases must be a list of domain names.', 'loyal-security' ), 400 );
		}
		$res = \LoyalSecurity\Modules\Hardening\HostHeaderGuard::normalise_aliases( $values['domain_aliases'] );
		if ( null !== $res['error'] ) {
			return $this->fail(
				'loyalsec_bad_domain_alias',
				sprintf(
					/* translators: %s: the entry the user typed that is not a domain name. */
					__( '"%s" is not a domain name. Enter one domain per line, such as old-example.com or *.example.net, without a path.', 'loyal-security' ),
					$res['error']
				),
				400
			);
		}
		$values['domain_aliases'] = $res['list'];
		return null;
	}

	/**
	 * Check the notification recipients: the main address must be usable (it is where everything nobody else takes goes),
	 * the additional list is validated as a whole, and the main recipient's levels and categories are limited to known
	 * ones. A value that is not what it should be is refused or left as it is, never stored as "nothing".
	 *
	 * @param string              $module   Module id.
	 * @param array<string,mixed> &$values  Submitted values of that module.
	 * @param Settings            $settings Settings.
	 * @return WP_Error|null A 400 or 409, or null.
	 */
	private function check_recipients( string $module, array &$values, $settings ) {
		if ( 'notifications' !== $module || ! class_exists( \LoyalSecurity\Modules\Notifications\Recipients::class ) ) {
			return null;
		}
		$recipients = \LoyalSecurity\Modules\Notifications\Recipients::class;
		$categories = array_keys( \LoyalSecurity\Modules\Notifications\Registry::categories() );
		$stored     = (string) $settings->get( 'notifications', 'email_to', '' );
		$to         = $stored;

		if ( array_key_exists( 'email_to', $values ) ) {
			$to = is_string( $values['email_to'] ) ? trim( $values['email_to'] ) : '';
			if ( $to !== $stored && ( ! is_string( $values['email_to'] ) || ! $recipients::valid_main( $to ) ) ) {
				return $this->fail( 'loyalsec_bad_recipient', __( 'The recipient email is not an email address.', 'loyal-security' ), 400 );
			}
			$values['email_to'] = $to;
		}
		// Who gets which alerts, and what is muted or unticked, is saved by itself. A write of the whole module (a screen
		// loaded earlier) may hold the lists as they were then, so they are left out of it.
		if ( isset( $values['enabled'], $values['email_enabled'], $values['digest_frequency'] ) ) {
			// The categories are also a field of that screen, so a difference is refused out loud and not dropped:
			// saying "saved" for a choice that was not stored would mislead.
			if ( is_array( $values['email_categories'] ?? null ) ) {
				$sent = self::names( $values['email_categories'] );
				$kept = self::names( (array) $settings->get( 'notifications', 'email_categories', array() ) );
				sort( $sent );
				sort( $kept );
				if ( $sent !== $kept ) {
					return $this->fail( 'loyalsec_stale_categories', __( 'Email categories are chosen on the Notifications screen. Nothing was saved: reload this screen, then save your other changes.', 'loyal-security' ), 409 );
				}
			}
			unset( $values['recipients'], $values['main_levels'], $values['main_categories'], $values['main_language'], $values['muted_events'], $values['email_categories'], $values['levels'] );
		}
		if ( array_key_exists( 'levels', $values ) ) {
			$refusal = $this->check_levels( $values );
			if ( null !== $refusal ) {
				return $refusal;
			}
		}
		// A screen that does not send languages keeps the stored ones.
		if ( array_key_exists( 'recipients', $values ) && method_exists( $recipients, 'keep_languages' ) ) {
			$values['recipients'] = $recipients::keep_languages( $values['recipients'], $settings->get( 'notifications', 'recipients', array() ) );
		}
		// An unchanged list is not judged again.
		if ( array_key_exists( 'recipients', $values ) && $values['recipients'] !== $settings->get( 'notifications', 'recipients', array() ) ) {
			$res = $recipients::clean( $values['recipients'], '' !== $to ? $to : (string) get_option( 'admin_email' ), $categories );
			if ( '' !== $res['error'] ) {
				return $this->fail( 'loyalsec_bad_recipient', $res['error'], 400 );
			}
			$values['recipients'] = $res['list'];
		}
		foreach ( array( 'main_levels' => $recipients::LEVELS, 'main_categories' => $categories ) as $key => $known ) {
			if ( ! array_key_exists( $key, $values ) ) {
				continue;
			}
			if ( is_array( $values[ $key ] ) ) {
				$values[ $key ] = array_values( array_intersect( $known, array_filter( $values[ $key ], 'is_string' ) ) );
			} else {
				unset( $values[ $key ] );
			}
		}
		return null;
	}

	/**
	 * Check the delivery levels: a map of `cat:<category>`, `grp:<category>/<group>` or `type:<type>` to urgent, summary
	 * or dashboard, which replaces the stored one. null means not set. Anything else is refused.
	 *
	 * @param array<string,mixed> &$values Submitted notification values.
	 * @return WP_Error|null A 400, or null.
	 */
	private function check_levels( array &$values ) {
		if ( ! method_exists( \LoyalSecurity\Modules\Notifications\Registry::class, 'clean_levels' ) ) {
			unset( $values['levels'] ); // An update is replacing the files.
			return null;
		}
		$bad  = $this->fail( 'loyalsec_bad_levels', __( 'The alert levels could not be read.', 'loyal-security' ), 400 );
		$tree = \LoyalSecurity\Modules\Notifications\Registry::categories();
		$sent = $values['levels'];
		if ( ! is_array( $sent ) || count( $sent ) > 500 ) {
			return $bad;
		}
		$levels = array();
		foreach ( $sent as $key => $level ) {
			if ( null === $level ) {
				continue;
			}
			// A type nobody registers right now is kept: its add-on may be switched off.
			$known = preg_match( '#^(?:cat:([a-z]+)|grp:([a-z]+)/([a-z]+)|type:[a-z0-9_.]{1,64})\z#', (string) $key, $m )
				&& ( empty( $m[1] ) || isset( $tree[ $m[1] ] ) )
				&& ( empty( $m[2] ) || isset( $tree[ $m[2] ]['groups'][ $m[3] ] ) );
			if ( ! $known || ! in_array( $level, \LoyalSecurity\Modules\Notifications\Registry::LEVELS, true ) ) {
				return $bad;
			}
			$levels[ $key ] = $level;
		}
		$values['levels'] = $levels;
		return null;
	}

	/**
	 * A type whose own level is set to send it is not muted any more. One that is muted by default goes back to being a
	 * default mute, so that "not set" later means the default again.
	 *
	 * @param string              $module   Module id.
	 * @param array<string,mixed> $cleaned  Values about to be stored.
	 * @param Settings            $settings Settings.
	 * @return array<string,mixed>
	 */
	private function unmute_levelled( string $module, array $cleaned, $settings ): array {
		if ( 'notifications' !== $module || empty( $cleaned['levels'] ) || ! is_array( $cleaned['levels'] ) ) {
			return $cleaned;
		}
		$stored     = $settings->for_module( 'notifications' );
		$muted      = (array) ( $cleaned['muted_events'] ?? $stored['muted_events'] ?? array() );
		$summary    = (array) ( $stored['summary_events'] ?? array() );
		$by_default = \LoyalSecurity\Modules\Notifications\NotificationsModule::default_muted_events();
		foreach ( $cleaned['levels'] as $key => $level ) {
			$type = 0 === strpos( (string) $key, 'type:' ) ? substr( (string) $key, 5 ) : '';
			if ( 'dashboard' === $level || ! in_array( $type, $muted, true ) ) {
				continue;
			}
			if ( ! in_array( $type, $by_default, true ) ) {
				$muted                   = array_values( array_diff( $muted, array( $type ) ) );
				$cleaned['muted_events'] = $muted;
			} elseif ( ! in_array( $type, $summary, true ) ) {
				$summary[]                 = $type;
				$cleaned['summary_events'] = array_values( $summary );
			}
		}
		return $cleaned;
	}

	/**
	 * Coerce one submitted setting, with the range rules of the few that have them. The CSP
	 * readiness periods are clamped here as well as on the CSP screen's own route (and again when
	 * they are read), so a value written through this generic route can never be 0 or absurd; a
	 * value that is not a number leaves the stored one alone.
	 *
	 * @param string $module  Module id.
	 * @param string $key     Setting key.
	 * @param mixed  $current Current (or default) value.
	 * @param mixed  $value   Submitted value.
	 * @return mixed
	 */
	private function coerce_setting( string $module, string $key, $current, $value ) {
		// Cleaned as a whole by check_recipients().
		if ( 'notifications' === $module && in_array( $key, array( 'recipients', 'main_levels', 'main_categories', 'levels' ), true ) ) {
			return is_array( $value ) ? $value : $current;
		}
		// Kept by the mute route only: the screen posts its whole settings object, stale copies included.
		if ( 'notifications' === $module && 'summary_events' === $key ) {
			return $current;
		}
		if ( 'notifications' === $module && 'digest_frequency' === $key ) {
			return in_array( $value, array( 'hourly', '6hours', 'daily', 'weekly' ), true ) ? $value : $current;
		}
		if ( 'notifications' === $module && in_array( $key, array( 'digest_time', 'quiet_start', 'quiet_end' ), true ) ) {
			return is_string( $value ) && preg_match( '/^([01]\d|2[0-3]):[0-5]\d\z/', $value ) ? $value : $current;
		}
		if ( 'notifications' === $module && 'email_min_severity' === $key ) {
			return is_numeric( $value ) && in_array( (int) $value, array( 10, 20, 30, 40 ), true ) ? (int) $value : $current;
		}
		// Kept inside their ranges; 0 for the hourly limit means no limit.
		if ( 'notifications' === $module && 'throttle_max' === $key ) {
			return is_numeric( $value ) ? max( 0, min( 1000, (int) $value ) ) : $current;
		}
		if ( 'notifications' === $module && 'throttle_window' === $key ) {
			return is_numeric( $value ) ? max( MINUTE_IN_SECONDS, min( DAY_IN_SECONDS, (int) $value ) ) : $current;
		}
		// Never less than a day: a 0 typed to mean "keep everything" must not empty the history.
		if ( 'notifications' === $module && 'history_retention_days' === $key ) {
			return is_numeric( $value ) && (int) $value >= 1 ? min( 3650, (int) $value ) : $current;
		}
		if ( 'notifications' === $module && in_array( $key, array( 'muted_events', 'email_categories' ), true ) ) {
			return is_array( $value ) ? self::names( $value ) : $current;
		}
		// Not used any more; kept as stored.
		if ( 'notifications' === $module && 'routing_rules' === $key ) {
			return $current;
		}
		if ( 'notifications' === $module && 'digest_day' === $key ) {
			return is_numeric( $value ) && (int) $value >= 1 && (int) $value <= 7 ? (int) $value : $current;
		}
		if ( 'notifications' === $module && 'surge_threshold' === $key ) {
			return is_numeric( $value ) ? max( 0, min( 100000, (int) $value ) ) : $current;
		}
		// The timings, inside the bounds they are read with ({@see \LoyalSecurity\Modules\Notifications\Center}).
		if ( 'notifications' === $module && defined( '\LoyalSecurity\Modules\Notifications\Center::NUMBERS' ) ) {
			$numbers = \LoyalSecurity\Modules\Notifications\Center::NUMBERS;
			if ( isset( $numbers[ $key ] ) ) {
				return is_numeric( $value ) ? max( $numbers[ $key ][1], min( $numbers[ $key ][2], (int) $value ) ) : $current;
			}
			$choices = \LoyalSecurity\Modules\Notifications\Center::CHOICES;
			if ( isset( $choices[ $key ] ) ) {
				return in_array( $value, $choices[ $key ], true ) ? $value : $current;
			}
		}
		if ( 'notifications' === $module && 'main_language' === $key && method_exists( \LoyalSecurity\Modules\Notifications\Recipients::class, 'language' ) ) {
			return '' === $value || '' !== \LoyalSecurity\Modules\Notifications\Recipients::language( $value ) ? $value : $current;
		}
		if ( 'csp' === $module && in_array( $key, array( 'cooldown_hours', 'enforce_ready_days' ), true ) ) {
			if ( ! \LoyalSecurity\Modules\Csp\CspModule::is_window_input( $value ) ) {
				return $current;
			}
			return 'cooldown_hours' === $key
				? \LoyalSecurity\Modules\Csp\CspModule::normalise_quiet_hours( $value )
				: \LoyalSecurity\Modules\Csp\CspModule::normalise_enforce_days( $value );
		}
		// The firewall's volume limits are kept inside their ranges the same way (KAN-216).
		if ( 'firewall' === $module && \LoyalSecurity\Modules\Firewall\FirewallLimits::is_limit( $key ) ) {
			return \LoyalSecurity\Modules\Firewall\FirewallLimits::is_input( $value ) ? \LoyalSecurity\Modules\Firewall\FirewallLimits::clamp( $key, $value ) : $current;
		}
		// The CSP report limits are kept inside their ranges; a value that is not a number leaves the stored one alone.
		if ( 'csp' === $module && \LoyalSecurity\Modules\Csp\CspLimits::is_limit( $key ) ) {
			return \LoyalSecurity\Modules\Csp\CspLimits::is_input( $value ) ? \LoyalSecurity\Modules\Csp\CspLimits::clamp( $key, $value ) : $current;
		}
		// The browser check is off, shadow or on; anything else leaves the stored mode alone (KAN-218).
		if ( 'firewall' === $module && 'challenge_mode' === $key ) {
			return is_string( $value ) && in_array( $value, \LoyalSecurity\Waf\Challenge::MODES, true ) ? $value : $current;
		}
		// Checkout protection is off, shadow or on; anything else leaves the stored mode alone (KAN-289).
		if ( 'firewall' === $module && 'checkout_guard_mode' === $key ) {
			return is_string( $value ) && in_array( $value, array( 'off', 'shadow', 'on' ), true ) ? $value : $current;
		}
		if ( 'firewall' === $module && 'login_stuffing_mode' === $key ) {
			return is_string( $value ) && in_array( $value, array( 'off', 'shadow', 'on' ), true ) ? $value : $current;
		}
		// The filter cap is stored as it is enforced (4 to 500), so the screen never shows a value
		// the firewall does not use.
		if ( 'firewall' === $module && 'filter_cap_max' === $key ) {
			return is_numeric( $value ) ? \LoyalSecurity\Modules\Firewall\FirewallModule::filter_cap_limit( (int) $value ) : $current;
		}
		return $this->coerce( $current, $value );
	}

	/**
	 * A list of event types or category names: each once, only what such a name can hold, and not endless.
	 *
	 * @param array<mixed> $values Submitted list.
	 * @return string[]
	 */
	private static function names( array $values ): array {
		$out = array();
		foreach ( $values as $value ) {
			if ( is_string( $value ) && preg_match( '/^[a-z0-9_.\-]{1,80}\z/', $value ) ) {
				$out[ $value ] = $value;
			}
			if ( count( $out ) >= 500 ) {
				break;
			}
		}
		return array_values( $out );
	}

	/**
	 * Coerce an incoming value to the type of the existing default to avoid type drift.
	 *
	 * @param mixed $current Existing value (defines target type).
	 * @param mixed $value   Incoming value.
	 * @return mixed
	 */
	private function coerce( $current, $value ) {
		if ( is_bool( $current ) ) {
			return (bool) $value;
		}
		if ( is_int( $current ) ) {
			return (int) $value;
		}
		if ( is_float( $current ) ) {
			return (float) $value;
		}
		if ( is_array( $current ) ) {
			if ( ! is_array( $value ) ) {
				return array();
			}
			// A list (IPs, paths, …) is re-indexed; a map (e.g. per-bot overrides keyed by id)
			// keeps its keys, which array_values() used to throw away.
			$is_list = array_keys( $value ) === range( 0, count( $value ) - 1 );
			return ( $is_list || array() === $value ) ? array_values( $value ) : $value;
		}
		return is_scalar( $value ) ? (string) $value : '';
	}
}
