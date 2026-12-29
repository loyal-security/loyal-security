<?php
/**
 * The details list of an alert: what was recorded, in words.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

/**
 * Only the keys listed here are shown. Everything else (internal ids, batch numbers, flags of the machinery) stays in the
 * Audit Log, which has the full record.
 */
final class EventDetails {

	/** Files or names listed in one row or list. */
	private const LIST_MAX = 10;

	/** Keys whose value is a list of file paths. */
	private const PATH_LISTS = array( 'paths' );

	/** Keys with text somebody else may have written, where a bare domain is made unclickable too. */
	private const DOMAIN_KEYS = array( 'title', 'preview', 'sample', 'note', 'message', 'detail', 'reason', 'error', 'user_agent', 'ua', 'subject', 'name', 'label', 'url', 'uri', 'location', 'host', 'dest_host', 'ref_host', 'origin', 'request_host', 'domain', 'sites' );

	/**
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Event context.
	 * @param array<string, mixed> $row     The event row, for who did it; empty when the line is part of a list.
	 * @return array<int, array{label:string, value:string}>
	 */
	public static function facts( string $type, array $context, array $row = array() ): array {
		$out = array();
		$add = static function ( string $label, string $value ) use ( &$out ): void {
			if ( '' !== $value ) {
				$out[] = array( 'label' => $label, 'value' => self::cut( $value ) );
			}
		};

		$actor = (int) ( $row['user_id'] ?? 0 );
		if ( $actor > 0 ) {
			$signin = 0 === strpos( $type, 'auth.' ) || 0 === strpos( $type, 'intel.travel' );
			$add( $signin ? __( 'Account', 'loyal-security' ) : __( 'Done by', 'loyal-security' ), self::person( $actor ) );
		}

		$option = (string) ( $context['option'] ?? '' );
		$labels = self::labels();
		foreach ( $context as $key => $value ) {
			$key = (string) $key;
			if ( 'user_id' === $key || 'profile_update' === $key ) {
				// The account acted on. Named once, when it is not the one who acted.
				if ( (int) $value !== $actor && (int) $value > 0 ) {
					$add( __( 'Account', 'loyal-security' ), self::person( (int) $value ) );
				}
				continue;
			}
			// The seal alert says in words how many ranges are affected.
			if ( 'problems' === $key && 'audit.tamper_detected' === $type ) {
				continue;
			}
			if ( 'ip' === $key && '' !== (string) ( $row['ip'] ?? '' ) && $value === $row['ip'] ) {
				continue; // The email has its own row for it.
			}
			if ( 'current_ip' === $key && $value === ( $row['ip'] ?? null ) ) {
				continue;
			}
			// Said only when something went wrong.
			if ( ( 'scan_incomplete' === $key && ! $value ) || ( 'ok' === $key && $value ) ) {
				continue;
			}
			if ( 'ok' === $key ) {
				$add( $labels[ $key ], __( 'no', 'loyal-security' ) );
				continue;
			}
			if ( ! isset( $labels[ $key ] ) || null === $value || '' === $value || array() === $value ) {
				continue;
			}
			// The account row already gives this sign-in name.
			if ( ( 'username' === $key || 'login' === $key ) && (int) ( $context['user_id'] ?? 0 ) > 0 ) {
				$account = get_userdata( (int) $context['user_id'] );
				if ( $account && $account->user_login === $value ) {
					continue;
				}
			}
			$label = self::label( $type, $key, $labels[ $key ] );
			if ( 'url' === $key && 'audit.comment.suspicious_url' === $type ) {
				$label = __( 'Commenter\'s website', 'loyal-security' );
			} elseif ( 'count' === $key && 'auth.breach.detected' === $type ) {
				$label = __( 'Times seen in known breaches', 'loyal-security' );
			}
			$add( $label, self::defang( self::value( $type, $key, $value, $option ), in_array( $key, self::DOMAIN_KEYS, true ) ) );
		}

		if ( 'integrity.changed' === $type && ! empty( $context['scan_id'] ) ) {
			foreach ( self::changed_files( (string) $context['scan_id'] ) as $path ) {
				$add( __( 'File', 'loyal-security' ), self::file( $path ) );
			}
		}
		return $out;
	}

	/**
	 * Files a file integrity check flagged, newest first.
	 *
	 * @return string[]
	 */
	public static function changed_files( string $scan_id ): array {
		global $wpdb;
		if ( '' === $scan_id ) {
			return array();
		}
		$found = $wpdb->get_col( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the plugin's own table.
			$wpdb->prepare( "SELECT path FROM %i WHERE scan_id = %s AND status = 'open' AND ( category = 'integrity' OR LEFT( rule, 13 ) = 'malware-core/' ) ORDER BY id DESC LIMIT %d", $wpdb->prefix . 'loyalsec_scan_findings', $scan_id, self::LIST_MAX )
		);
		return array_values( array_filter( array_map( 'strval', (array) $found ) ) );
	}

	/** Display name, sign-in name and role. */
	public static function person( int $id ): string {
		$user = get_userdata( $id );
		if ( ! $user ) {
			/* translators: %d: user ID. */
			return sprintf( __( 'deleted user #%d', 'loyal-security' ), $id );
		}
		$name = $user->display_name === $user->user_login ? $user->user_login : $user->display_name . ' (' . $user->user_login . ')';
		$role = $user->roles ? self::role( (string) reset( $user->roles ) ) : '';
		return '' === $role ? $name : $name . ', ' . $role;
	}

	/** A role's name as WordPress shows it. */
	public static function role( string $role ): string {
		$roles = wp_roles()->roles;
		return isset( $roles[ $role ]['name'] ) ? translate_user_role( $roles[ $role ]['name'] ) : $role;
	}

	/**
	 * Addresses written so that no mail client turns them into links (hxxps[://]example[.]com). This site's own stay.
	 *
	 * @param string $text    A recorded value.
	 * @param bool   $domains Also bare domain names, not only full addresses.
	 */
	public static function defang( string $text, bool $domains = false ): string {
		$own  = strtolower( (string) wp_parse_url( (string) home_url(), PHP_URL_HOST ) );
		$safe = static function ( string $host ) use ( $own ): string {
			return strtolower( $host ) === $own ? $host : str_replace( '.', '[.]', $host );
		};
		$text = (string) preg_replace_callback(
			'#\b([a-z][a-z0-9+.-]*)://([^/\s"\'<>?\#]*)#i',
			static function ( array $m ) use ( $own, $safe ): string {
				if ( strtolower( $m[2] ) === $own ) {
					return $m[0];
				}
				return str_ireplace( 'http', 'hxxp', $m[1] ) . '[://]' . $safe( $m[2] );
			},
			$text
		);
		$hosts = $domains
			// Not an email address, a path or a file name.
			? '#(?<![@\w.\-\[\]/])(?:[a-z0-9-]+\.)+(?!(?:php|js|css|json|html?|txt|png|jpe?g|gif|svg|sql|log|ini|xml|md)(?![a-z]))[a-z]{2,}(?![\w@-])#i'
			: '#(?<![@\w.\-\[\]/])www\.[a-z0-9.-]+#i';
		return (string) preg_replace_callback(
			$hosts,
			static function ( array $m ) use ( $safe ): string {
				return $safe( $m[0] );
			},
			$text
		);
	}

	/** A plugin's display name, else its file or folder. */
	public static function plugin( string $plugin ): string {
		if ( 0 === validate_file( $plugin ) ) {
			$file = WP_PLUGIN_DIR . '/' . $plugin;
			if ( is_dir( $file ) ) {
				foreach ( (array) glob( $file . '/*.php' ) as $candidate ) {
					$data = get_file_data( (string) $candidate, array( 'name' => 'Plugin Name' ) );
					if ( '' !== $data['name'] ) {
						return $data['name'];
					}
				}
			} elseif ( is_file( $file ) ) {
				$data = get_file_data( $file, array( 'name' => 'Plugin Name' ) );
				if ( '' !== $data['name'] ) {
					return $data['name'];
				}
			}
		}
		return $plugin;
	}

	/**
	 * A file path with the plugin or theme it belongs to, without the server's folders.
	 *
	 * @param string $path Absolute, or relative to the WordPress root. Anything that is no path is returned as it is.
	 */
	public static function file( string $path ): string {
		$clean = str_replace( '\\', '/', $path );
		$root  = rtrim( str_replace( '\\', '/', ABSPATH ), '/' ) . '/';
		if ( 0 === strpos( $clean, $root ) ) {
			$clean = substr( $clean, strlen( $root ) );
		}
		$dirs = array(
			'plugin' => str_replace( '\\', '/', WP_PLUGIN_DIR ) . '/',
			'theme'  => str_replace( '\\', '/', get_theme_root() ) . '/',
		);
		foreach ( $dirs as $kind => $dir ) {
			$dir = 0 === strpos( $dir, $root ) ? substr( $dir, strlen( $root ) ) : $dir;
			if ( 0 !== strpos( $clean, $dir ) ) {
				continue;
			}
			$rest  = substr( $clean, strlen( $dir ) );
			$parts = explode( '/', $rest, 2 );
			$slug  = $parts[0];
			$inner = $parts[1] ?? $parts[0];
			if ( 'plugin' === $kind ) {
				/* translators: 1: plugin name, 2: file path inside the plugin. */
				return sprintf( __( 'Plugin %1$s: %2$s', 'loyal-security' ), self::plugin( $slug ), $inner );
			}
			$theme = wp_get_theme( $slug );
			/* translators: 1: theme name, 2: file path inside the theme. */
			return sprintf( __( 'Theme %1$s: %2$s', 'loyal-security' ), $theme->exists() ? (string) $theme->get( 'Name' ) : $slug, $inner );
		}
		if ( preg_match( '#^(wp-admin/|wp-includes/|wp-[a-z-]+\.php$|index\.php$|xmlrpc\.php$)#', $clean ) ) {
			/* translators: %s: file path. */
			return sprintf( __( 'WordPress file: %s', 'loyal-security' ), $clean );
		}
		if ( preg_match( '#^([A-Za-z]:)?/#', $clean ) ) {
			// Outside the site's folder: the end of the path says enough.
			return implode( '/', array_slice( explode( '/', $clean ), -2 ) );
		}
		return $clean;
	}

	/** The plugin or theme a file belongs to, else WordPress itself. */
	public static function owner( string $path ): string {
		$clean = str_replace( '\\', '/', $path );
		if ( preg_match( '#(?:^|/)wp-content/(plugins|themes)/([^/]+)#', $clean, $m ) ) {
			if ( 'plugins' === $m[1] ) {
				return self::plugin( $m[2] );
			}
			$theme = wp_get_theme( $m[2] );
			return $theme->exists() ? (string) $theme->get( 'Name' ) : $m[2];
		}
		return preg_match( '#(?:^|/)(wp-admin|wp-includes)/|(?:^|/)wp-[a-z-]+\.php$#', $clean ) ? 'WordPress' : basename( $clean );
	}

	/** The name of a setting that protects, in words. */
	public static function setting( string $module, string $key ): string {
		$modules = array(
			'firewall'    => __( 'Firewall', 'loyal-security' ),
			'auth'        => __( 'Sign-in protection', 'loyal-security' ),
			'scanner'     => __( 'Malware scanner', 'loyal-security' ),
			'hardening'   => __( 'Hardening', 'loyal-security' ),
			'audit'       => __( 'Audit log', 'loyal-security' ),
			'integrity'   => __( 'File integrity', 'loyal-security' ),
			'threatintel' => __( 'Threat intelligence', 'loyal-security' ),
			'incident'    => __( 'Incident response', 'loyal-security' ),
			'csp'         => __( 'Content Security Policy', 'loyal-security' ),
			'sentinel'    => __( 'Sentinel AI', 'loyal-security' ),
			'notifications' => __( 'Notifications', 'loyal-security' ),
		);
		$keys    = self::setting_names();
		$name    = $modules[ $module ] ?? ucfirst( str_replace( array( 'pro.', '_' ), array( '', ' ' ), $module ) );
		if ( '' === $key ) {
			return $name;
		}
		return $name . ': ' . ( $keys[ $key ] ?? str_replace( '_', ' ', $key ) );
	}

	/** @return array<string, string> Setting key => words. */
	private static function setting_names(): array {
		return array(
			'enabled'                       => __( 'on/off switch', 'loyal-security' ),
			'virtual_patching'              => __( 'virtual patches', 'loyal-security' ),
			'rate_limit_enabled'            => __( 'rate limiting', 'loyal-security' ),
			'ddos_enabled'                  => __( 'flood protection', 'loyal-security' ),
			'bot_verify_enabled'            => __( 'bot verification', 'loyal-security' ),
			'query_cardinality_enabled'     => __( 'changing search link limit', 'loyal-security' ),
			'filter_cap_enabled'            => __( 'filter limit', 'loyal-security' ),
			'campaign_watch_enabled'        => __( 'campaign watch', 'loyal-security' ),
			'bruteforce_escalation_enabled' => __( 'longer bans for repeated guessing', 'loyal-security' ),
			'ddos_escalation_enabled'       => __( 'longer bans for repeated floods', 'loyal-security' ),
			'response_scaling_enabled'      => __( 'stronger response to stronger attacks', 'loyal-security' ),
			'block_empty_ua'                => __( 'blocking visitors with no browser name', 'loyal-security' ),
			'block_http_clients'            => __( 'blocking script clients', 'loyal-security' ),
			'webserver_ban'                 => __( 'bans at the web server', 'loyal-security' ),
			'breach_check'                  => __( 'leaked password check', 'loyal-security' ),
			'force_2fa'                     => __( 'required two-factor sign-in', 'loyal-security' ),
			'block_concurrent'              => __( 'one session at a time', 'loyal-security' ),
			'pw_mixed_case'                 => __( 'passwords need upper and lower case', 'loyal-security' ),
			'pw_number'                     => __( 'passwords need a number', 'loyal-security' ),
			'pw_special'                    => __( 'passwords need a symbol', 'loyal-security' ),
			'captcha_protect_login'         => __( 'CAPTCHA on sign-in', 'loyal-security' ),
			'captcha_protect_register'      => __( 'CAPTCHA on registration', 'loyal-security' ),
			'captcha_protect_lostpassword'  => __( 'CAPTCHA on password reset', 'loyal-security' ),
			'scheduled_scan'                => __( 'scheduled scan', 'loyal-security' ),
			'scan_database'                 => __( 'database scan', 'loyal-security' ),
			'disable_xmlrpc'                => __( 'XML-RPC switched off', 'loyal-security' ),
			'disable_pingback'              => __( 'pingbacks switched off', 'loyal-security' ),
			'restrict_rest_users'           => __( 'hidden user list in the REST API', 'loyal-security' ),
			'restrict_rest_all'             => __( 'REST API for signed-in users only', 'loyal-security' ),
			'restrict_rest_cors'            => __( 'trusted websites only (CORS)', 'loyal-security' ),
			'block_author_enum'             => __( 'hiding user names', 'loyal-security' ),
			'csrf_referer_check'            => __( 'cross-site request check', 'loyal-security' ),
			'csrf_block'                    => __( 'blocking cross-site requests', 'loyal-security' ),
			'block_open_redirect'           => __( 'redirect check', 'loyal-security' ),
			'redirect_block'                => __( 'blocking redirects to other sites', 'loyal-security' ),
			'honeypot_enabled'              => __( 'honeypot trap', 'loyal-security' ),
			'honeypot_ban'                  => __( 'banning visitors who hit the trap', 'loyal-security' ),
			'block_ssrf'                    => __( 'blocking requests to internal addresses', 'loyal-security' ),
			'normalize_login_errors'        => __( 'neutral sign-in error messages', 'loyal-security' ),
			'validate_host_header'          => __( 'host name check', 'loyal-security' ),
			'add_xfo'                       => __( 'framing protection header', 'loyal-security' ),
			'add_xcto'                      => __( 'content type header', 'loyal-security' ),
			'add_referrer_policy'           => __( 'referrer policy header', 'loyal-security' ),
			'add_permissions_policy'        => __( 'permissions policy header', 'loyal-security' ),
			'add_hsts'                      => __( 'HTTPS-only header', 'loyal-security' ),
			'add_coop'                      => __( 'window isolation header', 'loyal-security' ),
			'add_corp'                      => __( 'resource isolation header', 'loyal-security' ),
			'scheduled'                     => __( 'scheduled check', 'loyal-security' ),
			'verify_core'                   => __( 'checking WordPress files', 'loyal-security' ),
			'verify_plugins'                => __( 'checking plugin files', 'loyal-security' ),
			'verify_themes'                 => __( 'checking theme files', 'loyal-security' ),
			'verify_mu'                     => __( 'checking must-use plugins', 'loyal-security' ),
			'auto_sync'                     => __( 'automatic updates', 'loyal-security' ),
			'disabled_rules'                => __( 'firewall rules switched off', 'loyal-security' ),
			'disabled_virtual_patches'      => __( 'virtual patches switched off', 'loyal-security' ),
			'ip_whitelist'                  => __( 'allowed addresses', 'loyal-security' ),
			'trusted_proxies'               => __( 'trusted proxies', 'loyal-security' ),
			'checkout_guard_mode'           => __( 'checkout protection', 'loyal-security' ),
			'login_stuffing_mode'           => __( 'password guessing protection', 'loyal-security' ),
			'challenge_mode'                => __( 'browser check', 'loyal-security' ),
			'mode'                          => __( 'mode', 'loyal-security' ),
			'detection_only'                => __( 'watch only, nothing blocked', 'loyal-security' ),
			'trust_proxy'                   => __( 'trusting proxy addresses', 'loyal-security' ),
			'geo_mode'                      => __( 'country blocking', 'loyal-security' ),
			'threshold'                     => __( 'how strict blocking is', 'loyal-security' ),
			'captcha_provider'              => __( 'CAPTCHA', 'loyal-security' ),
			'pw_min_length'                 => __( 'shortest password allowed', 'loyal-security' ),
			'rest_learning_mode'            => __( 'REST learning mode', 'loyal-security' ),
			'ajax_action_whitelist'         => __( 'allowed AJAX actions', 'loyal-security' ),
			'auto_whitelist_ips'            => __( 'addresses allowed automatically', 'loyal-security' ),
			'campaign_rules'                => __( 'campaign rules', 'loyal-security' ),
			'email_to'                      => __( 'alert address', 'loyal-security' ),
			'recipients'                    => __( 'alert recipients', 'loyal-security' ),
			'muted_events'                  => __( 'muted alerts', 'loyal-security' ),
			'levels'                        => __( 'alert levels', 'loyal-security' ),
			'followup'                      => __( 'alert follow-ups', 'loyal-security' ),
			'activity_wait'                 => __( 'activity summary wait', 'loyal-security' ),
			'activity_mode'                 => __( 'where your own changes are reported', 'loyal-security' ),
			'factor_tries'                  => __( 'wrong two-factor codes before an alert', 'loyal-security' ),
			'factor_minutes'                => __( 'two-factor code counting time', 'loyal-security' ),
			'main_language'                 => __( 'alert email language', 'loyal-security' ),
		);
	}

	/** @return array<string, string> Context key => row label. */
	public static function labels(): array {
		return array(
			'option'            => __( 'Setting', 'loyal-security' ),
			'sites'             => __( 'Sites', 'loyal-security' ),
			'preview'           => __( 'New value', 'loyal-security' ),
			'sample'            => __( 'Start of the value', 'loyal-security' ),
			'matched'           => __( 'What looked wrong', 'loyal-security' ),
			'category'          => __( 'Attack type', 'loyal-security' ),
			'rule'              => __( 'Matched rule', 'loyal-security' ),
			'score'             => __( 'Risk score', 'loyal-security' ),
			'reason'            => __( 'Reason', 'loyal-security' ),
			'error'             => __( 'Error', 'loyal-security' ),
			'message'           => __( 'Result', 'loyal-security' ),
			'detail'            => __( 'Detail', 'loyal-security' ),
			'title'             => __( 'Finding', 'loyal-security' ),
			'note'              => __( 'Note', 'loyal-security' ),
			'count'             => __( 'Count', 'loyal-security' ),
			'fails'             => __( 'Failed attempts', 'loyal-security' ),
			'count_5min'        => __( 'Comments in 5 minutes', 'loyal-security' ),
			'count_per_min'     => __( 'Emails in a minute', 'loyal-security' ),
			'consecutive_fails' => __( 'Failed checks in a row', 'loyal-security' ),
			'attempts'          => __( 'Attempts', 'loyal-security' ),
			'tries'             => __( 'Attempts', 'loyal-security' ),
			'reports'           => __( 'Times reported', 'loyal-security' ),
			'problems'          => __( 'Problems found', 'loyal-security' ),
			'username'          => __( 'Account', 'loyal-security' ),
			'login'             => __( 'Account', 'loyal-security' ),
			'user'              => __( 'By', 'loyal-security' ),
			'user_login'        => __( 'By', 'loyal-security' ),
			'by'                => __( 'By', 'loyal-security' ),
			'users'             => __( 'Accounts', 'loyal-security' ),
			'email'             => __( 'Email', 'loyal-security' ),
			'name'              => __( 'Name', 'loyal-security' ),
			'role'              => __( 'Role', 'loyal-security' ),
			'roles'             => __( 'Roles', 'loyal-security' ),
			'new_role'          => __( 'New role', 'loyal-security' ),
			'old_roles'         => __( 'Previous roles', 'loyal-security' ),
			'path'              => __( 'File', 'loyal-security' ),
			'paths'             => __( 'Files', 'loyal-security' ),
			'file'              => __( 'File', 'loyal-security' ),
			'line'              => __( 'Line', 'loyal-security' ),
			'plugin'            => __( 'Plugin', 'loyal-security' ),
			'plugins'           => __( 'Plugins', 'loyal-security' ),
			'slug'              => __( 'Plugin or theme', 'loyal-security' ),
			'added_plugins'     => __( 'Plugins added', 'loyal-security' ),
			'removed_plugins'   => __( 'Plugins removed', 'loyal-security' ),
			'theme'             => __( 'Theme', 'loyal-security' ),
			'version'           => __( 'Version', 'loyal-security' ),
			'installed'         => __( 'Installed version', 'loyal-security' ),
			'version_from'      => __( 'Affected from version', 'loyal-security' ),
			'version_to'        => __( 'Fixed in version', 'loyal-security' ),
			'from'              => __( 'Previous version', 'loyal-security' ),
			'to'                => __( 'Sent to', 'loyal-security' ),
			'subject'           => __( 'Email subject', 'loyal-security' ),
			'recipient'         => __( 'Sent to', 'loyal-security' ),
			'address'           => __( 'Email address', 'loyal-security' ),
			'month'             => __( 'Month', 'loyal-security' ),
			'cves'              => __( 'Vulnerability numbers', 'loyal-security' ),
			'url'               => __( 'Address requested', 'loyal-security' ),
			'uri'               => __( 'Address requested', 'loyal-security' ),
			'location'          => __( 'Destination', 'loyal-security' ),
			'host'              => __( 'Host', 'loyal-security' ),
			'request_host'      => __( 'Requested host', 'loyal-security' ),
			'canonical_host'    => __( 'Your main host', 'loyal-security' ),
			'dest_host'         => __( 'Destination site', 'loyal-security' ),
			'ref_host'          => __( 'Coming from', 'loyal-security' ),
			'origin'            => __( 'Website asking', 'loyal-security' ),
			'route'             => __( 'REST route', 'loyal-security' ),
			'namespace'         => __( 'REST group', 'loyal-security' ),
			'method'            => __( 'Method', 'loyal-security' ),
			'action'            => __( 'Action', 'loyal-security' ),
			'registered'        => __( 'Handled by a plugin', 'loyal-security' ),
			'ua'                => __( 'Browser or program', 'loyal-security' ),
			'ip'                => __( 'IP address', 'loyal-security' ),
			'previous_country'  => __( 'Previous country', 'loyal-security' ),
			'previous_ip'       => __( 'Previous IP address', 'loyal-security' ),
			'previous_ts'       => __( 'Previous sign-in', 'loyal-security' ),
			'current_country'   => __( 'New country', 'loyal-security' ),
			'current_ip'        => __( 'New IP address', 'loyal-security' ),
			'user_agent'        => __( 'Browser or program', 'loyal-security' ),
			'post_id'           => __( 'Post ID', 'loyal-security' ),
			'author_id'         => __( 'Author', 'loyal-security' ),
			'scan_incomplete'   => __( 'Scan did not finish', 'loyal-security' ),
			'ok'                => __( 'Completed', 'loyal-security' ),
			'cidr'              => __( 'Network', 'loyal-security' ),
			'country'           => __( 'Country', 'loyal-security' ),
			'from_country'      => __( 'Previous country', 'loyal-security' ),
			'to_country'        => __( 'New country', 'loyal-security' ),
			'domain'            => __( 'Domain', 'loyal-security' ),
			'directives'        => __( 'Used for', 'loyal-security' ),
			'label'             => __( 'Name', 'loyal-security' ),
			'target'            => __( 'Target', 'loyal-security' ),
			'type'              => __( 'Kind', 'loyal-security' ),
			'classification'    => __( 'Judged as', 'loyal-security' ),
			'confidence'        => __( 'Confidence', 'loyal-security' ),
			'autonomous'        => __( 'Done without asking', 'loyal-security' ),
			'approved'          => __( 'Approved by an administrator', 'loyal-security' ),
			'cap'               => __( 'Hourly limit', 'loyal-security' ),
			'changed'           => __( 'Changed', 'loyal-security' ),
			'new'               => __( 'New since the last alert', 'loyal-security' ),
			'module'            => __( 'Settings area', 'loyal-security' ),
			'keys'              => __( 'Settings changed', 'loyal-security' ),
			'modules'           => __( 'Settings areas', 'loyal-security' ),
			'event_type'        => __( 'Alert', 'loyal-security' ),
			'item'              => __( 'Protection', 'loyal-security' ),
			'constants'         => __( 'Constants', 'loyal-security' ),
			'actions'           => __( 'Steps', 'loyal-security' ),
			'files'             => __( 'Files', 'loyal-security' ),
			'db'                => __( 'Includes the database', 'loyal-security' ),
			'scope'             => __( 'Scope', 'loyal-security' ),
			'size'              => __( 'Size', 'loyal-security' ),
			'threshold'         => __( 'Warning size', 'loyal-security' ),
			'findings'          => __( 'Findings', 'loyal-security' ),
			'scanned'           => __( 'Files checked', 'loyal-security' ),
			'total'             => __( 'Files in total', 'loyal-security' ),
			'repaired'          => __( 'Repaired', 'loyal-security' ),
			'quarantined'       => __( 'Quarantined', 'loyal-security' ),
			'manual_review'     => __( 'Left for your review', 'loyal-security' ),
			'recovered'         => __( 'Recovered', 'loyal-security' ),
			'replaced'          => __( 'Replaced', 'loyal-security' ),
			'removed'           => __( 'Removed', 'loyal-security' ),
			'failed'            => __( 'Failed', 'loyal-security' ),
			'cleared'           => __( 'Cleared', 'loyal-security' ),
			'kept'              => __( 'Kept', 'loyal-security' ),
			'deleted'           => __( 'Records deleted', 'loyal-security' ),
			'hook'              => __( 'Task', 'loyal-security' ),
			'hooks'             => __( 'Tasks', 'loyal-security' ),
			'schedule'          => __( 'Repeats', 'loyal-security' ),
			'timestamp'         => __( 'Runs at', 'loyal-security' ),
			'expiry_ts'         => __( 'Ends', 'loyal-security' ),
			'down_since'        => __( 'Down since', 'loyal-security' ),
			'downtime_seconds'  => __( 'Time down', 'loyal-security' ),
			'lockout_seconds'   => __( 'Locked out for', 'loyal-security' ),
			'ban_ttl'           => __( 'Banned for', 'loyal-security' ),
			'duration_hours'    => __( 'Hours', 'loyal-security' ),
			'duration_minutes'  => __( 'Minutes taken', 'loyal-security' ),
			'block_hours'       => __( 'Blocked for (hours)', 'loyal-security' ),
			'days'              => __( 'Days', 'loyal-security' ),
			'minutes'           => __( 'Over (minutes)', 'loyal-security' ),
			'limit'             => __( 'Limit', 'loyal-security' ),
			'prior_offenses'    => __( 'Earlier offences', 'loyal-security' ),
			'permanent'         => __( 'Permanent ban', 'loyal-security' ),
			'blocked'           => __( 'Blocked', 'loyal-security' ),
			'given'             => __( 'Consent given', 'loyal-security' ),
			'link_count'        => __( 'Links', 'loyal-security' ),
			'dataset'           => __( 'Data', 'loyal-security' ),
			'hub'               => __( 'Hub', 'loyal-security' ),
			'agency'            => __( 'Agency', 'loyal-security' ),
			'verb'              => __( 'Command', 'loyal-security' ),
			'status'            => __( 'Status', 'loyal-security' ),
			'signer'            => __( 'Signed by', 'loyal-security' ),
			'provider'          => __( 'CAPTCHA provider', 'loyal-security' ),
			// Checkout protection.
			'checkout_rule'     => __( 'Pattern', 'loyal-security' ),
			'declined_payments' => __( 'Declined payments', 'loyal-security' ),
			'billing_emails'    => __( 'Different billing emails', 'loyal-security' ),
			'unpaid_attempts'   => __( 'Unpaid payment attempts', 'loyal-security' ),
			'allowance_doubled' => __( 'Customer allowance doubled', 'loyal-security' ),
			'pause_minutes'     => __( 'Pause (minutes)', 'loyal-security' ),
			'not_paused'        => __( 'Not paused because', 'loyal-security' ),
			'all_attempts'      => __( 'Payment attempts', 'loyal-security' ),
			'paid_orders'       => __( 'Paid orders', 'loyal-security' ),
			'decline_addresses' => __( 'Addresses with declined payments', 'loyal-security' ),
			'brake_threshold'   => __( 'Brake line', 'loyal-security' ),
			'usual_unpaid'      => __( 'Usual unpaid attempts at this hour', 'loyal-security' ),
			'brake_minutes'     => __( 'Brake (minutes)', 'loyal-security' ),
			'guard_mode'        => __( 'Checkout protection mode', 'loyal-security' ),
			'address_key'       => __( 'Address (coded)', 'loyal-security' ),
		);
	}

	/** A few keys mean something else for some types. */
	private static function label( string $type, string $key, string $label ): string {
		if ( 'title' === $key && 0 === strpos( $type, 'audit.post.' ) ) {
			return __( 'Post', 'loyal-security' );
		}
		if ( 'attack.surge' === $type && 'blocked' === $key ) {
			return __( 'Requests blocked', 'loyal-security' );
		}
		if ( 'integrity.changed' === $type && 'changed' === $key ) {
			return __( 'Flagged files', 'loyal-security' );
		}
		if ( 'settings.protection_weakened' === $type && 'changed' === $key ) {
			return __( 'Switched off or lowered', 'loyal-security' );
		}
		return $label;
	}

	/**
	 * @param mixed $value Recorded value.
	 */
	private static function value( string $type, string $key, $value, string $option ): string {
		if ( 'registered' === $key ) {
			return $value ? __( 'yes', 'loyal-security' ) : __( 'no', 'loyal-security' );
		}
		if ( is_bool( $value ) ) {
			return $value ? __( 'yes', 'loyal-security' ) : __( 'no', 'loyal-security' );
		}
		if ( is_array( $value ) ) {
			return self::listed( $key, $value );
		}
		if ( ! is_scalar( $value ) ) {
			return '';
		}
		$text = (string) $value;
		switch ( $key ) {
			case 'path':
			case 'file':
				return self::file( $text );
			case 'plugin':
				return self::plugin( $text );
			case 'slug':
				return 0 === strpos( $type, 'hardening.' ) ? $text : self::plugin( $text );
			case 'option':
				return self::option( $text );
			case 'preview':
			case 'sample':
				// Stored data is noise in an email; the lists of plugins say what changed.
				return 'active_plugins' === $option || 'cron' === $option || preg_match( '/^(a|O|s|i|b|d):\d/', $text ) ? '' : $text;
			case 'role':
			case 'new_role':
				return self::role( $text );
			case 'item':
				return self::item( $text );
			case 'changed':
				return 'settings.protection_weakened' === $type ? self::settings_list( $text ) : $text;
			case 'module':
				return self::setting( $text, '' );
			case 'event_type':
				return (string) EventGuide::for_event( $text )['title'];
			case 'timestamp':
			case 'expiry_ts':
				return (int) $text > 0 ? Center::when( gmdate( 'Y-m-d H:i:s', (int) $text ) ) : '';
			case 'down_since':
			case 'previous_ts':
				return Center::when( $text );
			case 'author_id':
				return (int) $text > 0 ? self::person( (int) $text ) : '';
			case 'downtime_seconds':
			case 'lockout_seconds':
			case 'ban_ttl':
				return (int) $text > 0 ? human_time_diff( 0, (int) $text ) : '';
			case 'confidence':
				return is_numeric( $text ) ? ( (float) $text <= 1 ? (string) round( (float) $text * 100 ) : (string) round( (float) $text ) ) . '%' : self::words( $text );
			case 'reason':
			case 'matched':
			case 'type':
			case 'classification':
			case 'dataset':
			case 'action':
			case 'scope':
			case 'verb':
			case 'status':
			case 'schedule':
			case 'checkout_rule':
			case 'not_paused':
			case 'guard_mode':
				// An AJAX action is a name a reader may know; other codes are put in words or left out.
				return 'action' === $key && 'http.ajax.nopriv' === $type ? $text : self::words( $text );
		}
		return $text;
	}

	/** A machine value in words; '' for a code nobody would understand. */
	private static function words( string $value ): string {
		$words = array(
			'spam_keywords'                    => __( 'Spam keywords', 'loyal-security' ),
			'hidden_content'                   => __( 'Hidden content', 'loyal-security' ),
			'serialized_object'                => __( 'Stored program object', 'loyal-security' ),
			'spam_links'                       => __( 'Spam links', 'loyal-security' ),
			'script_tag'                       => __( 'Script tag', 'loyal-security' ),
			'idle_timeout'                     => __( 'Idle for too long', 'loyal-security' ),
			'concurrent_block'                 => __( 'Another session was already active', 'loyal-security' ),
			'manual'                           => __( 'Ended manually', 'loyal-security' ),
			'force_logout_all'                 => __( 'Everyone was logged out', 'loyal-security' ),
			'under_attack'                     => __( 'Under-Attack Mode', 'loyal-security' ),
			'active_ban'                       => __( 'The address is banned', 'loyal-security' ),
			'unauthenticated_privileged_route' => __( 'Not signed in on an admin-only route', 'loyal-security' ),
			'sig_invalid'                      => __( 'The download could not be verified', 'loyal-security' ),
			'list_unavailable'                 => __( 'The list of files could not be read', 'loyal-security' ),
			'auto_quarantine'                  => __( 'Quarantined automatically', 'loyal-security' ),
			'temporary'                        => __( 'Temporary', 'loyal-security' ),
			'permanent'                        => __( 'Permanent', 'loyal-security' ),
			'ban'                              => __( 'Ban an address', 'loyal-security' ),
			'bot_block'                        => __( 'Block a bot', 'loyal-security' ),
			'bot_trust'                        => __( 'Trust a bot', 'loyal-security' ),
			'virtual_patch'                    => __( 'Apply a virtual patch', 'loyal-security' ),
			'limit_change'                     => __( 'Change a protection limit', 'loyal-security' ),
			'session'                          => __( 'Sign a user out', 'loyal-security' ),
			'empty_user_agent'                 => __( 'No browser name', 'loyal-security' ),
			'rate_limit'                       => __( 'Limit an address', 'loyal-security' ),
			'checkout_pause'                   => __( 'Pause checkout for an address', 'loyal-security' ),
			'campaign_rule_shadow'             => __( 'New campaign rule, watching', 'loyal-security' ),
			'failed'                           => __( 'Failed', 'loyal-security' ),
			'done'                             => __( 'Done', 'loyal-security' ),
			'refused'                          => __( 'Refused', 'loyal-security' ),
			'upload'                           => __( 'Upload', 'loyal-security' ),
			'fetch'                            => __( 'Download', 'loyal-security' ),
			'shadow'                           => __( 'Watching only', 'loyal-security' ),
			'on'                               => __( 'On', 'loyal-security' ),
			'off'                              => __( 'Off', 'loyal-security' ),
			'mute'                             => __( 'Alert muted', 'loyal-security' ),
			'unmute'                           => __( 'Alert switched on again', 'loyal-security' ),
			'false_positive'                   => __( 'Marked as a false positive', 'loyal-security' ),
			'2fa_reset_cli'                    => __( 'Two-factor reset from the command line', 'loyal-security' ),
			'2fa_grace_extended'               => __( 'More time to set up two-factor', 'loyal-security' ),
			'2fa_grace_enforced_now'           => __( 'Two-factor required now', 'loyal-security' ),
			'hourly'                           => __( 'Hourly', 'loyal-security' ),
			'daily'                            => __( 'Daily', 'loyal-security' ),
			'twicedaily'                       => __( 'Twice a day', 'loyal-security' ),
			'weekly'                           => __( 'Weekly', 'loyal-security' ),
			'single'                           => __( 'Once', 'loyal-security' ),
		);
		if ( isset( $words[ $value ] ) ) {
			return $words[ $value ];
		}
		if ( preg_match( '/^bad_user_agent:(?:custom:)?(.+)$/', $value, $m ) ) {
			/* translators: %s: the name a browser or program was blocked for. */
			return sprintf( __( 'Blocked browser name: %s', 'loyal-security' ), $m[1] );
		}
		// A sentence (an error from the server) or a plain word is readable; a code is not.
		return false === strpos( $value, '_' ) || false !== strpos( $value, ' ' ) ? $value : '';
	}

	/** What a critical option is called on the settings screens. */
	public static function option( string $option ): string {
		$names = array(
			'siteurl'            => __( 'WordPress address', 'loyal-security' ),
			'home'               => __( 'Site address', 'loyal-security' ),
			'admin_email'        => __( 'Administrator email', 'loyal-security' ),
			'new_admin_email'    => __( 'New administrator email', 'loyal-security' ),
			'blogname'           => __( 'Site title', 'loyal-security' ),
			'blogdescription'    => __( 'Tagline', 'loyal-security' ),
			'active_plugins'     => __( 'Active plugins', 'loyal-security' ),
			'template'           => __( 'Active theme', 'loyal-security' ),
			'stylesheet'         => __( 'Active theme', 'loyal-security' ),
			'users_can_register' => __( 'Anyone can register', 'loyal-security' ),
			'default_role'       => __( 'Role of new users', 'loyal-security' ),
			'cron'               => __( 'Scheduled tasks', 'loyal-security' ),
		);
		return $names[ $option ] ?? $option;
	}

	/** A hardening item in words. */
	private static function item( string $item ): string {
		if ( 'wp_config' === $item ) {
			return __( 'Settings in wp-config.php', 'loyal-security' );
		}
		if ( 0 !== strpos( $item, 'server_rules' ) ) {
			return str_replace( '_', ' ', $item );
		}
		$groups = array(
			'listing'       => __( 'no folder listings', 'loyal-security' ),
			'config_files'  => __( 'configuration files', 'loyal-security' ),
			'version_files' => __( 'version files', 'loyal-security' ),
			'backups'       => __( 'backup files', 'loyal-security' ),
		);
		$group  = (string) substr( $item, strlen( 'server_rules:' ) );
		$name   = __( 'Web server rules', 'loyal-security' );
		return '' === $group ? $name : $name . ': ' . ( $groups[ $group ] ?? str_replace( '_', ' ', $group ) );
	}

	/** "firewall.enabled, hardening.disable_xmlrpc" in words. */
	private static function settings_list( string $list ): string {
		$out = array();
		foreach ( explode( ',', $list ) as $one ) {
			$parts = explode( '.', trim( $one ), 2 );
			$out[] = self::setting( $parts[0], $parts[1] ?? '' );
		}
		return implode( '; ', $out );
	}

	/**
	 * @param array<int|string, mixed> $value A recorded list.
	 */
	private static function listed( string $key, array $value ): string {
		if ( 'actions' === $key ) {
			$out = array();
			foreach ( $value as $step => $result ) {
				$out[] = str_replace( '_', ' ', (string) $step ) . ': ' . self::words( is_scalar( $result ) ? (string) $result : '' );
			}
			return implode( ', ', array_slice( $out, 0, self::LIST_MAX ) );
		}
		$items = array();
		foreach ( $value as $item ) {
			if ( ! is_scalar( $item ) ) {
				continue;
			}
			if ( 'users' === $key && is_numeric( $item ) ) {
				$items[] = self::person( (int) $item );
			} elseif ( in_array( $key, array( 'plugins', 'added_plugins', 'removed_plugins' ), true ) ) {
				$items[] = self::plugin( (string) $item );
			} elseif ( in_array( $key, self::PATH_LISTS, true ) ) {
				$items[] = self::file( (string) $item );
			} elseif ( in_array( $key, array( 'roles', 'old_roles' ), true ) ) {
				$items[] = self::role( (string) $item );
			} elseif ( 'keys' === $key ) {
				$names   = self::setting_names();
				$items[] = $names[ (string) $item ] ?? str_replace( '_', ' ', (string) $item );
			} elseif ( 'modules' === $key ) {
				$items[] = self::setting( (string) $item, '' );
			} else {
				$items[] = (string) $item;
			}
		}
		if ( ! $items ) {
			// A list of records (what a cleanup left over): the number says it.
			return number_format_i18n( count( $value ) );
		}
		$more = count( $items ) - self::LIST_MAX;
		$text = implode( ', ', array_slice( $items, 0, self::LIST_MAX ) );
		/* translators: %s: number of further entries not listed. */
		return $more > 0 ? $text . ' ' . sprintf( __( 'and %s more', 'loyal-security' ), number_format_i18n( $more ) ) : $text;
	}

	private static function cut( string $value, int $limit = 300 ): string {
		$value = trim( preg_replace( '/\s+/', ' ', $value ) ?? $value );
		$long  = function_exists( 'mb_strlen' ) ? mb_strlen( $value ) > $limit : strlen( $value ) > $limit;
		if ( $long ) {
			$value = ( function_exists( 'mb_substr' ) ? mb_substr( $value, 0, $limit ) : substr( $value, 0, $limit ) ) . '…';
		}
		return $value;
	}
}
