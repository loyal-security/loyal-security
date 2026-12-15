<?php
/**
 * Human guidance for security events.
 *
 * Turns a raw event type (e.g. `audit.option.critical`) plus its recorded context into
 * something a non-expert site owner can act on:
 *
 *   - title    A plain-language headline.
 *   - meaning  What actually happened and why it matters.
 *   - legit    When this is normal / how to tell a false positive from a real threat.
 *   - fix      Concrete next steps ("what to do").
 *   - facts    The event's context, decoded and relabelled for humans (no serialized blobs).
 *
 * This is the single source of truth shared by the e-mail template
 * ({@see Dispatcher::email_body()}) and the dashboard notification centre (exposed via
 * {@see \LoyalSecurity\Rest\Controllers\NotificationsController}). Keep it dependency-light
 * and side-effect-free.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * Static catalogue of per-event guidance plus a context humaniser.
 */
final class EventGuide {

	/**
	 * Friendly, human-readable labels for known context keys. Anything not listed is
	 * title-cased on the fly by {@see self::label_for_key()}.
	 *
	 * @return array<string, string>
	 */
	private static function key_labels(): array {
		return array(
			'option'      => __( 'Setting changed', 'loyal-security' ),
			'preview'     => __( 'New value', 'loyal-security' ),
			'category'    => __( 'Attack type', 'loyal-security' ),
			'rule'        => __( 'Triggered rule', 'loyal-security' ),
			'score'       => __( 'Anomaly score', 'loyal-security' ),
			'reason'      => __( 'Reason', 'loyal-security' ),
			'count'       => __( 'Attempts', 'loyal-security' ),
			'username'    => __( 'Targeted username', 'loyal-security' ),
			'path'        => __( 'File', 'loyal-security' ),
			'user'        => __( 'User', 'loyal-security' ),
			'role'        => __( 'Role', 'loyal-security' ),
			'plugin'      => __( 'Source plugin', 'loyal-security' ),
			'theme'       => __( 'Theme', 'loyal-security' ),
			'note'        => __( 'Note', 'loyal-security' ),
			'changed'     => __( 'Files changed', 'loyal-security' ),
			'hooks'       => __( 'Scheduled tasks', 'loyal-security' ),
			'host'        => __( 'Host', 'loyal-security' ),
			'url'         => __( 'URL', 'loyal-security' ),
			'status_code' => __( 'HTTP status', 'loyal-security' ),
			'action'      => __( 'AJAX action', 'loyal-security' ),
			'registered'  => __( 'Action registered by a plugin', 'loyal-security' ),
			'ip'          => __( 'IP address', 'loyal-security' ),
			'ua'          => __( 'User agent', 'loyal-security' ),
			'auto'             => __( 'Automatic', 'loyal-security' ),
			'backup_id'        => __( 'Backup', 'loyal-security' ),
			'batch'            => __( 'Batch', 'loyal-security' ),
			'blocked'          => __( 'Blocked', 'loyal-security' ),
			'bulk'             => __( 'Bulk action', 'loyal-security' ),
			'canonical_host'   => __( 'Site host', 'loyal-security' ),
			'cleared'          => __( 'Cleared', 'loyal-security' ),
			'comment_id'       => __( 'Comment', 'loyal-security' ),
			'confidence'       => __( 'Confidence', 'loyal-security' ),
			'constants'        => __( 'Constants', 'loyal-security' ),
			'context'          => __( 'Context', 'loyal-security' ),
			'count_5min'       => __( 'Count (5 minutes)', 'loyal-security' ),
			'count_per_min'    => __( 'Count per minute', 'loyal-security' ),
			'dataset'          => __( 'Data set', 'loyal-security' ),
			'days'             => __( 'Days', 'loyal-security' ),
			'db'               => __( 'Database', 'loyal-security' ),
			'detail'           => __( 'Detail', 'loyal-security' ),
			'email'            => __( 'Email', 'loyal-security' ),
			'error'            => __( 'Error', 'loyal-security' ),
			'event_type'       => __( 'Event type', 'loyal-security' ),
			'failed'           => __( 'Failed', 'loyal-security' ),
			'fails'            => __( 'Failed attempts', 'loyal-security' ),
			'files'            => __( 'Files', 'loyal-security' ),
			'findings'         => __( 'Findings', 'loyal-security' ),
			'given'            => __( 'Consent given', 'loyal-security' ),
			'hook'             => __( 'Scheduled task', 'loyal-security' ),
			'id'               => __( 'ID', 'loyal-security' ),
			'installed'        => __( 'Installed version', 'loyal-security' ),
			'item'             => __( 'Item', 'loyal-security' ),
			'kept'             => __( 'Kept', 'loyal-security' ),
			'keys'             => __( 'Settings', 'loyal-security' ),
			'line'             => __( 'Line', 'loyal-security' ),
			'link_count'       => __( 'Links', 'loyal-security' ),
			'lockout_seconds'  => __( 'Lockout (seconds)', 'loyal-security' ),
			'login'            => __( 'Login', 'loyal-security' ),
			'matched'          => __( 'Matched pattern', 'loyal-security' ),
			'method'           => __( 'Method', 'loyal-security' ),
			'module'           => __( 'Module', 'loyal-security' ),
			'modules'          => __( 'Modules', 'loyal-security' ),
			'namespace'        => __( 'REST namespace', 'loyal-security' ),
			'new'              => __( 'New', 'loyal-security' ),
			'new_role'         => __( 'New role', 'loyal-security' ),
			'ok'               => __( 'Succeeded', 'loyal-security' ),
			'old_roles'        => __( 'Previous roles', 'loyal-security' ),
			'permanent'        => __( 'Permanent', 'loyal-security' ),
			'prior_offenses'   => __( 'Previous offences', 'loyal-security' ),
			'probed'           => __( 'Probed path', 'loyal-security' ),
			'profile_update'   => __( 'Profile update', 'loyal-security' ),
			'recovered'        => __( 'Recovered', 'loyal-security' ),
			'ref_host'         => __( 'Referrer host', 'loyal-security' ),
			'referer'          => __( 'Referrer', 'loyal-security' ),
			'removed'          => __( 'Removed', 'loyal-security' ),
			'replaced'         => __( 'Replaced', 'loyal-security' ),
			'request_host'     => __( 'Requested host', 'loyal-security' ),
			'resolution'       => __( 'Resolution', 'loyal-security' ),
			'restored'         => __( 'Restored', 'loyal-security' ),
			'result'           => __( 'Result', 'loyal-security' ),
			'roles'            => __( 'Roles', 'loyal-security' ),
			'route'            => __( 'Route', 'loyal-security' ),
			'sample'           => __( 'Sample', 'loyal-security' ),
			'scan_id'          => __( 'Scan', 'loyal-security' ),
			'schedule'         => __( 'Schedule', 'loyal-security' ),
			'scope'            => __( 'Scope', 'loyal-security' ),
			'site_host'        => __( 'Site host', 'loyal-security' ),
			'size'             => __( 'Size', 'loyal-security' ),
			'slug'             => __( 'Slug', 'loyal-security' ),
			'src'              => __( 'Source', 'loyal-security' ),
			'subject'          => __( 'Subject', 'loyal-security' ),
			'threshold'        => __( 'Threshold', 'loyal-security' ),
			'timestamp'        => __( 'Time', 'loyal-security' ),
			'tld_matched'      => __( 'Matched domain ending', 'loyal-security' ),
			'to'               => __( 'Recipient', 'loyal-security' ),
			'total'            => __( 'Total', 'loyal-security' ),
			'trigger'          => __( 'Trigger', 'loyal-security' ),
			'type'             => __( 'Type', 'loyal-security' ),
			'uri'              => __( 'URL', 'loyal-security' ),
			'user_id'          => __( 'User ID', 'loyal-security' ),
			'users'            => __( 'Users', 'loyal-security' ),
			'value'            => __( 'Value', 'loyal-security' ),
			'verified'         => __( 'Verified', 'loyal-security' ),
			'version'          => __( 'Version', 'loyal-security' ),
			'version_from'     => __( 'Previous version', 'loyal-security' ),
			'version_to'       => __( 'New version', 'loyal-security' ),
			'web_vector'       => __( 'Attack vector', 'loyal-security' ),
			'user_agent'       => __( 'User agent', 'loyal-security' ),
		);
	}

	/**
	 * Resolve full guidance for a single event.
	 *
	 * @param string               $type    Event type constant.
	 * @param array<string, mixed> $context Decoded context (associative array).
	 * @param int                  $severity Numeric severity.
	 * @return array{title:string,icon:string,severity_label:string,meaning:string,legit:string,fix:string[],facts:array<int,array{label:string,value:string}>}
	 */
	public static function for_event( string $type, array $context = array(), int $severity = 10 ): array {
		$entry = self::lookup( $type, $context );

		return array(
			'title'          => $entry['title'],
			'icon'           => $entry['icon'],
			'severity_label' => EventCatalog::severity_display( $severity ),
			'meaning'        => $entry['meaning'],
			'legit'          => $entry['legit'],
			'fix'            => $entry['fix'],
			'facts'          => self::humanize_context( $context ),
		);
	}

	/**
	 * Look up guidance by exact type, then by category prefix, then a generic fallback.
	 * Certain entries are refined with values pulled from the context.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Decoded context.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function lookup( string $type, array $context ): array {
		$map = self::map();

		if ( isset( $map[ $type ] ) ) {
			$entry = $map[ $type ];
		} else {
			$entry = self::category_fallback( $type );
		}

		// Context-aware refinement for the highest-noise events.
		if ( EventCatalog::CRITICAL_OPTION_CHANGED === $type ) {
			$option = isset( $context['option'] ) ? (string) $context['option'] : '';
			$entry  = self::refine_critical_option( $entry, $option );
		}

		if ( EventCatalog::NOPRIV_AJAX_CALL === $type ) {
			$entry = self::refine_nopriv_ajax( $entry, $context );
		}

		if ( ! empty( $context['throttle_summary'] ) ) {
			$entry = self::refine_throttle_summary( $entry, $context );
		}

		return $entry;
	}

	/**
	 * A summary row written by the audit log's throttle in place of many repeats of one event.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry   Base entry.
	 * @param array<string, mixed>                                                      $context Summary context.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_throttle_summary( array $entry, array $context ): array {
		$n    = (int) ( $context['suppressed'] ?? 0 );
		$what = 'waf.ban.added:active_ban' === ( $context['throttle_key'] ?? '' )
			? __( 'Repeat requests from a banned IP', 'loyal-security' )
			: $entry['title'];

		$entry['title'] = sprintf(
			/* translators: 1: event name, 2: number of repeats. */
			_n( '%1$s: %2$s more repeat suppressed', '%1$s: %2$s more repeats suppressed', $n, 'loyal-security' ),
			$what,
			number_format_i18n( $n )
		);
		$entry['meaning'] = sprintf(
			/* translators: 1: number of events, 2: start time, 3: end time (UTC). */
			_n( '%1$s more event like this (%2$s to %3$s UTC) was handled as usual but not stored one by one, to keep the audit log small. The first ones were logged and alerted on normally.', '%1$s more events like this (%2$s to %3$s UTC) were handled as usual but not stored one by one, to keep the audit log small. The first ones were logged and alerted on normally.', $n, 'loyal-security' ),
			number_format_i18n( $n ),
			(string) ( $context['window_start'] ?? '' ),
			(string) ( $context['window_end'] ?? '' )
		) . ' ' . $entry['meaning'];
		return $entry;
	}

	/**
	 * Refine the "critical option changed" guidance based on *which* option changed —
	 * the difference between "someone edited your admin e-mail" and "a plugin list changed"
	 * matters a lot to the reader.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry Base entry.
	 * @param string                                                                    $option Option key.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_critical_option( array $entry, string $option ): array {
		$known = array(
			'siteurl'         => __( 'the site address (WordPress Address / Site Address)', 'loyal-security' ),
			'home'            => __( 'the site home URL', 'loyal-security' ),
			'admin_email'     => __( 'the site administrator e-mail', 'loyal-security' ),
			'active_plugins'  => __( 'the list of active plugins', 'loyal-security' ),
			'template'        => __( 'the active theme (parent template)', 'loyal-security' ),
			'stylesheet'      => __( 'the active theme (stylesheet)', 'loyal-security' ),
			'users_can_register' => __( 'the open-registration setting', 'loyal-security' ),
			'default_role'    => __( 'the default role for new users', 'loyal-security' ),
		);

		if ( isset( $known[ $option ] ) ) {
			/* translators: %s: WordPress option name, e.g. admin_email. */
			$entry['title']   = sprintf( __( 'Critical setting changed: %s', 'loyal-security' ), $option );
			$entry['meaning'] = sprintf(
				/* translators: %s: description of the setting, e.g. "the site administrator e-mail". */
				__( 'A security-sensitive WordPress setting — %s — was just modified. Attackers change these to redirect traffic, hijack password-reset e-mails, or auto-activate a malicious plugin, so every change is reported.', 'loyal-security' ),
				$known[ $option ]
			);
		} elseif ( '' !== $option ) {
			/* translators: %s: WordPress option name, e.g. admin_email. */
			$entry['title'] = sprintf( __( 'Critical setting changed: %s', 'loyal-security' ), $option );
		}

		return $entry;
	}

	/**
	 * Make the nopriv-AJAX guidance specific to the actual action and whether it is registered.
	 *
	 * @param array{title:string,icon:string,meaning:string,legit:string,fix:string[]} $entry   Base entry.
	 * @param array<string,mixed>                                                       $context Decoded context.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function refine_nopriv_ajax( array $entry, array $context ): array {
		$action     = isset( $context['action'] ) ? (string) $context['action'] : '';
		$registered = isset( $context['registered'] ) ? (bool) $context['registered'] : null;

		if ( '' !== $action ) {
			$entry['title'] = $registered
				/* translators: %s: AJAX action name. */
				? sprintf( __( 'Unauthenticated AJAX call: %s (registered)', 'loyal-security' ), $action )
				/* translators: %s: AJAX action name. */
				: sprintf( __( 'Unregistered AJAX probe: %s', 'loyal-security' ), $action );
		}

		if ( null !== $registered ) {
			if ( $registered ) {
				// Registered calls only reach here when the admin enabled monitor_registered_nopriv_ajax.
				$entry['legit'] = sprintf(
					/* translators: %s: AJAX action name. */
					__( 'The action "%s" IS registered by a plugin — this is an expected public endpoint. It appears here only because you enabled monitoring of all nopriv AJAX calls. You can whitelist this action to remove it from future alerts.', 'loyal-security' ),
					$action
				);
				array_unshift(
					$entry['fix'],
					/* translators: %s: AJAX action name. */
					sprintf( __( '✅ "%s" is registered — if it is a plugin feature you recognise, click "Whitelist this AJAX action" below.', 'loyal-security' ), $action )
				);
			} else {
				$entry['legit'] = sprintf(
					/* translators: %s: AJAX action name. */
					__( '🚨 The action "%s" is NOT registered by any active plugin. Nothing on your site should be responding to this — it is almost certainly a scanner or attacker probing for unprotected backdoors or previously removed plugins.', 'loyal-security' ),
					$action
				);
				array_unshift(
					$entry['fix'],
					/* translators: %s: AJAX action name. */
					sprintf( __( '🚨 "%s" has no handler — this is a probe. Check whether it repeats from the same IP and ban it if so.', 'loyal-security' ), $action )
				);
			}
		}

		return $entry;
	}

	/**
	 * An event type that an older EventCatalog may not define (KAN-199).
	 *
	 * While WordPress replaces the plugin's files, the request that does it still runs the OLD classes. If the
	 * first alert it dispatches comes after the files were swapped (an upload-over install, `wp plugin install
	 * --force`), this file is loaded fresh against the OLD EventCatalog, and a constant added since is a fatal
	 * "undefined constant". The ones added in 1.6.0 are looked up here; the literal is the same string the
	 * catalogue holds.
	 *
	 * @param string $name  Constant name in EventCatalog.
	 * @param string $value Its value.
	 */
	private static function type( string $name, string $value ): string {
		$const = EventCatalog::class . '::' . $name;
		return defined( $const ) ? (string) constant( $const ) : $value;
	}

	/**
	 * The full per-type guidance catalogue.
	 *
	 * @return array<string, array{title:string,icon:string,meaning:string,legit:string,fix:string[]}>
	 */
	private static function map(): array {
		return array(

			/* ---- Critical option / settings changes ------------------------ */
			EventCatalog::CRITICAL_OPTION_CHANGED => array(
				'title'   => __( 'A critical setting was changed', 'loyal-security' ),
				'icon'    => '⚙️',
				'meaning' => __( 'A security-sensitive WordPress option was modified. These settings control who can log in, where the site lives, and which code runs, so unexpected changes can indicate a compromise.', 'loyal-security' ),
				'legit'   => __( 'This is almost always YOU or another administrator making a normal change (updating the admin e-mail, activating a plugin, editing site settings). It is a false positive if the timing lines up with something you just did in wp-admin.', 'loyal-security' ),
				'fix'     => array(
					__( 'Check the "When" and user against your own recent activity — did you or a teammate just change a setting?', 'loyal-security' ),
					__( 'Open the Audit Log and filter by this event to see the user account and IP behind the change.', 'loyal-security' ),
					__( 'If you do NOT recognise it: change all administrator passwords, review Users for unfamiliar accounts, and run a full malware scan.', 'loyal-security' ),
					__( 'If it was expected: you can safely mute this alert type from the notification centre.', 'loyal-security' ),
				),
			),
			EventCatalog::SUSPICIOUS_OPTION => array(
				'title'   => __( 'A setting was changed to a suspicious value', 'loyal-security' ),
				'icon'    => '⚠️',
				'meaning' => __( 'A WordPress option was updated with content that looks like injected code or a malicious redirect (e.g. a <script> tag or PHP in a value that should be plain text).', 'loyal-security' ),
				'legit'   => __( 'Rarely legitimate. Some page-builder or widget plugins do store markup in options — compare the value against what that plugin normally saves.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the "New value" below — does it contain script tags, iframes, or encoded PHP?', 'loyal-security' ),
					__( 'If it looks injected, restore the option to a known-good value and run a full malware scan.', 'loyal-security' ),
					__( 'Check recently modified files under Scanner → Integrity for the source of the injection.', 'loyal-security' ),
				),
			),
			EventCatalog::SETTING_CHANGED => array(
				'title'   => __( 'Loyal Security settings changed', 'loyal-security' ),
				'icon'    => '🛠️',
				'meaning' => __( 'A setting inside Loyal Security itself was updated.', 'loyal-security' ),
				'legit'   => __( 'Normal whenever you adjust the plugin configuration.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed unless you did not make this change — if so, review admin accounts.', 'loyal-security' ) ),
			),

			/* ---- Firewall / WAF -------------------------------------------- */
			EventCatalog::WAF_BLOCK => array(
				'title'   => __( 'An attack was blocked by the firewall', 'loyal-security' ),
				'icon'    => '🛡️',
				'meaning' => __( 'An incoming request matched a known attack pattern (such as SQL injection or cross-site scripting) and was blocked before it reached your site.', 'loyal-security' ),
				'legit'   => __( 'The request was already stopped, so your site was not harmed. False positives happen when a legitimate action (e.g. an admin pasting code into a post, or a plugin sending an unusual request) trips a rule.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action is required — the request was blocked automatically.', 'loyal-security' ),
					__( 'If a legitimate user reports being blocked, note the IP and rule below and add an allow-rule under Firewall.', 'loyal-security' ),
					__( 'Repeated attacks from one IP: consider a permanent ban under Firewall → Bans.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_BRUTEFORCE => array(
				'title'   => __( 'A brute-force login attack was blocked', 'loyal-security' ),
				'icon'    => '🔨',
				'meaning' => __( 'Someone tried many wrong passwords in a row and was locked out. This is an attempt to guess a login.', 'loyal-security' ),
				'legit'   => __( 'It can be a real user who forgot their password. Check the targeted username below — if it is a common name like "admin", it is almost certainly an attacker.', 'loyal-security' ),
				'fix'     => array(
					__( 'No immediate action needed — the attacker was locked out.', 'loyal-security' ),
					__( 'Ensure all admin accounts use strong, unique passwords and enable two-factor authentication.', 'loyal-security' ),
					__( 'If attacks persist, enable a stricter lockout or CAPTCHA under Firewall / Login protection.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_DDOS => array(
				'title'   => __( 'A traffic flood was blocked', 'loyal-security' ),
				'icon'    => '🌊',
				'meaning' => __( 'An abnormal burst of requests from one source was throttled to keep your site responsive.', 'loyal-security' ),
				'legit'   => __( 'Aggressive but legitimate crawlers or a sudden traffic spike can look like this. Check the IP and user agent.', 'loyal-security' ),
				'fix'     => array(
					__( 'Usually no action needed — the flood was already throttled.', 'loyal-security' ),
					__( 'If it is a good bot (e.g. an uptime monitor), allow-list its IP under Firewall.', 'loyal-security' ),
				),
			),
			EventCatalog::WAF_VIRTUAL_PATCH => array(
				'title'   => __( 'A known vulnerability exploit was blocked', 'loyal-security' ),
				'icon'    => '🩹',
				'meaning' => __( 'A request tried to exploit a known vulnerability in a specific plugin or theme, and a virtual patch blocked it.', 'loyal-security' ),
				'legit'   => __( 'Almost never a false positive — these rules target very specific exploit payloads.', 'loyal-security' ),
				'fix'     => array(
					__( 'Update the affected plugin/theme to its latest version as soon as possible.', 'loyal-security' ),
					__( 'If no update exists, consider replacing or removing the vulnerable component.', 'loyal-security' ),
				),
			),
			EventCatalog::PATCH_GAP_PROTECTED => array(
				'title'   => __( 'Early virtual patch applied — update this plugin when you can', 'loyal-security' ),
				'icon'    => '🛡️',
				'meaning' => __( 'A plugin you have installed recently shipped a security fix, but this site is still on the older version. Loyal Security deployed an early virtual patch that shields the vulnerability now — you are protected — but the real fix is only applied once you update the plugin itself.', 'loyal-security' ),
				'legit'   => __( 'This is expected right after a plugin releases a security update. It is informational, not an attack: no one has necessarily attacked your site yet.', 'loyal-security' ),
				'fix'     => array(
					__( 'Update the named plugin to the fixed version at your convenience.', 'loyal-security' ),
					__( 'The virtual patch stays active until you do, so there is no emergency — but updating removes the vulnerable code entirely.', 'loyal-security' ),
				),
			),

			/* ---- Authentication -------------------------------------------- */
			EventCatalog::LOGIN_FAILED => array(
				'title'   => __( 'A sign-in attempt failed', 'loyal-security' ),
				'icon'    => '🔑',
				'meaning' => __( 'Someone entered the wrong username or password.', 'loyal-security' ),
				'legit'   => __( 'Very common and usually harmless — most often a real user mistyping. Repeated failures for the same account point to a guessing attack.', 'loyal-security' ),
				'fix'     => array(
					__( 'A single failure needs no action.', 'loyal-security' ),
					__( 'Many failures in a short time: verify the account owner, and ensure brute-force protection is on under Firewall.', 'loyal-security' ),
				),
			),
			EventCatalog::USER_ADMIN_CREATED => array(
				'title'   => __( 'A new administrator account was created', 'loyal-security' ),
				'icon'    => '👑',
				'meaning' => __( 'A new user with full administrator privileges was added. Creating a rogue admin is one of the most common things an attacker does after breaking in.', 'loyal-security' ),
				'legit'   => __( 'Legitimate when you deliberately add a colleague. It is a red flag if you did not create it or do not recognise the username.', 'loyal-security' ),
				'fix'     => array(
					__( 'Confirm you or a trusted teammate created this account (see the username below).', 'loyal-security' ),
					__( 'If unexpected: delete the account immediately, change all admin passwords, and run a full malware scan.', 'loyal-security' ),
					__( 'Review the Audit Log for how the account was created and from which IP.', 'loyal-security' ),
				),
			),
			EventCatalog::USER_ROLE_CHANGED => array(
				'title'   => __( 'A user role was changed', 'loyal-security' ),
				'icon'    => '👑',
				'meaning' => __( 'An existing account had its role changed. Escalating a low-privilege account to Administrator is a common attacker move.', 'loyal-security' ),
				'legit'   => __( 'Normal when you promote a team member. Suspicious if the change is to Administrator and you did not make it.', 'loyal-security' ),
				'fix'     => array(
					__( 'Verify the change was intentional (see user and new role below).', 'loyal-security' ),
					__( 'If not: revert the role, review the account, and change admin passwords.', 'loyal-security' ),
				),
			),

			/* ---- Scanner / integrity --------------------------------------- */
			EventCatalog::SCAN_FINDING => array(
				'title'   => __( 'Malware was detected', 'loyal-security' ),
				'icon'    => '🦠',
				'meaning' => __( 'The scanner found a file matching a known malware or web-shell signature.', 'loyal-security' ),
				'legit'   => __( 'Occasionally a security tool or a heavily-obfuscated-but-legitimate plugin trips a signature (a false positive). The file path below tells you what was flagged.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Scanner → review the finding and inspect the flagged file.', 'loyal-security' ),
					__( 'If it is malware, quarantine it from the Quarantine panel (reversible).', 'loyal-security' ),
					__( 'If it is a known-good file, mark it as ignored in the Scanner so it stops being reported.', 'loyal-security' ),
				),
			),
			self::type( 'SCAN_INCOMPLETE', 'scan.incomplete' ) => array(
				'title'   => __( 'A malware scan did not finish', 'loyal-security' ),
				'icon'    => '⏸',
				'meaning' => __( 'A malware scan stopped before it had looked at every file, so some files have not been checked. Anything it found before stopping was reported.', 'loyal-security' ),
				'legit'   => __( 'Can happen when the server ran out of time or memory, or when a temporary file was removed while the scan ran. Not a sign of a problem by itself.', 'loyal-security' ),
				'fix'     => array(
					__( 'Run the scan again from Scanner.', 'loyal-security' ),
					__( 'If it keeps stopping, ask your host about time limits for background tasks.', 'loyal-security' ),
				),
			),
			self::type( 'INTEGRITY_INCOMPLETE', 'integrity.incomplete' ) => array(
				'title'   => __( 'A file integrity check did not finish', 'loyal-security' ),
				'icon'    => '⏸',
				'meaning' => __( 'A file integrity check stopped before it had looked at everything, so some files have not been checked. Anything it found before stopping was reported.', 'loyal-security' ),
				'legit'   => __( 'Can happen when the server is very busy or an update was running. Not a sign of a problem by itself.', 'loyal-security' ),
				'fix'     => array(
					__( 'Run the integrity check again from Scanner → Integrity.', 'loyal-security' ),
					__( 'If it keeps stopping, ask your host about time limits for background tasks.', 'loyal-security' ),
				),
			),
			self::type( 'INTEGRITY_RESOLVED', 'integrity.resolved' ) => array(
				'title'   => __( 'A flagged file is back to normal', 'loyal-security' ),
				'icon'    => '✅',
				'meaning' => __( 'A file that an earlier integrity check had flagged was checked again and now matches its official version or its recorded baseline, or it was removed, so its finding was closed.', 'loyal-security' ),
				'legit'   => __( 'Expected after you restore a file, reinstall a plugin or update WordPress.', 'loyal-security' ),
				'fix'     => array(
					__( 'Nothing to do. If you did not restore or update anything, check who changed the file back.', 'loyal-security' ),
				),
			),
			EventCatalog::INTEGRITY_CHANGED => array(
				'title'   => __( 'A core or plugin file was modified', 'loyal-security' ),
				'icon'    => '📝',
				'meaning' => __( 'A WordPress core, plugin, or theme file no longer matches its official version. Unexpected changes to trusted files are a classic sign of a backdoor.', 'loyal-security' ),
				'legit'   => __( 'Expected right after you update or edit a plugin/theme. Suspicious if no update happened recently.', 'loyal-security' ),
				'fix'     => array(
					__( 'If you just updated something, this is expected — no action needed.', 'loyal-security' ),
					__( 'Otherwise, review the changed files under Scanner → Integrity.', 'loyal-security' ),
					__( 'Restore core files from Incident → Recovery, or reinstall the affected plugin.', 'loyal-security' ),
				),
			),

			/* ---- Sentinel AI (Loyal Security Pro) --------------------------- */
			EventCatalog::SENTINEL_CASE_OPENED => array(
				'title'   => __( 'Sentinel AI opened a case', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI noticed a pattern in your traffic that deserves a closer look and opened a case to review it.', 'loyal-security' ),
				'legit'   => __( 'Normal. Opening a case is not a sign of an attack: most cases are closed without any action.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Firewall and then Sentinel to read the case when you have a moment.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_VERDICT => array(
				'title'   => __( 'Sentinel AI reached a verdict', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI finished reviewing a case and recorded what it believes happened (an attack, a probe or harmless traffic) and how sure it is.', 'loyal-security' ),
				'legit'   => __( 'A verdict is advice, not proof. A low confidence means Sentinel AI was unsure, and it will not act on its own in that case.', 'loyal-security' ),
				'fix'     => array(
					__( 'Read the reasoning shown with the case under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'If it looks wrong, mark the action as a false positive so your answer is kept for similar cases.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ACTION_TAKEN => array(
				'title'   => __( 'Sentinel AI took an action', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI acted on a verdict by itself, for example by blocking an address or switching on a protective rule, within the limits you set.', 'loyal-security' ),
				'legit'   => __( 'Expected when automatic response is switched on. Check that the address or rule it acted on does not belong to your own team or a real customer.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the action under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'Undo it from there if it affected someone it should not have.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ACTION_QUEUED => array(
				'title'   => __( 'Sentinel AI is waiting for your approval', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI wants to take an action but needs your approval first, because of the response mode you chose, the hourly limit, or because the action could affect real visitors.', 'loyal-security' ),
				'legit'   => __( 'Normal. Held actions are never carried out until you decide.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open Firewall and then Sentinel and approve or decline the waiting action.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ACTION_REVERSED => array(
				'title'   => __( 'An action by Sentinel AI was undone', 'loyal-security' ),
				'icon'    => '↩️',
				'meaning' => __( 'An action that Sentinel AI took was reversed, either by you or by its own safety brake when it could affect real visitors.', 'loyal-security' ),
				'legit'   => __( 'Expected after you undo an action yourself. If you did not, the case shows why it was reversed.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open the case under Firewall and then Sentinel to see who reversed it and why.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_FALSE_POSITIVE => array(
				'title'   => __( 'An action was marked as a false positive', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'An action was marked as a mistake. It was undone, and the answer is kept as feedback for similar cases.', 'loyal-security' ),
				'legit'   => __( 'Normal. Marking mistakes is how you tune what Sentinel AI does on your site.', 'loyal-security' ),
				'fix'     => array(
					__( 'Nothing to do. If the same kind of mistake keeps coming back, lower the response mode under Firewall and then Sentinel.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_RATE_LIMITED => array(
				'title'   => __( 'Sentinel AI reached its hourly action limit', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI took as many automatic actions in the past hour as its limit allows, so further actions wait for your approval.', 'loyal-security' ),
				'legit'   => __( 'The limit is a safety stop. It is normal during a large attack and a reason to look closer if nothing seemed to be happening.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the waiting actions under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'Raise the hourly limit there only if you expect this much activity.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_CLEANUP => array(
				'title'   => __( 'Sentinel AI cases were cleaned up', 'loyal-security' ),
				'icon'    => '🧹',
				'meaning' => __( 'Someone with access used the clean-up tool to remove or dismiss old Sentinel AI cases in bulk.', 'loyal-security' ),
				'legit'   => __( 'Expected when you or another administrator tidy the case list. The audit row names who did it and how many cases were affected.', 'loyal-security' ),
				'fix'     => array(
					__( 'If you did not do this, check which administrator accounts have access to the dashboard.', 'loyal-security' ),
				),
			),
			EventCatalog::SENTINEL_ANALYSIS_FAILED => array(
				'title'   => __( 'Sentinel AI could not analyse a case', 'loyal-security' ),
				'icon'    => '🧠',
				'meaning' => __( 'Sentinel AI tried several times to analyse a case and did not get an answer, so the case stays open without a verdict.', 'loyal-security' ),
				'legit'   => __( 'Can happen when the cloud service was unreachable for a while or the account ran out of credits. Not a sign of an attack by itself.', 'loyal-security' ),
				'fix'     => array(
					__( 'Check the credit balance and connection status under Firewall and then Sentinel.', 'loyal-security' ),
					__( 'The case is tried again later, or you can review it yourself.', 'loyal-security' ),
				),
			),

			/* ---- Incident -------------------------------------------------- */
			EventCatalog::QUARANTINE_ADD => array(
				'title'   => __( 'A suspicious file was quarantined', 'loyal-security' ),
				'icon'    => '🧪',
				'meaning' => __( 'A flagged file was moved to secure, non-executable storage so it can no longer run.', 'loyal-security' ),
				'legit'   => __( 'This is a protective action taken by the plugin. It is reversible.', 'loyal-security' ),
				'fix'     => array(
					__( 'Review the quarantined file under Quarantine.', 'loyal-security' ),
					__( 'If it was a false positive, restore it from there; otherwise leave it quarantined or delete it.', 'loyal-security' ),
				),
			),

			/* ---- Hardening ------------------------------------------------- */
			EventCatalog::SSRF_BLOCKED => array(
				'title'   => __( 'A server-side request forgery attempt was blocked', 'loyal-security' ),
				'icon'    => '🚫',
				'meaning' => __( 'Code tried to make your server fetch an internal or private address (a technique used to reach cloud metadata or internal services). It was blocked.', 'loyal-security' ),
				'legit'   => __( 'Rare false positives occur if a plugin legitimately fetches an internal URL. Check the URL/host below.', 'loyal-security' ),
				'fix'     => array(
					__( 'Usually no action — the request was blocked.', 'loyal-security' ),
					__( 'If a trusted plugin needs the blocked host, allow it under Hardening settings.', 'loyal-security' ),
				),
			),
			EventCatalog::HOST_INJECTION => array(
				'title'   => __( 'A forged Host header was detected', 'loyal-security' ),
				'icon'    => '🎭',
				'meaning' => __( 'A request arrived with a Host header that does not match your site. This is used for cache poisoning and password-reset poisoning.', 'loyal-security' ),
				'legit'   => __( 'Can be triggered by a misconfigured proxy or CDN, or by another domain of yours that points at this site. Verify the host below.', 'loyal-security' ),
				'fix'     => array(
					__( 'If the host is another domain of yours (an old domain, another ending such as .com or .eu, a hosting preview address), add it under Settings → Hardening → Domain aliases. Visitors are still sent to your main domain, without this warning.', 'loyal-security' ),
					__( 'Otherwise no action — the visitor was sent to your main domain.', 'loyal-security' ),
				),
			),
			// The literal of EventCatalog::HOST_CANONICAL_REDIRECT (new in 1.6.2): during an update from 1.6.1 this file can load
			// next to the previous EventCatalog, which lacks the constant (KAN-237).
			'hardening.host_redirect' => array(
				'title'   => __( 'A visitor was sent to your main domain', 'loyal-security' ),
				'icon'    => '↪️',
				'meaning' => __( 'Someone opened your site under another of its addresses (with or without "www", or one of your domain aliases) and was sent to your main address. This is normal and not an attack. It is noted at most once an hour per address.', 'loyal-security' ),
				'legit'   => __( 'Always legitimate: the address belongs to your site.', 'loyal-security' ),
				'fix'     => array(
					__( 'No action needed.', 'loyal-security' ),
					__( 'For faster pages, set this redirect on your server so these visits never reach WordPress: in Plesk, Hosting settings → Preferred domain; in cPanel, Domains → Redirects; or ask your host to redirect the address to your main domain.', 'loyal-security' ),
				),
			),
			// The literal of EventCatalog::PRIVACY_ERASED (new in 1.6.2), for the same reason as the entry above (KAN-237).
			'privacy.erased' => array(
				'title'   => __( 'Personal data was erased on request', 'loyal-security' ),
				'icon'    => '🔏',
				'meaning' => __( 'An administrator used Tools > Erase Personal Data for one person. The security log entries that identified them were anonymised, their sign-in attempts, passkeys and trusted devices were deleted, and this entry was added as the record. It shows how many items were changed and a short code for the request, never the email address.', 'loyal-security' ),
				'legit'   => __( 'Always an administrator action on a privacy request.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed. If you did not process a privacy request, review administrator accounts.', 'loyal-security' ) ),
			),
			EventCatalog::HONEYPOT_HIT => array(
				'title'   => __( 'A hidden trap (honeypot) was triggered', 'loyal-security' ),
				'icon'    => '🍯',
				'meaning' => __( 'Something interacted with a hidden trap that only automated bots find — a strong signal of malicious scanning.', 'loyal-security' ),
				'legit'   => __( 'Real users never see honeypot fields, so this is very rarely a false positive.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed. Consider banning the IP if it keeps probing.', 'loyal-security' ) ),
			),

			/* ---- WordPress lifecycle --------------------------------------- */
			EventCatalog::PLUGIN_DEACTIVATED => array(
				'title'   => __( 'A plugin was deactivated', 'loyal-security' ),
				'icon'    => '🔌',
				'meaning' => __( 'A plugin was turned off. Attackers sometimes disable security plugins after getting in.', 'loyal-security' ),
				'legit'   => __( 'Normal when you manage plugins yourself.', 'loyal-security' ),
				'fix'     => array( __( 'If you did not deactivate it, re-activate it and review admin accounts.', 'loyal-security' ) ),
			),

			/* ---- Monitoring ------------------------------------------------ */
			EventCatalog::SITE_DOWN => array(
				'title'   => __( 'Your site appears to be down', 'loyal-security' ),
				'icon'    => '📉',
				'meaning' => __( 'The uptime monitor could not reach your site.', 'loyal-security' ),
				'legit'   => __( 'Can be a brief hosting hiccup or maintenance rather than an attack.', 'loyal-security' ),
				'fix'     => array(
					__( 'Open your site in a browser to confirm.', 'loyal-security' ),
					__( 'If it is down, check with your host; if it is up, this may have been a transient network blip.', 'loyal-security' ),
				),
			),
			EventCatalog::SITE_RECOVERED => array(
				'title'   => __( 'Your site is back online', 'loyal-security' ),
				'icon'    => '📈',
				'meaning' => __( 'The uptime monitor can reach your site again after a previous outage.', 'loyal-security' ),
				'legit'   => __( 'Informational — the outage is over.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed.', 'loyal-security' ) ),
			),

			/* ---- Threat intelligence --------------------------------------- */
			EventCatalog::THREATINTEL_VULN_FOUND => array(
				'title'   => __( 'A vulnerable component was found on your site', 'loyal-security' ),
				'icon'    => '🧬',
				'meaning' => __( 'Threat intelligence matched an installed plugin/theme against a known vulnerability (CVE).', 'loyal-security' ),
				'legit'   => __( 'This is a real advisory, not a false positive — though the vulnerability may not be actively exploited yet.', 'loyal-security' ),
				'fix'     => array(
					__( 'Update the named component to a patched version.', 'loyal-security' ),
					__( 'If no fix exists, consider removing it until one is released; a virtual patch from the threat-intelligence feed blocks known exploit requests meanwhile.', 'loyal-security' ),
				),
			),

			/* ---- HTTP / suspicious ----------------------------------------- */
			EventCatalog::NOPRIV_AJAX_CALL => array(
				'title'   => __( 'An unregistered AJAX endpoint was probed', 'loyal-security' ),
				'icon'    => '📡',
				'meaning' => __( 'A logged-out visitor called an admin-ajax.php endpoint that no plugin on your site has registered. Normal plugin features (WooCommerce cart, contact forms, etc.) are always registered — so calling an unregistered action is a strong signal of a scanner or attacker probing for unprotected backdoors.', 'loyal-security' ),
				'legit'   => __( 'Rarely a false positive. Registered plugin endpoints are filtered out automatically, so if you see this alert it means nothing on your site should be responding to this action name. The most common source is automated scanners testing known action names.', 'loyal-security' ),
				'fix'     => array(
					__( 'Check the "AJAX action" in Details — does the name match a plugin you recently removed? If so, no action needed (stale request).', 'loyal-security' ),
					__( 'If the same IP appears repeatedly or probes many different actions, ban it under Firewall → Bans.', 'loyal-security' ),
					__( 'If a legitimate plugin uses an unusual action that is triggering this alert, click "Whitelist this AJAX action" below or check whether the plugin is still active.', 'loyal-security' ),
				),
			),
			EventCatalog::CSRF_ATTEMPT => array(
				'title'   => __( 'A possible cross-site request forgery was blocked', 'loyal-security' ),
				'icon'    => '🎯',
				'meaning' => __( 'A request failed its security token check, which can indicate a forged action submitted on a user\'s behalf.', 'loyal-security' ),
				'legit'   => __( 'Often a stale browser tab or an expired form rather than an attack.', 'loyal-security' ),
				'fix'     => array( __( 'If a user reports it, ask them to reload the page and try again. No action otherwise.', 'loyal-security' ) ),
			),

			/* ---- Intelligence ----------------------------------------------- */
			EventCatalog::IMPOSSIBLE_TRAVEL_DETECTED => array(
				'title'   => __( 'Impossible travel: sign-in from two distant places', 'loyal-security' ),
				'icon'    => '🧭',
				'meaning' => __( 'An account signed in from a country it could not have reached since its previous sign-in, which usually means someone else is using the password. Its sessions were signed out.', 'loyal-security' ),
				'legit'   => __( 'A VPN switching countries, a mobile network routing through another country, or travel with a long gap between sign-ins.', 'loyal-security' ),
				'fix'     => array( __( 'Ask the user whether both sign-ins were theirs.', 'loyal-security' ), __( 'If not, reset their password and turn on two-factor authentication for the account.', 'loyal-security' ) ),
			),
			EventCatalog::IP_REPUTATION_REFRESHED => array(
				'title'   => __( 'IP reputation list refreshed', 'loyal-security' ),
				'icon'    => '🧭',
				'meaning' => __( 'The list of addresses known for attacks was updated and its bans were applied.', 'loyal-security' ),
				'legit'   => __( 'Routine: it runs on a schedule.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed.', 'loyal-security' ) ),
			),
			EventCatalog::VIRTUAL_PATCH_AUTO_APPLIED => array(
				'title'   => __( 'A virtual patch was applied automatically', 'loyal-security' ),
				'icon'    => '🩹',
				'meaning' => __( 'A firewall rule that blocks attacks on a known vulnerability in one of your plugins was switched on automatically.', 'loyal-security' ),
				'legit'   => __( 'Expected when a vulnerability is published for something you run.', 'loyal-security' ),
				'fix'     => array( __( 'Update the affected plugin when a fixed version is available; the patch can then be removed.', 'loyal-security' ) ),
			),

			/* ---- Notifications self-test ----------------------------------- */
			EventCatalog::NOTIFICATION_TEST => array(
				'title'   => __( 'Test notification', 'loyal-security' ),
				'icon'    => '🔔',
				'meaning' => __( 'This is a test message you triggered from the notification settings.', 'loyal-security' ),
				'legit'   => __( 'Expected — it confirms your notification channel works.', 'loyal-security' ),
				'fix'     => array( __( 'No action needed. If you received this, your alerts are configured correctly.', 'loyal-security' ) ),
			),
		);
	}

	/**
	 * Category-level fallback keyed on the leading segment of the dotted type. Used when a
	 * specific type has no bespoke entry, so unknown/new events still read sensibly.
	 *
	 * @param string $type Event type.
	 * @return array{title:string,icon:string,meaning:string,legit:string,fix:string[]}
	 */
	private static function category_fallback( string $type ): array {
		$prefix = explode( '.', $type )[0];

		$fallbacks = array(
			'waf'         => array( '🛡️', __( 'The firewall flagged a request', 'loyal-security' ), __( 'A request matched a firewall rule. If the request was blocked, your site was protected.', 'loyal-security' ), __( 'False positives are possible for unusual but legitimate traffic.', 'loyal-security' ), array( __( 'Review the details below; no action is needed if the request was blocked.', 'loyal-security' ) ) ),
			'auth'        => array( '🔑', __( 'An authentication event occurred', 'loyal-security' ), __( 'Something happened around signing in or account security.', 'loyal-security' ), __( 'Most auth events are routine.', 'loyal-security' ), array( __( 'Review the user and IP; investigate only if it looks unfamiliar.', 'loyal-security' ) ) ),
			'scan'        => array( '🔬', __( 'A scanner event occurred', 'loyal-security' ), __( 'The malware/integrity scanner reported activity.', 'loyal-security' ), __( 'Findings can occasionally be false positives.', 'loyal-security' ), array( __( 'Open the Scanner panel for details.', 'loyal-security' ) ) ),
			'integrity'   => array( '📝', __( 'A monitored file changed', 'loyal-security' ), __( 'A tracked file differs from its known-good baseline.', 'loyal-security' ), __( 'Expected after updates.', 'loyal-security' ), array( __( 'Review changed files under Scanner → Integrity.', 'loyal-security' ) ) ),
			'incident'    => array( '🚑', __( 'An incident-response action ran', 'loyal-security' ), __( 'The plugin took (or reversed) a protective action.', 'loyal-security' ), __( 'These are actions taken on your behalf and are reversible.', 'loyal-security' ), array( __( 'Review the Incident/Quarantine panel.', 'loyal-security' ) ) ),
			'hardening'   => array( '🛠️', __( 'A hardening rule fired', 'loyal-security' ), __( 'A defensive hardening rule blocked or flagged a request.', 'loyal-security' ), __( 'Occasional false positives from misconfigured proxies/plugins.', 'loyal-security' ), array( __( 'Review the details; allow-list a trusted source if needed.', 'loyal-security' ) ) ),
			'settings'    => array( '⚙️', __( 'A setting changed', 'loyal-security' ), __( 'A configuration value was modified.', 'loyal-security' ), __( 'Normal when you change settings yourself.', 'loyal-security' ), array( __( 'Confirm you made the change.', 'loyal-security' ) ) ),
			'wp'          => array( '🔧', __( 'A WordPress change occurred', 'loyal-security' ), __( 'A plugin, theme, user, or core change was recorded.', 'loyal-security' ), __( 'Normal during routine site management.', 'loyal-security' ), array( __( 'Confirm the change was expected.', 'loyal-security' ) ) ),
			'audit'       => array( '📋', __( 'A noteworthy change was audited', 'loyal-security' ), __( 'A security-relevant change was recorded in the audit trail.', 'loyal-security' ), __( 'Often routine administration.', 'loyal-security' ), array( __( 'Review the Audit Log for who and when.', 'loyal-security' ) ) ),
			'threatintel' => array( '🧬', __( 'A threat-intelligence event occurred', 'loyal-security' ), __( 'The threat-intel feed reported something relevant to your site.', 'loyal-security' ), __( 'Advisories are real but may not be actively exploited.', 'loyal-security' ), array( __( 'Update or mitigate the named component.', 'loyal-security' ) ) ),
			'intel'       => array( '🧭', __( 'A threat-intelligence event occurred', 'loyal-security' ), __( 'A reputation or intelligence signal was recorded.', 'loyal-security' ), __( 'Informational in most cases.', 'loyal-security' ), array( __( 'Review the details below.', 'loyal-security' ) ) ),
			'monitoring'  => array( '📡', __( 'A monitoring event occurred', 'loyal-security' ), __( 'Site monitoring reported a status change.', 'loyal-security' ), __( 'Can be transient network conditions.', 'loyal-security' ), array( __( 'Confirm the site status in a browser.', 'loyal-security' ) ) ),
			'http'        => array( '🌐', __( 'A suspicious HTTP request was flagged', 'loyal-security' ), __( 'A request looked abnormal and was recorded.', 'loyal-security' ), __( 'Some plugins generate unusual-looking traffic legitimately.', 'loyal-security' ), array( __( 'Review the request details below.', 'loyal-security' ) ) ),
			'under_attack' => array( '🚨', __( 'Under-Attack Mode changed', 'loyal-security' ), __( 'Emergency Under-Attack Mode was toggled.', 'loyal-security' ), __( 'Expected when you enable/disable it.', 'loyal-security' ), array( __( 'Confirm the change was intentional.', 'loyal-security' ) ) ),
			'telemetry'   => array( 'ℹ️', __( 'A telemetry event occurred', 'loyal-security' ), __( 'Anonymous, opt-in telemetry activity was recorded.', 'loyal-security' ), __( 'Informational only.', 'loyal-security' ), array( __( 'No action needed.', 'loyal-security' ) ) ),
			'reporting'   => array( '📊', __( 'A report was generated', 'loyal-security' ), __( 'A scheduled report or digest was produced.', 'loyal-security' ), __( 'Routine.', 'loyal-security' ), array( __( 'No action needed.', 'loyal-security' ) ) ),
		);

		if ( isset( $fallbacks[ $prefix ] ) ) {
			[ $icon, $title, $meaning, $legit, $fix ] = $fallbacks[ $prefix ];
			return array( 'title' => $title, 'icon' => $icon, 'meaning' => $meaning, 'legit' => $legit, 'fix' => $fix );
		}

		return array(
			'title'   => __( 'A security event was recorded', 'loyal-security' ),
			'icon'    => '🔔',
			'meaning' => __( 'Loyal Security recorded an event on your site.', 'loyal-security' ),
			'legit'   => __( 'Review the details below to judge whether it is expected.', 'loyal-security' ),
			'fix'     => array( __( 'Open the Audit Log for full context.', 'loyal-security' ) ),
		);
	}

	/* ------------------------------------------------------------------ *
	 * Context humaniser
	 * ------------------------------------------------------------------ */

	/**
	 * Turn a raw context array into a list of human-readable {label, value} rows.
	 * Serialized PHP blobs and nested arrays are summarised rather than dumped, and
	 * over-long values are truncated so an e-mail never shows `a:24:{i:...}`.
	 *
	 * @param array<string, mixed> $context Decoded context.
	 * @return array<int, array{label:string,value:string}>
	 */
	public static function humanize_context( array $context ): array {
		$rows = array();
		foreach ( $context as $key => $value ) {
			$rows[] = array(
				'label' => self::label_for_key( (string) $key ),
				'value' => self::stringify_value( (string) $key, $value ),
			);
		}
		return $rows;
	}

	/**
	 * Friendly label for a context key.
	 */
	private static function label_for_key( string $key ): string {
		$labels = self::key_labels();
		if ( isset( $labels[ $key ] ) ) {
			return $labels[ $key ];
		}
		return ucwords( str_replace( array( '_', '.' ), ' ', $key ) );
	}

	/**
	 * Words for the machine values logged as a context `reason` or `matched`.
	 *
	 * @return array<string, string>
	 */
	private static function value_words(): array {
		return array(
			'spam_keywords'                    => __( 'Spam keywords', 'loyal-security' ),
			'hidden_content'                   => __( 'Hidden content', 'loyal-security' ),
			'serialized_object'                => __( 'Serialized PHP object', 'loyal-security' ),
			'spam_links'                       => __( 'Spam links', 'loyal-security' ),
			'script_tag'                       => __( 'Script tag', 'loyal-security' ),
			'idle_timeout'                     => __( 'Idle timeout', 'loyal-security' ),
			'concurrent_block'                 => __( 'Another session was already active', 'loyal-security' ),
			'manual'                           => __( 'Ended manually', 'loyal-security' ),
			'force_logout_all'                 => __( 'Everyone was logged out', 'loyal-security' ),
			'active_ban'                       => __( 'The address is banned', 'loyal-security' ),
			'unauthenticated_privileged_route' => __( 'Not signed in on an admin-only route', 'loyal-security' ),
			'sig_invalid'                      => __( 'Invalid feed signature', 'loyal-security' ),
		);
	}

	/**
	 * Render a single context value as a short, safe, human string.
	 *
	 * @param string $key   Context key (used for value-specific handling).
	 * @param mixed  $value Raw value.
	 */
	private static function stringify_value( string $key, $value ): string {
		// Known machine values in the context, in words.
		if ( ( 'reason' === $key || 'matched' === $key ) && is_string( $value ) ) {
			$words = self::value_words();
			if ( isset( $words[ $value ] ) ) {
				return $words[ $value ];
			}
		}

		// Give the boolean "registered" field a more informative label than "yes/no".
		if ( 'registered' === $key ) {
			return $value ? __( 'Yes — a plugin on this site handles this action', 'loyal-security' ) : __( 'No — no plugin claims this action (suspicious)', 'loyal-security' );
		}

		// The critical-option "preview" is often a serialized blob (esp. the cron array).
		if ( 'preview' === $key && is_string( $value ) ) {
			$decoded = self::maybe_decode_blob( $value );
			if ( null !== $decoded ) {
				return $decoded;
			}
		}

		if ( is_bool( $value ) ) {
			return $value ? __( 'yes', 'loyal-security' ) : __( 'no', 'loyal-security' );
		}
		if ( is_scalar( $value ) || null === $value ) {
			$str = (string) $value;
			// A scalar might itself be serialized data captured elsewhere.
			$decoded = self::maybe_decode_blob( $str );
			if ( null !== $decoded ) {
				return $decoded;
			}
			return self::truncate( $str );
		}
		if ( is_array( $value ) ) {
			// A short list renders inline; a large/associative array is summarised.
			$is_list = array_keys( $value ) === range( 0, count( $value ) - 1 );
			if ( $is_list && count( $value ) <= 8 ) {
				return self::truncate( implode( ', ', array_map( array( self::class, 'flatten_scalar' ), $value ) ) );
			}
			/* translators: %d: number of items. */
			return sprintf( _n( '%d item', '%d items', count( $value ), 'loyal-security' ), count( $value ) );
		}
		return self::truncate( (string) wp_json_encode( $value ) );
	}

	/**
	 * If a string is (or contains) serialized PHP data, decode it and return a short human
	 * summary; otherwise return null so the caller keeps the original string.
	 *
	 * Handles the specific pain point from the field report: a truncated serialized cron
	 * array (`a:24:{i:...}`) becomes "Scheduled-tasks list (24 entries): hook_a, hook_b, …".
	 *
	 * @param string $value Candidate value.
	 * @return string|null Human summary, or null when the value is not serialized data.
	 */
	private static function maybe_decode_blob( string $value ): ?string {
		$trimmed = trim( $value );
		if ( '' === $trimmed || ! preg_match( '/^(a|O|s|i|b|d):/', $trimmed ) ) {
			return null;
		}

		// The value is frequently truncated (preview caps at ~200 chars), which breaks
		// unserialize(). Fall back to a structural summary in that case.
		$data = @unserialize( $trimmed, array( 'allowed_classes' => false ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize -- display-only decode of a logged option preview; allowed_classes=false means no object can ever be instantiated.
		if ( false !== $data || 'b:0;' === $trimmed ) {
			return self::summarize_serialized( $data );
		}

		// Truncated blob: describe it structurally so it is not shown as gibberish.
		$hooks = self::extract_string_keys( $trimmed );
		if ( $hooks ) {
			/* translators: %s: comma-separated list of names. */
			return sprintf( __( 'Serialized data (truncated). Includes: %s …', 'loyal-security' ), self::truncate( implode( ', ', $hooks ), 160 ) );
		}
		return __( 'Serialized data (truncated) — open the Audit Log to view the full value.', 'loyal-security' );
	}

	/**
	 * Summarise a successfully-unserialized value for humans.
	 *
	 * @param mixed $data Unserialized value.
	 */
	private static function summarize_serialized( $data ): string {
		if ( is_array( $data ) ) {
			// Cron-array shape: top-level keys are timestamps whose children are hook names.
			$hooks = array();
			foreach ( $data as $child ) {
				if ( is_array( $child ) ) {
					foreach ( array_keys( $child ) as $hook ) {
						if ( is_string( $hook ) ) {
							$hooks[ $hook ] = true;
						}
					}
				}
			}
			if ( $hooks ) {
				$names = array_slice( array_keys( $hooks ), 0, 8 );
				return sprintf(
					/* translators: 1: number of entries, 2: comma-separated task names. */
					_n( 'Scheduled-tasks list (%1$d entry). Tasks: %2$s', 'Scheduled-tasks list (%1$d entries). Tasks: %2$s', count( $data ), 'loyal-security' ),
					count( $data ),
					self::truncate( implode( ', ', $names ), 200 ) . ( count( $hooks ) > count( $names ) ? ', …' : '' )
				);
			}
			/* translators: %d: number of items. */
			return sprintf( _n( 'List with %d item.', 'List with %d items.', count( $data ), 'loyal-security' ), count( $data ) );
		}
		if ( is_scalar( $data ) || null === $data ) {
			return self::truncate( (string) $data );
		}
		return __( 'Structured value (see Audit Log for detail).', 'loyal-security' );
	}

	/**
	 * Best-effort extraction of string keys from a raw (possibly truncated) serialized
	 * string — used to name the scheduled hooks inside a truncated cron blob.
	 *
	 * @return string[]
	 */
	private static function extract_string_keys( string $serialized ): array {
		if ( ! preg_match_all( '/s:\d+:"([^"]{2,64})"/', $serialized, $m ) ) {
			return array();
		}
		$candidates = array();
		foreach ( $m[1] as $s ) {
			// Skip the internal cron hashes and obvious non-hook tokens.
			if ( 'schedule' === $s || 'args' === $s || 'interval' === $s || preg_match( '/^[0-9a-f]{32}$/', $s ) ) {
				continue;
			}
			$candidates[ $s ] = true;
			if ( count( $candidates ) >= 8 ) {
				break;
			}
		}
		return array_keys( $candidates );
	}

	/**
	 * Flatten a scalar (or short array) for inline listing.
	 *
	 * @param mixed $v Value.
	 */
	private static function flatten_scalar( $v ): string {
		if ( is_scalar( $v ) || null === $v ) {
			return (string) $v;
		}
		return '[…]';
	}

	/**
	 * Truncate a string to a readable length with an ellipsis.
	 */
	private static function truncate( string $value, int $limit = 220 ): string {
		$value = trim( preg_replace( '/\s+/', ' ', $value ) ?? $value );
		if ( function_exists( 'mb_strlen' ) ? mb_strlen( $value ) > $limit : strlen( $value ) > $limit ) {
			$value = ( function_exists( 'mb_substr' ) ? mb_substr( $value, 0, $limit ) : substr( $value, 0, $limit ) ) . '…';
		}
		return $value;
	}
}
