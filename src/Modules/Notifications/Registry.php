<?php
/**
 * Every event type an alert can be about, and how it is delivered by default.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

/**
 * Category → group → type. Each type has a delivery level:
 *
 * - `urgent`: emailed at once (repeats are grouped, see {@see Center});
 * - `summary`: goes into the digest;
 * - `dashboard`: recorded, never emailed.
 *
 * Flags: `safety` (emailed even when its category box is unticked, and whatever the severity threshold), `activity`
 * (made by a signed-in administrator, it waits for the activity summary), `immediate` (no quiet hours, hourly limit or
 * grouping), `attack` (counted towards the surge alert), `by` (context keys that say which "thing" an urgent alert is
 * about). The `text` key is the {@see EventGuide} entry.
 *
 * Event types are literals here on purpose: during an update an older EventCatalog can still be loaded.
 */
class Registry {

	public const URGENT    = 'urgent';
	public const SUMMARY   = 'summary';
	public const DASHBOARD = 'dashboard';

	/** What a level can be set to. */
	public const LEVELS = array( self::URGENT, self::SUMMARY, self::DASHBOARD );

	/** The category boxes of the `email_categories` setting. */
	public const CHECKBOXES = array( 'waf', 'auth', 'scan', 'integrity', 'incident', 'hardening', 'settings', 'wp' );

	/**
	 * @var array<string, array<string, mixed>>|null
	 */
	private static ?array $types = null;

	/**
	 * The category tree.
	 *
	 * @return array<string, array{label:string, groups:array<string, string>}>
	 */
	public static function categories(): array {
		return array(
			'accounts'  => array(
				'label'  => __( 'Accounts', 'loyal-security' ),
				'groups' => array(
					'admins'    => __( 'Administrators', 'loyal-security' ),
					'users'     => __( 'Other users', 'loyal-security' ),
					'factors'   => __( 'Two-factor, passkeys, devices', 'loyal-security' ),
					'passwords' => __( 'Passwords and breaches', 'loyal-security' ),
				),
			),
			'signins'   => array(
				'label'  => __( 'Sign-ins', 'loyal-security' ),
				'groups' => array(
					'success'    => __( 'Successful', 'loyal-security' ),
					'failed'     => __( 'Failed and lockouts', 'loyal-security' ),
					'suspicious' => __( 'Suspicious', 'loyal-security' ),
					'probes'     => __( 'Login address probes', 'loyal-security' ),
				),
			),
			'firewall'  => array(
				'label'  => __( 'Firewall', 'loyal-security' ),
				'groups' => array(
					'attacks' => __( 'Attacks blocked', 'loyal-security' ),
					'exploit' => __( 'Vulnerability exploits', 'loyal-security' ),
					'floods'  => __( 'Brute force and floods', 'loyal-security' ),
					'bans'    => __( 'Bans', 'loyal-security' ),
					'refused' => __( 'Banned visitor refused', 'loyal-security' ),
					'limits'  => __( 'Bots, country and rate limits', 'loyal-security' ),
					'surges'  => __( 'Campaigns and surges', 'loyal-security' ),
				),
			),
			'malware'   => array(
				'label'  => __( 'Malware and files', 'loyal-security' ),
				'groups' => array(
					'found'      => __( 'Malware found', 'loyal-security' ),
					'changes'    => __( 'File changes', 'loyal-security' ),
					'status'     => __( 'Scan status', 'loyal-security' ),
					'quarantine' => __( 'Quarantine and repairs', 'loyal-security' ),
				),
			),
			'vulns'     => array(
				'label'  => __( 'Vulnerabilities', 'loyal-security' ),
				'groups' => array(
					'vulnerable' => __( 'Vulnerable plugin or theme', 'loyal-security' ),
					'patches'    => __( 'Virtual patches', 'loyal-security' ),
					'feed'       => __( 'Threat feed status', 'loyal-security' ),
				),
			),
			'changes'   => array(
				'label'  => __( 'Site changes', 'loyal-security' ),
				'groups' => array(
					'identity' => __( 'Site address and admin email', 'loyal-security' ),
					'plugins'  => __( 'Plugins and themes', 'loyal-security' ),
					'core'     => __( 'Core updates', 'loyal-security' ),
					'content'  => __( 'Content and comments', 'loyal-security' ),
					'mail'     => __( 'Outgoing mail', 'loyal-security' ),
					'cron'     => __( 'Scheduled tasks', 'loyal-security' ),
					'settings' => __( 'Settings', 'loyal-security' ),
				),
			),
			'hardening' => array(
				'label'  => __( 'Hardening', 'loyal-security' ),
				'groups' => array(
					'changes'  => __( 'Hardening changes', 'loyal-security' ),
					'surface'  => __( 'Attack-surface findings', 'loyal-security' ),
					'requests' => __( 'Blocked requests', 'loyal-security' ),
				),
			),
			'backups'   => array(
				'label'  => __( 'Backups', 'loyal-security' ),
				'groups' => array(
					'runs'     => __( 'Created and restored', 'loyal-security' ),
					'problems' => __( 'Problems and storage', 'loyal-security' ),
				),
			),
			'shop'      => array(
				'label'  => __( 'Shop', 'loyal-security' ),
				'groups' => array(
					'pauses'   => __( 'Checkout pauses', 'loyal-security' ),
					'brake'    => __( 'Shop-wide brake', 'loyal-security' ),
					'problems' => __( 'Checkout problems', 'loyal-security' ),
				),
			),
			'sentinel'  => array(
				'label'  => __( 'Sentinel AI', 'loyal-security' ),
				'groups' => array(
					'approval' => __( 'Waiting for approval', 'loyal-security' ),
					'actions'  => __( 'Actions taken', 'loyal-security' ),
					'cases'    => __( 'Cases and verdicts', 'loyal-security' ),
					'problems' => __( 'Problems and limits', 'loyal-security' ),
				),
			),
			'health'    => array(
				'label'  => __( 'Health', 'loyal-security' ),
				'groups' => array(
					'uptime'    => __( 'Uptime', 'loyal-security' ),
					'audit'     => __( 'Audit log integrity', 'loyal-security' ),
					'delivery'  => __( 'Email delivery', 'loyal-security' ),
					'emergency' => __( 'Emergency mode', 'loyal-security' ),
					'hub'       => __( 'Agency hub', 'loyal-security' ),
					'other'     => __( 'Other', 'loyal-security' ),
				),
			),
		);
	}

	/**
	 * Every known type.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function types(): array {
		if ( null !== self::$types ) {
			return self::$types;
		}
		$types = array();
		foreach ( self::table() as $path => $by_level ) {
			list( $category, $group ) = explode( '/', $path );
			foreach ( $by_level as $level => $list ) {
				foreach ( $list as $type => $flags ) {
					$types[ $type ] = array_merge(
						array(
							'category'  => $category,
							'group'     => $group,
							'level'     => $level,
							'text'      => $type,
							'safety'    => false,
							'activity'  => false,
							'immediate' => false,
							'attack'    => false,
							'by'        => array(),
							'each'      => false,
							'burst'     => false,
						),
						$flags
					);
				}
			}
		}
		/**
		 * Filters the notification types, so an add-on can register its own.
		 *
		 * @since 1.7.0
		 *
		 * @param array<string, array<string, mixed>> $types Type => category, group, level, text and flags.
		 */
		$filtered = apply_filters( 'loyalsec_notification_types', $types );
		$types    = is_array( $filtered ) ? $filtered : $types;
		if ( did_action( 'init' ) ) {
			self::$types = $types;
		}
		return $types;
	}

	/**
	 * How one event is delivered. A type nobody registered keeps the old rule: warnings and worse are emailed at once.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $context  Event context.
	 * @param int                  $severity Severity.
	 * @return array<string, mixed>
	 */
	public static function classify( string $type, array $context, int $severity ): array {
		$types = self::types();
		$def   = $types[ $type ] ?? array(
			'category'  => 'health',
			'group'     => 'other',
			'level'     => $severity >= 30 ? self::URGENT : self::SUMMARY,
			'text'      => $type,
			'safety'    => false,
			'activity'  => false,
			'immediate' => false,
			'attack'    => false,
			'by'        => array_keys( $context ),
		);

		// Which option changed, and in which direction an option or mode went, decide some of them.
		if ( 'audit.option.critical' === $type ) {
			$option = (string) ( $context['option'] ?? '' );
			if ( in_array( $option, array( 'blogname', 'blogdescription', 'template', 'stylesheet' ), true ) ) {
				$def['level']    = self::SUMMARY;
				$def['safety']   = false;
				$def['activity'] = true;
			}
		} elseif ( 'hardening.reverted' === $type && ! empty( $context['auto'] ) ) {
			// The plugin undid its own change because it did not work: nobody weakened anything.
			$def['level']    = self::SUMMARY;
			$def['safety']   = false;
			$def['activity'] = false;
		} elseif ( 'wp.plugin.deactivated' === $type && preg_match( '#^loyal-security(-pro)?/#', (string) ( $context['plugin'] ?? '' ) ) ) {
			$def['safety']   = true;
			$def['activity'] = false;
		} elseif ( 'wp.user.role' === $type && 'administrator' === ( $context['new_role'] ?? '' ) ) {
			$def['activity']  = false;
			$def['protected'] = true; // Somebody was made an administrator: rules cannot drop this.
			$def['raised']    = true; // Above the line of role changes, so that line cannot lower it.
		}
		return $def;
	}

	/**
	 * Whether keeping a type out of the emails hides something about the site's safety.
	 *
	 * @param string $type Event type.
	 */
	public static function is_safety( string $type ): bool {
		$def = self::types()[ $type ] ?? array();
		// The last three are safety alerts only in some of their cases.
		return ! empty( $def['safety'] ) || ! empty( $def['protected'] ) || in_array( $type, array( 'auth.2fa.failed', 'wp.user.role', 'wp.plugin.deactivated' ), true );
	}

	/**
	 * The stored `levels` setting without what cannot be read. Keys are `cat:<category>`, `grp:<category>/<group>` or
	 * `type:<type>`, values one of LEVELS. A broken entry counts as not set.
	 *
	 * @param mixed $stored Stored value.
	 * @return array<string, string>
	 */
	public static function clean_levels( $stored ): array {
		$out = array();
		foreach ( is_array( $stored ) ? $stored : array() as $key => $level ) {
			if ( is_string( $key ) && in_array( $level, self::LEVELS, true ) && preg_match( '/^(cat|grp|type):./', $key ) ) {
				$out[ $key ] = $level;
			}
		}
		return $out;
	}

	/**
	 * Where one type goes before any rule, and what decided it. The most specific setting wins: the type's own level,
	 * then a mute of the type, its group, its category, an unticked category box, and the default.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $def      From types() or classify().
	 * @param array<string, mixed> $settings levels, muted_events, summary_events, email_categories.
	 * @return array{level:string, source:string} Source: type, muted, group, category, unticked or default.
	 */
	public static function delivery( string $type, array $def, array $settings ): array {
		$result  = static function ( string $level, string $source ): array {
			return array(
				'level'  => $level,
				'source' => $source,
			);
		};
		$default = $result( (string) ( $def['level'] ?? self::URGENT ), 'default' );
		// Never emailed, and the plugin's own notes about notifications: nothing to set.
		if ( 'waf.ban.refused' === $type || 0 === strpos( $type, 'notifications.' ) ) {
			return $default;
		}
		$levels = self::clean_levels( $settings['levels'] ?? array() );
		if ( isset( $levels[ 'type:' . $type ] ) ) {
			return $result( $levels[ 'type:' . $type ], 'type' );
		}
		// A type muted by default and still in `summary_events` was not muted by hand.
		$by_default = NotificationsModule::default_muted_events();
		if ( in_array( $type, (array) ( $settings['muted_events'] ?? $by_default ), true )
			&& ! ( in_array( $type, $by_default, true ) && in_array( $type, (array) ( $settings['summary_events'] ?? $by_default ), true ) ) ) {
			return $result( self::DASHBOARD, 'muted' );
		}
		$wider = array(
			'group'    => 'grp:' . ( $def['category'] ?? '' ) . '/' . ( $def['group'] ?? '' ),
			'category' => 'cat:' . ( $def['category'] ?? '' ),
		);
		foreach ( $wider as $source => $key ) {
			if ( isset( $levels[ $key ] ) ) {
				return $result( $levels[ $key ], $source );
			}
		}
		if ( Center::unticked( $type, $def, (array) ( $settings['email_categories'] ?? array() ), self::CHECKBOXES ) ) {
			return $result( self::DASHBOARD, 'unticked' );
		}
		return $default;
	}

	/**
	 * The level the owner set on a type, its group or its category; null when none is set there.
	 *
	 * @param string               $type     Event type.
	 * @param array<string, mixed> $def      From types() or classify().
	 * @param array<string, mixed> $settings As for delivery().
	 */
	public static function chosen( string $type, array $def, array $settings ): ?string {
		$delivery = self::delivery( $type, $def, $settings );
		return in_array( $delivery['source'], array( 'type', 'group', 'category' ), true ) ? $delivery['level'] : null;
	}

	/**
	 * What makes two urgent alerts of one type the same thing.
	 *
	 * @param array<string, mixed> $def     From classify().
	 * @param array<string, mixed> $context Event context.
	 */
	public static function subject_of( array $def, array $context ): string {
		$parts = array();
		foreach ( (array) ( $def['by'] ?? array() ) as $key ) {
			if ( isset( $context[ $key ] ) ) {
				$parts[] = $key . '=' . ( is_scalar( $context[ $key ] ) ? $context[ $key ] : wp_json_encode( $context[ $key ] ) );
			}
		}
		// Nothing names the thing: what was recorded is all that tells two incidents apart.
		return $parts ? implode( '|', $parts ) : md5( (string) wp_json_encode( $context ) );
	}

	/**
	 * @return array<string, array<string, array<string, array<string, mixed>>>> "category/group" => level => type => flags.
	 */
	private static function table(): array {
		$none     = array();
		$safety   = array( 'safety' => true );
		$activity = array( 'activity' => true );
		$attack   = array( 'attack' => true );
		$by       = static function ( array $keys, array $flags = array() ) {
			return array_merge( $flags, array( 'by' => $keys ) );
		};
		$off      = array( 'safety' => true ); // A protection was switched off.

		return array(
			'accounts/admins'     => array(
				'urgent' => array( 'wp.user.admin_created' => $by( array( 'username', 'user_id' ), $safety ) ),
			),
			'accounts/users'      => array(
				'urgent'    => array(
					'wp.user.role'    => $by( array( 'username', 'user_id', 'login', 'new_role' ), $activity ),
					'wp.user.deleted' => $by( array( 'username', 'user_id' ), $activity ),
				),
				'summary'   => array( 'incident.accounts_demoted' => $activity ),
				'dashboard' => array( 'wp.user.created' => $activity ),
			),
			'accounts/factors'    => array(
				'urgent'    => array(
					'auth.2fa.disabled'       => $by( array( 'user_id', 'username' ), $off ),
					// A new way into the account: rules cannot drop this.
					'wp.app_password.created' => $by( array( 'user_id', 'username', 'name' ), array( 'protected' => true ) ),
				),
				'summary'   => array(
					'auth.passkey.removed'    => $activity,
					'auth.device.trust_revoked' => $activity,
				),
				'dashboard' => array(
					'auth.2fa.enrolled'       => $activity,
					'auth.2fa.success'        => $none,
					'auth.passkey.registered' => $activity,
					'auth.device.trusted'     => $none,
					'auth.step_up_sent'       => $none,
					'auth.step_up_passed'     => $none,
				),
			),
			'accounts/passwords'  => array(
				'summary' => array(
					'auth.breach.detected'   => $none,
					'auth.password.rejected' => $none,
				),
			),
			'signins/success'     => array(
				'dashboard' => array(
					'auth.login.success'         => $none,
					'auth.passkey.login_success' => $none,
					'auth.logout'                => $none,
					'auth.session.destroyed'     => $none,
				),
			),
			'signins/failed'      => array(
				'summary' => array(
					'auth.login.failed'         => $none,
					'auth.login.blocked'        => $attack,
					'auth.2fa.failed'           => $none,
					'auth.passkey.login_failed' => $none,
					'auth.step_up_locked'       => $none,
					'auth.captcha.unreachable'  => $none,
				),
			),
			'signins/suspicious'  => array(
				'urgent'    => array( 'intel.travel.detected' => $by( array( 'username', 'user_id' ), $safety ) ),
				'summary'   => array( 'login.stuffing.verify_on' => $none ),
				'dashboard' => array( 'login.stuffing.would_verify' => $none ),
			),
			'signins/probes'      => array(
				'summary' => array(
					'hardening.login_url.probe_blocked' => $none,
					'hardening.author_enum.blocked'     => $none,
				),
			),
			'firewall/attacks'    => array(
				'summary' => array(
					'waf.block'    => $attack,
					'http.ajax.nopriv' => $none,
				),
			),
			'firewall/exploit'    => array(
				'summary' => array(
					'waf.vpatch'            => $attack,
					'waf.patchgap.protected' => $none,
				),
			),
			'firewall/floods'     => array(
				'summary' => array(
					'waf.bruteforce' => $attack,
					'waf.ddos'       => $attack,
				),
			),
			'firewall/bans'       => array(
				'summary'   => array( 'waf.ban.added' => $none ),
				'dashboard' => array( 'waf.ban.removed' => $activity ),
			),
			'firewall/refused'    => array(
				'dashboard' => array( 'waf.ban.refused' => $none ),
			),
			'firewall/limits'     => array(
				'summary' => array(
					'waf.ratelimit'         => $attack,
					'waf.query_cardinality' => $attack,
					'waf.filter_cap'        => $attack,
					'waf.bot.block'         => $attack,
					'waf.geo.block'         => $attack,
					'waf.geo.escalation'    => $none,
				),
			),
			'firewall/surges'     => array(
				'urgent'  => array( 'attack.surge' => $safety ),
				'summary' => array( 'waf.campaign_limit' => $attack ),
			),
			'malware/found'       => array(
				'urgent' => array(
					'scan.finding'           => $safety,
					'pro.csp_unknown_script' => $by( array( 'domain' ) ),
				),
			),
			'malware/changes'     => array(
				'urgent' => array(
					'integrity.changed' => $safety,
					'wp.file.edited'    => $by( array( 'file', 'path' ), $activity ),
				),
			),
			'malware/status'      => array(
				'urgent'    => array( 'scan.incomplete' => $by( array( 'reason' ) ) ),
				'summary'   => array(
					'integrity.incomplete' => $none,
					'integrity.resolved'   => $none,
				),
				'dashboard' => array(
					'scan.started'   => $none,
					'scan.completed' => $none,
				),
			),
			'malware/quarantine'  => array(
				'urgent'    => array(
					'incident.filefix.reverted'     => $by( array( 'file', 'path' ), $activity ),
					'incident.file.delete.reverted' => $by( array( 'file', 'path' ), $activity ),
					'incident.repair.autorollback'  => $by( array( 'file', 'path', 'target' ) ),
				),
				'summary'   => array(
					'incident.quarantine.add'       => $activity,
					'incident.quarantine.restore'   => $activity,
					'incident.recovered'            => $activity,
					'incident.permissions.reset'    => $activity,
					'incident.core.repaired'        => $activity,
					'incident.plugin.repaired'      => $activity,
					'incident.filefix.applied'      => $activity,
					'incident.file.deleted'         => $activity,
					'incident.cleanup.completed'    => $activity,
					'incident.cleanup.manual_review' => $none,
					'incident.lockdown'             => $activity,
					'incident.recovery_started'     => $activity,
					'incident.recovery_completed'   => $activity,
					'scanner.db_restored'           => $activity,
					'scanner.db_cleaned'            => $activity,
				),
				'dashboard' => array( 'incident.cleanup.started' => $none ),
			),
			'vulns/vulnerable'    => array(
				'urgent'  => array(
					'threatintel.vuln.found'          => $by( array( 'slug', 'plugin', 'name' ), $safety ),
					'scanner.vuln_autoupdate_blocked' => $by( array( 'slug', 'plugin', 'name' ), $safety ),
					'scanner.vuln_autopatch_failed'   => $by( array( 'plugin' ) ),
				),
			),
			'vulns/patches'       => array(
				'summary' => array(
					'intel.vpatch.auto_applied' => $none,
					'scanner.vuln_autopatched'  => $none,
				),
			),
			'vulns/feed'          => array(
				'summary'   => array( 'threatintel.sync.failed' => $none ),
				'dashboard' => array(
					'threatintel.synced'         => $none,
					'intel.reputation.refreshed' => $none,
				),
			),
			'changes/identity'    => array(
				// Also covers the security keys; the site name and tagline are moved to the summary in classify().
				'urgent' => array( 'audit.option.critical' => $by( array( 'option', 'preview', 'added_plugins', 'removed_plugins' ), $safety ) ),
			),
			'changes/plugins'     => array(
				'urgent' => array(
					'wp.plugin.activated'   => $by( array( 'plugin' ), $activity ),
					'wp.plugin.deactivated' => $by( array( 'plugin' ), $activity ),
				),
				'summary' => array(
					'wp.plugin.installed' => $activity,
					'wp.theme.switched'   => $activity,
				),
			),
			'changes/core'        => array(
				'summary' => array( 'wp.core.updated' => $activity ),
			),
			'changes/content'     => array(
				'summary'   => array(
					'audit.post.suspicious'        => $none,
					'audit.comment.bulk_insert'    => $none,
					'audit.comment.suspicious_url' => $none,
				),
				'dashboard' => array( 'audit.post.created' => $none ),
			),
			'changes/mail'        => array(
				'summary' => array(
					'audit.mail.bulk_send'  => $none,
					'audit.mail.suspicious' => $none,
				),
			),
			'changes/cron'        => array(
				'dashboard' => array( 'wp.cron.scheduled' => $none ),
			),
			'changes/settings'    => array(
				'urgent'    => array(
					'audit.option.suspicious'      => $by( array( 'option', 'sample' ), $safety ),
					'settings.protection_weakened' => $by( array( 'changed' ), $safety ),
				),
				'dashboard' => array(
					'settings.changed'          => $activity,
					'telemetry.consent.changed' => $activity,
				),
			),
			'hardening/changes'   => array(
				'urgent'    => array(
					'hardening.reverted'           => $by( array( 'item' ), array( 'safety' => true, 'activity' => false, 'burst' => true ) ),
					'hardening.login_url.disabled' => $off,
					'firewall.disabled'            => $off,
				),
				'summary'   => array(
					'firewall.allowlist_changed'  => $activity,
					'firewall.rule_builder_saved' => $activity,
				),
				'dashboard' => array(
					'hardening.applied'           => $activity,
					'hardening.login_url.enabled' => $activity,
					'hardening.rest.learning'     => $none,
				),
			),
			'hardening/surface'   => array(
				'urgent' => array( 'hardening.exposure.finding' => $by( array( 'check', 'id', 'path' ) ) ),
			),
			'hardening/requests'  => array(
				'summary'   => array(
					'hardening.ssrf.blocked'     => $none,
					'hardening.host_injection'   => $none,
					'hardening.xmlrpc.probe'     => $attack,
					'hardening.xmlrpc.multicall' => $attack,
					'hardening.cors.blocked'     => $none,
					'hardening.honeypot_hit'     => $attack,
					'http.csrf.attempt'          => $none,
					'http.redirect.open'         => $none,
				),
				'dashboard' => array( 'hardening.host_redirect' => $none ),
			),
			'backups/runs'        => array(
				'summary'   => array(
					'incident.backup.restored' => $activity,
					'backup.offsite_upload'    => $none,
					'backup.offsite_fetch'     => $none,
				),
				'dashboard' => array( 'incident.backup.created' => $activity ),
			),
			'backups/problems'    => array(
				'urgent'  => array( 'backup.offsite_failed' => $by( array( 'action', 'id' ) ) ),
				'summary' => array(
					'incident.backup.storage_high'       => $none,
					'incident.backup.incomplete_removed' => $none,
				),
			),
			'shop/pauses'         => array(
				'summary'   => array( 'woo.checkout.paused' => $none ),
				'dashboard' => array( 'woo.checkout.would_pause' => $none ),
			),
			'shop/brake'          => array(
				// The checkout guard logs a brake once per episode.
				'urgent'    => array( 'woo.checkout.brake_on' => array( 'immediate' => true ) ), // Not `safety`: the severity threshold applies.
				'summary'   => array( 'woo.checkout.brake_off' => $none ),
				'dashboard' => array( 'woo.checkout.would_brake' => $none ),
			),
			'shop/problems'       => array(
				'urgent'  => array( 'woo.checkout.pause_failed' => $none ),
				'summary' => array( 'woo.checkout.verify_skipped' => $none ),
			),
			'sentinel/approval'   => array(
				'urgent' => array( 'sentinel.action.queued' => $by( array( 'case_id', 'type', 'action', 'ip', 'target', 'rule', 'id' ), $safety ) ),
			),
			'sentinel/actions'    => array(
				'dashboard' => array(
					'sentinel.crawler_learned' => $none,
					'sentinel.crawler_removed' => $activity,
				),
				'summary' => array(
					'sentinel.action.taken'    => $none,
					'sentinel.action.reversed' => $none,
				),
			),
			'sentinel/cases'      => array(
				'summary'   => array( 'sentinel.verdict' => $none ),
				'dashboard' => array(
					'sentinel.case.opened'    => $none,
					'sentinel.false_positive' => $activity,
					'sentinel.cleanup'        => $activity,
				),
			),
			'sentinel/problems'   => array(
				'summary' => array(
					'sentinel.rate_limited'    => $none,
					'sentinel.analysis_failed' => $none,
				),
			),
			'health/uptime'       => array(
				'urgent' => array(
					'monitoring.site.down'      => $safety,
					'monitoring.site.recovered' => $safety,
				),
			),
			'health/audit'        => array(
				'urgent'    => array(
					// Checked every day: a problem that stays the same is emailed once, then listed in the summary.
					'audit.tamper_detected' => $by( array( 'problem_keys' ), $safety + array( 'once' => true ) ),
					'audit.log.cleared'     => array( 'safety' => true, 'each' => true ), // Every clearing is its own incident.
				),
				'summary'   => array(
					'audit.log.dropped'        => $none,
					'audit.chain_restarted'    => $none,
					'audit.erasure_unverified' => $none,
				),
				'dashboard' => array(
					'audit.erasures_adopted' => $none,
					'privacy.erased'         => $none,
				),
			),
			'health/delivery'     => array(
				'dashboard' => array(
					'notifications.sent'              => $none,
					'notifications.test'              => $none,
					'notifications.recipient_unreachable' => $none,
					'notifications.rules_changed'     => $none,
					'reporting.digest.sent'           => $none,
					'report.client_sent'              => $none,
					'telemetry.report.queued'         => $none,
					'telemetry.report.sent'           => $none,
					'agency.whitelabel.auto_disabled' => $none,
				),
			),
			'health/emergency'    => array(
				'urgent'  => array( 'under_attack.enabled' => $safety ),
				'summary' => array( 'under_attack.disabled' => $activity ),
			),
			'health/hub'          => array(
				'urgent'  => array( 'agency.hub_sites_stale' => $by( array( 'sites' ) ) ),
				'summary' => array(
					'agency.hub_action'       => $none,
					'agency.hub_connected'    => $activity,
					'agency.hub_disconnected' => $activity,
				),
			),
		);
	}
}
