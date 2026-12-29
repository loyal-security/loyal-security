<?php
/**
 * What each event type says, whether its reader has to act, and which screen its button opens.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

/**
 * Data for {@see EventGuide}. Keys are literals: during an update an older EventCatalog can still be loaded. A text says
 * only what the code knows when it records the event.
 */
final class GuideTexts {

	/** The reader has to do something. */
	public const ACT = 'act';
	/** Fine if somebody on the team did it. */
	public const CHECK = 'check';
	/** Stopped by the plugin. */
	public const BLOCKED = 'blocked';
	/** For information. */
	public const INFO = 'info';

	/**
	 * Whether the reader has to act, and the screen of the button.
	 *
	 * @return array<string, array{0:string, 1:string}>
	 */
	public static function actions(): array {
		$list = array(
			self::ACT     => array(
				'user'        => array( 'intel.travel.detected', 'auth.breach.detected', 'auth.step_up_locked' ),
				'scanner'     => array( 'scan.finding', 'scan.incomplete', 'incident.filefix.reverted' ),
				'csp'         => array( 'pro.csp_unknown_script' ),
				'plugins'     => array( 'threatintel.vuln.found', 'scanner.vuln_autoupdate_blocked', 'scanner.vuln_autopatch_failed' ),
				'repair'      => array( 'incident.repair.autorollback' ),
				'quarantine'  => array( 'incident.cleanup.manual_review' ),
				'logs'        => array( 'audit.tamper_detected', 'audit.option.suspicious' ),
				'uptime'      => array( 'monitoring.site.down' ),
				'sentinel'    => array( 'sentinel.action.queued' ),
				'hardening'   => array( 'hardening.exposure.finding' ),
				'firewall'    => array( 'woo.checkout.pause_failed' ),
				'backup'      => array( 'backup.offsite_failed' ),
			),
			self::CHECK   => array(
				'user'          => array( 'wp.user.admin_created', 'wp.user.role', 'wp.app_password.created', 'auth.2fa.disabled' ),
				'users'         => array( 'wp.user.deleted', 'wp.user.created', 'incident.accounts_demoted' ),
				'integrity'     => array( 'integrity.changed', 'wp.file.edited' ),
				'general'       => array( 'audit.option.critical' ),
				'plugins'       => array( 'wp.plugin.activated', 'wp.plugin.deactivated', 'wp.plugin.installed' ),
				'themes'        => array( 'wp.theme.switched' ),
				'post'          => array( 'audit.post.suspicious' ),
				'comments'      => array( 'audit.comment.bulk_insert', 'audit.comment.suspicious_url' ),
				'logs'          => array( 'audit.mail.bulk_send', 'audit.mail.suspicious', 'audit.log.cleared', 'auth.2fa.failed', 'settings.protection_weakened' ),
				'firewall'      => array( 'firewall.disabled', 'firewall.allowlist_changed' ),
				'hardening'     => array( 'hardening.reverted', 'hardening.login_url.disabled' ),
				'emergency'     => array( 'under_attack.enabled', 'under_attack.disabled' ),
				'agency'        => array( 'agency.hub_action', 'agency.hub_connected', 'agency.hub_disconnected', 'agency.hub_sites_stale' ),
				'notifications' => array( 'notifications.recipient_changed', 'notifications.recipient_unreachable', 'notifications.rules_changed' ),
				'quarantine'    => array( 'incident.file.delete.reverted' ),
			),
			self::BLOCKED => array(
				'logs'     => array( 'waf.block', 'waf.vpatch', 'auth.login.blocked', 'auth.passkey.login_failed', 'attack.surge' ),
				'firewall' => array( 'waf.ratelimit', 'waf.bruteforce', 'waf.ban.added', 'waf.ban.refused', 'waf.geo.block', 'waf.bot.block', 'waf.ddos', 'waf.query_cardinality', 'waf.filter_cap', 'waf.campaign_limit', 'woo.checkout.paused' ),
				'hardening' => array( 'hardening.login_url.probe_blocked', 'hardening.author_enum.blocked', 'hardening.ssrf.blocked', 'hardening.cors.blocked' ),
			),
			self::INFO    => array(
				'logs'          => array( 'auth.login.success', 'auth.passkey.login_success', 'auth.logout', 'auth.session.destroyed', 'auth.login.failed', 'auth.password.rejected', 'login.stuffing.would_verify', 'login.stuffing.verify_on', 'http.ajax.nopriv', 'http.csrf.attempt', 'http.redirect.open', 'audit.post.created', 'wp.cron.scheduled', 'audit.log.dropped', 'audit.chain_restarted', 'audit.erasure_unverified', 'audit.erasures_adopted', 'privacy.erased', 'auth.step_up_sent', 'auth.step_up_passed', 'notifications.summary', 'notifications.activity', 'notifications.followup', 'notifications.held', 'notifications.digest' ),
				'2fa'           => array( 'auth.2fa.enrolled', 'auth.2fa.success', 'auth.passkey.registered', 'auth.passkey.removed', 'auth.device.trusted', 'auth.device.trust_revoked' ),
				'firewall'      => array( 'waf.ban.removed', 'waf.geo.escalation', 'waf.patchgap.protected', 'firewall.rule_builder_saved', 'woo.checkout.would_pause', 'woo.checkout.brake_on', 'woo.checkout.brake_off', 'woo.checkout.would_brake', 'woo.checkout.verify_skipped', 'intel.reputation.refreshed' ),
				'settings'      => array( 'auth.captcha.unreachable' ),
				'hardening'     => array( 'hardening.applied', 'hardening.host_injection', 'hardening.host_redirect', 'hardening.xmlrpc.probe', 'hardening.xmlrpc.multicall', 'hardening.rest.learning', 'hardening.honeypot_hit', 'hardening.login_url.enabled' ),
				'scanner'       => array( 'scan.started', 'scan.completed', 'scanner.db_cleaned', 'scanner.db_restored' ),
				'integrity'     => array( 'integrity.incomplete', 'integrity.resolved' ),
				'quarantine'    => array( 'incident.quarantine.add', 'incident.quarantine.restore', 'incident.cleanup.started', 'incident.cleanup.completed' ),
				'repair'        => array( 'incident.recovered', 'incident.permissions.reset', 'incident.core.repaired', 'incident.plugin.repaired', 'incident.filefix.applied', 'incident.file.deleted', 'incident.lockdown', 'incident.recovery_started', 'incident.recovery_completed' ),
				'threatintel'   => array( 'intel.vpatch.auto_applied', 'threatintel.synced', 'threatintel.sync.failed' ),
				'plugins'       => array( 'scanner.vuln_autopatched' ),
				'core'          => array( 'wp.core.updated' ),
				'backup'        => array( 'incident.backup.created', 'incident.backup.restored', 'incident.backup.storage_high', 'incident.backup.incomplete_removed', 'backup.offsite_upload', 'backup.offsite_fetch' ),
				'uptime'        => array( 'monitoring.site.recovered' ),
				'sentinel'      => array( 'sentinel.case.opened', 'sentinel.verdict', 'sentinel.action.taken', 'sentinel.action.reversed', 'sentinel.false_positive', 'sentinel.cleanup', 'sentinel.crawler_learned', 'sentinel.crawler_removed', 'sentinel.rate_limited', 'sentinel.analysis_failed' ),
				'notifications' => array( 'settings.changed', 'notifications.sent', 'notifications.test', 'reporting.digest.sent', 'report.client_sent' ),
				'telemetry'     => array( 'telemetry.consent.changed', 'telemetry.report.queued', 'telemetry.report.sent' ),
				'agency'        => array( 'agency.whitelabel.auto_disabled' ),
			),
		);
		$out = array();
		foreach ( $list as $verdict => $screens ) {
			foreach ( $screens as $screen => $types ) {
				foreach ( $types as $type ) {
					$out[ $type ] = array( $verdict, $screen );
				}
			}
		}
		return $out;
	}

	/**
	 * The button of a screen.
	 *
	 * @param string $screen Key used in {@see actions()}.
	 * @return array{label:string, url:string}
	 */
	public static function button( string $screen ): array {
		$wp = array(
			'users'    => array( __( 'Open Users', 'loyal-security' ), 'users.php' ),
			'user'     => array( __( 'Open the account', 'loyal-security' ), 'users.php' ),
			'plugins'  => array( __( 'Open Plugins', 'loyal-security' ), 'plugins.php' ),
			'themes'   => array( __( 'Open Themes', 'loyal-security' ), 'themes.php' ),
			'core'     => array( __( 'Open Updates', 'loyal-security' ), 'update-core.php' ),
			'general'  => array( __( 'Open General Settings', 'loyal-security' ), 'options-general.php' ),
			'comments' => array( __( 'Open Comments', 'loyal-security' ), 'edit-comments.php' ),
			'post'     => array( __( 'Open the content', 'loyal-security' ), 'edit.php' ),
		);
		if ( isset( $wp[ $screen ] ) ) {
			return array( 'label' => $wp[ $screen ][0], 'url' => (string) admin_url( $wp[ $screen ][1] ) );
		}
		$labels = array(
			'logs'          => __( 'Open the Audit Log', 'loyal-security' ),
			'firewall'      => __( 'Open the Firewall', 'loyal-security' ),
			'scanner'       => __( 'Open the Scanner', 'loyal-security' ),
			'integrity'     => __( 'Review the files', 'loyal-security' ),
			'quarantine'    => __( 'Open Quarantine', 'loyal-security' ),
			'repair'        => __( 'Open the Repair Center', 'loyal-security' ),
			'backup'        => __( 'Open Backups', 'loyal-security' ),
			'hardening'     => __( 'Open Hardening', 'loyal-security' ),
			'csp'           => __( 'Open Content Security Policy', 'loyal-security' ),
			'threatintel'   => __( 'Open Threat Intelligence', 'loyal-security' ),
			'emergency'     => __( 'Open Under Attack Mode', 'loyal-security' ),
			'sentinel'      => __( 'Open Sentinel AI', 'loyal-security' ),
			'uptime'        => __( 'Open the Uptime Monitor', 'loyal-security' ),
			'agency'        => __( 'Open Agency and Hub', 'loyal-security' ),
			'notifications' => __( 'Open Notifications', 'loyal-security' ),
			'telemetry'     => __( 'Open Telemetry', 'loyal-security' ),
			'settings'      => __( 'Open Settings', 'loyal-security' ),
			'2fa'           => __( 'Open Two-Factor', 'loyal-security' ),
		);
		if ( ! isset( $labels[ $screen ] ) ) {
			$screen = 'logs';
		}
		$path = 'admin.php?page=loyal-security#/' . $screen;
		// Texts are also read where wp-admin addresses are not available.
		return array( 'label' => $labels[ $screen ], 'url' => function_exists( 'admin_url' ) ? (string) admin_url( $path ) : $path );
	}

	/**
	 * Texts of the types {@see EventGuide} has none of its own for, and replacements for some it has.
	 *
	 * @return array<string, array{title:string,icon:string,meaning:string,legit:string,fix:string[]}>
	 */
	public static function map(): array {
		$e = static function ( string $icon, string $title, string $meaning, string $legit, string ...$fix ): array {
			return array(
				'title'   => $title,
				'icon'    => $icon,
				'meaning' => $meaning,
				'legit'   => $legit,
				'fix'     => $fix,
			);
		};

		$yours   = __( 'Normal if you or a colleague did this.', 'loyal-security' );
		$routine = __( 'Routine.', 'loyal-security' );
		$nothing = __( 'No action needed.', 'loyal-security' );
		$unknown = __( 'If nobody on your team did this, change the administrator passwords and check the Audit Log.', 'loyal-security' );
		$check   = __( 'Ask the owner of the account whether this was them.', 'loyal-security' );

		return array(
			/* Accounts */
			'wp.user.deleted'              => $e( '👤', __( 'A user account was deleted', 'loyal-security' ), __( 'An account was removed from the site.', 'loyal-security' ), $yours, $unknown ),
			'wp.user.created'              => $e( '👤', __( 'A user account was created', 'loyal-security' ), __( 'A new account was added to the site. It may have been added by an administrator or by someone registering.', 'loyal-security' ), __( 'Normal on sites where visitors can register or shop.', 'loyal-security' ), __( 'No action needed unless you do not expect new accounts.', 'loyal-security' ) ),
			'incident.accounts_demoted'    => $e( '🔻', __( 'Accounts lost their administrator role', 'loyal-security' ), __( 'Recovery mode lowered the role of the accounts listed below.', 'loyal-security' ), __( 'Expected while cleaning up after an incident.', 'loyal-security' ), __( 'Give the role back to anyone who should have it, after you know the account is theirs.', 'loyal-security' ) ),
			'auth.2fa.disabled'            => $e( '🔓', __( 'Two-factor sign-in was switched off', 'loyal-security' ), __( 'Two-factor sign-in was removed from an account, so its password alone is now enough.', 'loyal-security' ), __( 'Normal when someone changes their phone and sets it up again.', 'loyal-security' ), $check, __( 'If it was not them, reset the password and switch two-factor sign-in on again.', 'loyal-security' ) ),
			'wp.app_password.created'      => $e( '🗝️', __( 'An application password was created', 'loyal-security' ), __( 'A new application password lets a program act as this account without the normal sign-in.', 'loyal-security' ), __( 'Normal when you connect an app or a service to the site.', 'loyal-security' ), __( 'If you do not know the app, revoke the password in the account profile and reset the account password.', 'loyal-security' ) ),
			'auth.passkey.removed'         => $e( '🔐', __( 'A passkey was removed', 'loyal-security' ), __( 'A passkey can no longer be used to sign in to the account.', 'loyal-security' ), $yours, $check ),
			'auth.device.trust_revoked'    => $e( '💻', __( 'A trusted device was removed', 'loyal-security' ), __( 'The device will be asked for the second sign-in step again.', 'loyal-security' ), $yours, $nothing ),
			'auth.2fa.enrolled'            => $e( '🔐', __( 'Two-factor sign-in was switched on', 'loyal-security' ), __( 'An account set up two-factor sign-in.', 'loyal-security' ), $routine, $nothing ),
			'auth.2fa.success'             => $e( '🔐', __( 'A two-factor code was accepted', 'loyal-security' ), __( 'The second sign-in step was passed.', 'loyal-security' ), $routine, $nothing ),
			'auth.passkey.registered'      => $e( '🔐', __( 'A passkey was added', 'loyal-security' ), __( 'A new passkey can now be used to sign in to the account.', 'loyal-security' ), $yours, $check ),
			'auth.device.trusted'          => $e( '💻', __( 'A device was marked as trusted', 'loyal-security' ), __( 'The second sign-in step will not be asked on this device for a while.', 'loyal-security' ), $routine, $nothing ),
			'auth.step_up_sent'            => $e( '✉️', __( 'A sign-in code was sent by email', 'loyal-security' ), __( 'A sign-in looked different from usual, so a code was emailed to the account before letting it in.', 'loyal-security' ), __( 'Normal after travel or a new connection.', 'loyal-security' ), $nothing ),
			'auth.step_up_passed'          => $e( '✅', __( 'An emailed sign-in code was accepted', 'loyal-security' ), __( 'The extra check of an unusual sign-in was passed.', 'loyal-security' ), $routine, $nothing ),
			'auth.breach.detected'         => $e( '🧨', __( 'A password found in a data breach was used', 'loyal-security' ), __( 'The password of an account appears in lists of passwords leaked from other services.', 'loyal-security' ), __( 'This is common when the same password is used on several sites.', 'loyal-security' ), __( 'Have the owner change the password now, to one used nowhere else.', 'loyal-security' ) ),
			'auth.password.rejected'       => $e( '🔑', __( 'A weak or leaked password was refused', 'loyal-security' ), __( 'Someone tried to set a password that does not meet your password rules.', 'loyal-security' ), $routine, $nothing ),

			/* Sign-ins */
			'auth.login.success'           => $e( '✅', __( 'Someone signed in', 'loyal-security' ), __( 'A sign-in succeeded.', 'loyal-security' ), $routine, $nothing ),
			'auth.passkey.login_success'   => $e( '✅', __( 'Someone signed in with a passkey', 'loyal-security' ), __( 'A sign-in with a passkey succeeded.', 'loyal-security' ), $routine, $nothing ),
			'auth.logout'                  => $e( '🚪', __( 'Someone signed out', 'loyal-security' ), __( 'A user ended their session.', 'loyal-security' ), $routine, $nothing ),
			'auth.session.destroyed'       => $e( '🚪', __( 'A sign-in session was ended', 'loyal-security' ), __( 'A session was closed before the user signed out, for the reason shown below.', 'loyal-security' ), $routine, $nothing ),
			'auth.login.blocked'           => $e( '⛔', __( 'A sign-in attempt was refused', 'loyal-security' ), __( 'A sign-in was not let through.', 'loyal-security' ), __( 'A real user can meet this after several wrong passwords.', 'loyal-security' ), __( 'No action needed unless a real user is locked out: check the bans under Firewall.', 'loyal-security' ) ),
			'auth.2fa.failed'              => $e( '🔑', __( 'A wrong two-factor code was entered', 'loyal-security' ), __( 'The password step was passed, but the second step failed.', 'loyal-security' ), __( 'One wrong code is usually a typing mistake. Several in a row can mean that somebody else has the password.', 'loyal-security' ), $check, __( 'If it was not them, reset the password.', 'loyal-security' ) ),
			'auth.passkey.login_failed'    => $e( '🔑', __( 'A passkey sign-in failed', 'loyal-security' ), __( 'A sign-in with a passkey was not accepted.', 'loyal-security' ), __( 'Usually a passkey that was removed, or a cancelled prompt.', 'loyal-security' ), $nothing ),
			'auth.step_up_locked'          => $e( '⛔', __( 'Too many wrong emailed sign-in codes', 'loyal-security' ), __( 'The password was accepted, then the emailed code was entered wrong several times and the attempt was locked. Somebody else may know the password.', 'loyal-security' ), __( 'It can be the real owner who mistyped or used an old code.', 'loyal-security' ), $check, __( 'If it was not them, change the password now.', 'loyal-security' ) ),
			'hardening.login_url.probe_blocked' => $e( '🚪', __( 'Someone looked for the old sign-in address', 'loyal-security' ), __( 'A visitor asked for the standard WordPress sign-in address while you use your own one. They were turned away.', 'loyal-security' ), __( 'Bots try this all the time. A colleague with an old bookmark does too.', 'loyal-security' ), $nothing ),
			'hardening.author_enum.blocked' => $e( '🕵️', __( 'Someone tried to list user names', 'loyal-security' ), __( 'A visitor tried to find out the sign-in names on your site and was not given them.', 'loyal-security' ), __( 'Common automated probing.', 'loyal-security' ), $nothing ),

			/* Firewall */
			'waf.ban.removed'              => $e( '🔓', __( 'An IP ban was lifted', 'loyal-security' ), __( 'The address can reach the site again.', 'loyal-security' ), $yours, $nothing ),
			'waf.ratelimit'                => $e( '🐢', __( 'A visitor was slowed down', 'loyal-security' ), __( 'One address made more requests than the rate limit allows, and the extra ones were refused.', 'loyal-security' ), __( 'A crawler, an import tool or a busy shared connection can reach the limit.', 'loyal-security' ), __( 'No action needed. If real visitors are affected, raise the limit under Firewall.', 'loyal-security' ) ),
			'waf.query_cardinality'        => $e( '🔁', __( 'Many different search links were refused', 'loyal-security' ), __( 'Requests with ever-changing address parameters were refused to protect the site cache and database.', 'loyal-security' ), __( 'Aggressive crawlers can do this.', 'loyal-security' ), __( 'No action needed. If real visitors are affected, adjust the limit under Firewall.', 'loyal-security' ) ),
			'waf.filter_cap'               => $e( '🧮', __( 'A request with too many filters was refused', 'loyal-security' ), __( 'A page was asked for with more filter values than your limit allows.', 'loyal-security' ), __( 'Crawlers that follow every filter link on a shop do this.', 'loyal-security' ), __( 'No action needed. If shoppers are affected, raise the limit under Firewall.', 'loyal-security' ) ),
			'waf.bot.block'                => $e( '🤖', __( 'An unwanted bot was refused', 'loyal-security' ), __( 'A visitor identified as a bot that your rules do not allow was refused.', 'loyal-security' ), __( 'Check the program name below if a service you use stops working.', 'loyal-security' ), __( 'No action needed. To let this bot in, change the bot rules under Firewall.', 'loyal-security' ) ),
			'waf.geo.block'                => $e( '🌍', __( 'A visitor from a blocked country was refused', 'loyal-security' ), __( 'Your country rules refused this request.', 'loyal-security' ), __( 'Real visitors travelling or using a VPN can be affected.', 'loyal-security' ), __( 'No action needed. To change the countries, open Firewall.', 'loyal-security' ) ),
			'waf.geo.escalation'           => $e( '🌍', __( 'A country was blocked for a while', 'loyal-security' ), __( 'Many failed sign-ins came from one country, so requests from it are blocked for a limited time.', 'loyal-security' ), __( 'Your own users in that country are affected too until the block ends.', 'loyal-security' ), __( 'If you have users there, end the block under Firewall.', 'loyal-security' ) ),
			'waf.campaign_limit'           => $e( '🚧', __( 'A coordinated wave of requests was limited', 'loyal-security' ), __( 'Many requests that behave the same way reached a campaign rule, and the extra ones were refused.', 'loyal-security' ), __( 'A sale or a popular link can bring a sudden crowd: look at the addresses before you tighten anything.', 'loyal-security' ), __( 'No action needed. Review the campaign rule under Firewall if real visitors are affected.', 'loyal-security' ) ),
			'firewall.allowlist_changed'   => $e( '📝', __( 'The firewall allow list was changed', 'loyal-security' ), __( 'Addresses on the allow list are not checked by the firewall.', 'loyal-security' ), $yours, $unknown ),
			'firewall.rule_builder_saved'  => $e( '🧱', __( 'A custom firewall rule was saved', 'loyal-security' ), __( 'A rule made in the rule builder was added or changed.', 'loyal-security' ), $yours, $unknown ),
			'firewall.disabled'            => $e( '🔓', __( 'The firewall was switched off', 'loyal-security' ), __( 'Requests are no longer checked by the firewall.', 'loyal-security' ), __( 'Expected if you switched it off on purpose, for example while looking for a conflict.', 'loyal-security' ), __( 'Switch it back on under Firewall.', 'loyal-security' ) ),

			/* Files, scans, repairs */
			'integrity.changed'            => $e( '📝', __( 'Files were changed', 'loyal-security' ), __( 'A WordPress, plugin or theme file no longer matches its official version or its recorded state. A change nobody made can be a sign of a backdoor.', 'loyal-security' ), __( 'Expected right after you update or edit a plugin or theme. Suspicious if nothing was updated recently.', 'loyal-security' ), __( 'If you just updated or edited something, there is nothing to do.', 'loyal-security' ), __( 'Otherwise review the files, then restore them from the Repair Center or reinstall the plugin or theme.', 'loyal-security' ) ),
			'scan.started'                 => $e( '🔬', __( 'A malware scan started', 'loyal-security' ), __( 'A scan of the site began.', 'loyal-security' ), $routine, $nothing ),
			'scan.completed'               => $e( '🔬', __( 'A malware scan finished', 'loyal-security' ), __( 'A scan of the site ran to the end.', 'loyal-security' ), $routine, $nothing ),
			'wp.file.edited'               => $e( '✏️', __( 'A file was edited in the dashboard', 'loyal-security' ), __( 'A plugin or theme file was changed with the built-in editor.', 'loyal-security' ), $yours, $unknown ),
			'incident.filefix.reverted'    => $e( '↩️', __( 'A file fix was undone', 'loyal-security' ), __( 'The file was put back as it was before the fix, so what the fix removed is there again.', 'loyal-security' ), __( 'Expected if you undid it because something stopped working.', 'loyal-security' ), __( 'Run a scan and decide what to do with the file.', 'loyal-security' ) ),
			'incident.file.delete.reverted' => $e( '↩️', __( 'A deleted file was brought back', 'loyal-security' ), __( 'A file removed earlier was restored from its copy.', 'loyal-security' ), __( 'Expected if you restored it because something stopped working.', 'loyal-security' ), __( 'Run a scan and decide what to do with the file.', 'loyal-security' ) ),
			'incident.repair.autorollback' => $e( '↩️', __( 'A repair was rolled back automatically', 'loyal-security' ), __( 'A repair of a file caused an error, so the plugin tried to put the earlier file back. The file has not been repaired.', 'loyal-security' ), __( 'This protects the site from a repair that would break it.', 'loyal-security' ), __( 'Open the Repair Center and check the file, or reinstall the plugin or theme it belongs to.', 'loyal-security' ) ),
			'incident.quarantine.restore'  => $e( '↩️', __( 'A file was restored from quarantine', 'loyal-security' ), __( 'A quarantined file is back in its place and can run again.', 'loyal-security' ), $yours, __( 'If you did not restore it, quarantine it again and change the administrator passwords.', 'loyal-security' ) ),
			'incident.recovered'           => $e( '🩺', __( 'Missing or changed files were recovered', 'loyal-security' ), __( 'Files were restored from trusted copies.', 'loyal-security' ), $yours, __( 'Check the site, and look at the counts below for any that failed.', 'loyal-security' ) ),
			'incident.permissions.reset'   => $e( '🧷', __( 'File permissions were reset', 'loyal-security' ), __( 'Permissions of files and folders were set back to safe values.', 'loyal-security' ), $yours, $nothing ),
			'incident.core.repaired'       => $e( '🧰', __( 'WordPress core files were repaired', 'loyal-security' ), __( 'Core files were replaced with official copies.', 'loyal-security' ), $yours, __( 'Check the site, and look at the counts below for any that failed.', 'loyal-security' ) ),
			'incident.plugin.repaired'     => $e( '🧰', __( 'A plugin was repaired', 'loyal-security' ), __( 'The files of a plugin were replaced with a clean copy.', 'loyal-security' ), $yours, __( 'Check that the plugin works as before.', 'loyal-security' ) ),
			'incident.filefix.applied'     => $e( '🩹', __( 'Unsafe code was removed from a file', 'loyal-security' ), __( 'A file was changed to take out unsafe code. A copy of the earlier file was kept.', 'loyal-security' ), $yours, __( 'Check the site; the change can be undone in the Repair Center.', 'loyal-security' ) ),
			'incident.file.deleted'        => $e( '🗑️', __( 'A suspicious file was deleted', 'loyal-security' ), __( 'A file was removed. A copy was kept so it can be restored.', 'loyal-security' ), $yours, __( 'Check the site; restore the copy if something is missing.', 'loyal-security' ) ),
			'incident.cleanup.started'     => $e( '🧽', __( 'A cleanup started', 'loyal-security' ), __( 'The cleanup of scan findings began.', 'loyal-security' ), $yours, $nothing ),
			'incident.cleanup.completed'   => $e( '🧽', __( 'A cleanup finished', 'loyal-security' ), __( 'The counts below say what was repaired, quarantined and left for you.', 'loyal-security' ), $yours, __( 'Deal with anything listed as needing a manual review, then scan again.', 'loyal-security' ) ),
			'incident.cleanup.manual_review' => $e( '🔎', __( 'A file needs your review', 'loyal-security' ), __( 'A cleanup could not safely repair this file by itself, so it was left as it is.', 'loyal-security' ), __( 'It can be a false alarm, for example a file you changed on purpose.', 'loyal-security' ), __( 'Open the file, or ask your developer to, and quarantine or restore it.', 'loyal-security' ) ),
			'incident.lockdown'            => $e( '🔒', __( 'Lockdown steps were run', 'loyal-security' ), __( 'Recovery mode ran the lockdown steps listed below.', 'loyal-security' ), $yours, __( 'Check the results, and repeat any step that failed.', 'loyal-security' ) ),
			'incident.recovery_started'    => $e( '🚑', __( 'Recovery mode was started', 'loyal-security' ), __( 'Somebody began the guided recovery of the site.', 'loyal-security' ), $yours, $unknown ),
			'incident.recovery_completed'  => $e( '🏁', __( 'Recovery mode was finished', 'loyal-security' ), __( 'The guided recovery of the site was marked as done.', 'loyal-security' ), $yours, __( 'Change passwords and keys if you have not, and scan again in a few days.', 'loyal-security' ) ),
			'scanner.db_restored'          => $e( '↩️', __( 'Cleaned database content was restored', 'loyal-security' ), __( 'Content that had been removed from the database was put back.', 'loyal-security' ), $yours, __( 'Run a scan and check the content.', 'loyal-security' ) ),

			/* Vulnerabilities and updates */
			'scanner.vuln_autoupdate_blocked' => $e( '🧱', __( 'A vulnerable plugin could not be updated automatically', 'loyal-security' ), __( 'A plugin with a known vulnerability has an update, but the automatic update cannot run here, for the reason shown below. Until it is updated, the known weakness stays open on your site.', 'loyal-security' ), __( 'Some hosts switch automatic updates off on purpose.', 'loyal-security' ), __( 'Update the plugin yourself from the Plugins screen.', 'loyal-security' ) ),
			'scanner.vuln_autopatched'     => $e( '✅', __( 'A vulnerable plugin was updated automatically', 'loyal-security' ), __( 'A plugin with a known vulnerability was updated because automatic security updates are on.', 'loyal-security' ), __( 'Expected with that setting.', 'loyal-security' ), __( 'Check that the site works as before.', 'loyal-security' ) ),
			'scanner.vuln_autopatch_failed' => $e( '⚠️', __( 'The automatic update of a vulnerable plugin failed', 'loyal-security' ), __( 'A plugin with a known vulnerability was not updated. Until it is, the known weakness stays open on your site.', 'loyal-security' ), __( 'Updates can fail for a licence, a download or a file permission.', 'loyal-security' ), __( 'Update the plugin yourself; if there is no working update, consider switching it off.', 'loyal-security' ) ),
			'threatintel.synced'           => $e( '🔄', __( 'Threat data was updated', 'loyal-security' ), __( 'New rules or lists were downloaded.', 'loyal-security' ), $routine, $nothing ),
			'threatintel.sync.failed'      => $e( '📵', __( 'Threat data could not be updated', 'loyal-security' ), __( 'A download was not accepted, so the earlier data stays in use.', 'loyal-security' ), __( 'A single failure usually fixes itself at the next update.', 'loyal-security' ), __( 'If it repeats, check under Threat Intelligence that your server can reach the service.', 'loyal-security' ) ),

			/* Site changes */
			'wp.plugin.installed'          => $e( '📦', __( 'A plugin was installed', 'loyal-security' ), __( 'New plugin files were added to the site.', 'loyal-security' ), $yours, __( 'If nobody on your team installed it, delete it and change the administrator passwords.', 'loyal-security' ) ),
			'wp.theme.switched'            => $e( '🎨', __( 'The theme was changed', 'loyal-security' ), __( 'The site now uses a different theme.', 'loyal-security' ), $yours, $unknown ),
			'wp.core.updated'              => $e( '⬆️', __( 'WordPress was updated', 'loyal-security' ), __( 'A new version of WordPress was installed.', 'loyal-security' ), __( 'WordPress installs minor updates by itself.', 'loyal-security' ), __( 'Check that the site works as before.', 'loyal-security' ) ),
			'audit.post.created'           => $e( '📄', __( 'New content was created', 'loyal-security' ), __( 'A post or page was added.', 'loyal-security' ), $routine, $nothing ),
			'audit.post.suspicious'        => $e( '📄', __( 'A post looks like spam or has hidden content', 'loyal-security' ), __( 'Saved content matched a pattern that spam and injected links often use.', 'loyal-security' ), __( 'Some page builders hide content on purpose.', 'loyal-security' ), __( 'Open the content and remove anything you did not write.', 'loyal-security' ) ),
			'audit.comment.bulk_insert'    => $e( '💬', __( 'Many comments arrived from one address', 'loyal-security' ), __( 'The same email address posted many comments in a few minutes.', 'loyal-security' ), __( 'Usually comment spam.', 'loyal-security' ), __( 'Check the comments and your anti-spam settings.', 'loyal-security' ) ),
			'audit.comment.suspicious_url' => $e( '💬', __( 'A comment with suspicious links was posted', 'loyal-security' ), __( 'A comment carries links often used by spam.', 'loyal-security' ), __( 'A real visitor can post such a link too.', 'loyal-security' ), __( 'Check the comment before approving it.', 'loyal-security' ) ),
			'audit.mail.bulk_send'         => $e( '📨', __( 'Your site sent many emails in a minute', 'loyal-security' ), __( 'An unusual number of emails left the site in a short time.', 'loyal-security' ), __( 'Normal for a newsletter or many shop orders.', 'loyal-security' ), __( 'If you did not send a mailing, check the Audit Log and run a malware scan.', 'loyal-security' ) ),
			'audit.mail.suspicious'        => $e( '📨', __( 'An email with a suspicious subject was sent', 'loyal-security' ), __( 'An email that left your site has a subject that spam often uses.', 'loyal-security' ), __( 'A real message can use the same words.', 'loyal-security' ), __( 'If you do not know this email, run a malware scan.', 'loyal-security' ) ),
			'wp.cron.scheduled'            => $e( '⏰', __( 'A scheduled task was added', 'loyal-security' ), __( 'A plugin, theme or WordPress planned a task to run later.', 'loyal-security' ), $routine, $nothing ),
			'telemetry.consent.changed'    => $e( 'ℹ️', __( 'The usage data choice was changed', 'loyal-security' ), __( 'Sending anonymous usage data was switched on or off.', 'loyal-security' ), $yours, $nothing ),

			/* Hardening */
			'hardening.reverted'           => $e( '🔓', __( 'A hardening protection was switched back', 'loyal-security' ), __( 'A protection that had been applied is no longer in place.', 'loyal-security' ), __( 'Expected if you switched it off, or if the plugin undid it because it did not work on this server.', 'loyal-security' ), __( 'Open Hardening to see the item and apply it again if you want it.', 'loyal-security' ) ),
			'hardening.applied'            => $e( '🔒', __( 'A hardening protection was applied', 'loyal-security' ), __( 'A protection was switched on.', 'loyal-security' ), $yours, $nothing ),
			'hardening.login_url.disabled' => $e( '🔓', __( 'The custom sign-in address was switched off', 'loyal-security' ), __( 'The standard WordPress sign-in address works again.', 'loyal-security' ), __( 'Expected if you switched it off on purpose.', 'loyal-security' ), __( 'Switch it on again if this was not intended.', 'loyal-security' ) ),
			'hardening.login_url.enabled'  => $e( '🔒', __( 'A custom sign-in address was switched on', 'loyal-security' ), __( 'Sign-in now uses your own address.', 'loyal-security' ), $yours, __( 'Keep the new address somewhere safe.', 'loyal-security' ) ),
			'hardening.rest.learning'      => $e( '📚', __( 'A REST route was noted while learning', 'loyal-security' ), __( 'Learning mode records which parts of the REST API your site uses, without blocking them.', 'loyal-security' ), $routine, $nothing ),
			'hardening.cors.blocked'       => $e( '🚫', __( 'Another website was not allowed to read your site', 'loyal-security' ), __( 'A page on a website you do not trust asked for data from your site, and permission was not given.', 'loyal-security' ), __( 'A service of your own on another domain needs to be on the trusted list.', 'loyal-security' ), __( 'No action needed unless the website is yours: then add it under Hardening.', 'loyal-security' ) ),
			'hardening.xmlrpc.probe'       => $e( '📡', __( 'The XML-RPC interface was probed', 'loyal-security' ), __( 'A visitor tested the old XML-RPC interface of WordPress.', 'loyal-security' ), __( 'Some apps and services still use it.', 'loyal-security' ), __( 'If you use no such app, you can switch XML-RPC off under Hardening.', 'loyal-security' ) ),
			'hardening.xmlrpc.multicall'   => $e( '📡', __( 'Many XML-RPC commands were sent in one request', 'loyal-security' ), __( 'One request asked for many operations at once, a method often used to guess passwords.', 'loyal-security' ), __( 'Some apps and services do this legitimately.', 'loyal-security' ), __( 'If you use no such app, you can switch XML-RPC off under Hardening.', 'loyal-security' ) ),
			'http.csrf.attempt'            => $e( '🎯', __( 'A form was sent from another website', 'loyal-security' ), __( 'An action arrived with a referring page on a different site. This can be a forged action on behalf of a user. Whether it was stopped depends on your setting.', 'loyal-security' ), __( 'Payment services and other tools of yours can send such requests.', 'loyal-security' ), __( 'Check the referring site below. If you do not know it, make sure blocking is on under Hardening.', 'loyal-security' ) ),
			'http.redirect.open'           => $e( '↪️', __( 'A redirect to another website was requested', 'loyal-security' ), __( 'A request asked your site to send the visitor to another domain. Such links are used in phishing. Whether it was stopped depends on your setting.', 'loyal-security' ), __( 'Some plugins send visitors to other sites on purpose.', 'loyal-security' ), __( 'Check the destination below. If you do not know it, make sure blocking is on under Hardening.', 'loyal-security' ) ),

			/* Backups */
			'incident.backup.created'      => $e( '💾', __( 'A backup was created', 'loyal-security' ), __( 'A new backup of the site was saved.', 'loyal-security' ), $routine, $nothing ),
			'incident.backup.restored'     => $e( '⏪', __( 'A backup was restored', 'loyal-security' ), __( 'The site, or part of it, was put back to an earlier state.', 'loyal-security' ), $yours, __( 'Check the site, and update anything that went back to an older version.', 'loyal-security' ) ),
			'incident.backup.storage_high' => $e( '🗄️', __( 'Backups are using a lot of disk space', 'loyal-security' ), __( 'The stored backups passed the size you set for a warning.', 'loyal-security' ), __( 'Normal as the site grows.', 'loyal-security' ), __( 'Delete old backups, or raise the limit under Backups.', 'loyal-security' ) ),
			'incident.backup.incomplete_removed' => $e( '🧹', __( 'An unfinished backup was removed', 'loyal-security' ), __( 'A backup that never finished was deleted, because it could not be restored.', 'loyal-security' ), __( 'Can happen when the server ran out of time or space.', 'loyal-security' ), __( 'Make a new backup and check that it finishes.', 'loyal-security' ) ),
			'backup.offsite_upload'        => $e( '☁️', __( 'A backup was copied off the server', 'loyal-security' ), __( 'A copy of a backup was uploaded to your storage service.', 'loyal-security' ), $routine, $nothing ),
			'backup.offsite_fetch'         => $e( '☁️', __( 'A backup was fetched from your storage', 'loyal-security' ), __( 'A backup was downloaded from your storage service to this server.', 'loyal-security' ), $yours, $nothing ),
			'backup.offsite_failed'        => $e( '☁️', __( 'An off-site backup copy failed', 'loyal-security' ), __( 'A backup could not be copied to or from your storage service.', 'loyal-security' ), __( 'A short outage can cause one failure.', 'loyal-security' ), __( 'Check the storage settings under Backups and run the copy again.', 'loyal-security' ) ),

			/* Health */
			'audit.tamper_detected'        => $e( '🧾', __( 'The audit log does not match its seals', 'loyal-security' ), __( 'The integrity check found records that were changed or are missing compared with what was sealed.', 'loyal-security' ), __( 'A database restore or a manual edit of the log table causes this too.', 'loyal-security' ), __( 'If you did not restore or edit the database, treat the site as compromised: change passwords and run a scan.', 'loyal-security' ), __( 'Open the Audit Log to see the result of the check.', 'loyal-security' ) ),
			'audit.log.cleared'            => $e( '🗑️', __( 'The audit log was cleared', 'loyal-security' ), __( 'Records were deleted from the audit log by an administrator action.', 'loyal-security' ), $yours, $unknown ),
			'audit.log.dropped'            => $e( '📉', __( 'Some events were not recorded', 'loyal-security' ), __( 'The audit log left out events, usually because very many arrived at once.', 'loyal-security' ), __( 'Can happen during a heavy attack.', 'loyal-security' ), __( 'No action needed unless it repeats without heavy traffic: then check the database.', 'loyal-security' ) ),
			'audit.chain_restarted'        => $e( '🔗', __( 'The audit log sealing started again', 'loyal-security' ), __( 'A new chain of seals was begun. Earlier records are checked separately.', 'loyal-security' ), __( 'Expected after a move, a restore or a change of keys.', 'loyal-security' ), __( 'No action needed if you moved or restored the site.', 'loyal-security' ) ),
			'audit.erasure_unverified'     => $e( '❔', __( 'An erasure in the audit log could not be verified', 'loyal-security' ), __( 'The integrity check could not confirm that some removed personal data was removed by a privacy request.', 'loyal-security' ), __( 'Expected after the security keys of the site change.', 'loyal-security' ), __( 'Open the Audit Log to see the result of the check.', 'loyal-security' ) ),
			'audit.erasures_adopted'       => $e( '🔏', __( 'Earlier privacy erasures were accepted', 'loyal-security' ), __( 'Erasures made before were recorded so the integrity check accepts them.', 'loyal-security' ), $yours, $nothing ),
			'notifications.sent'           => $e( '🔔', __( 'A notification was sent', 'loyal-security' ), __( 'The plugin sent an alert.', 'loyal-security' ), $routine, $nothing ),
			'reporting.digest.sent'        => $e( '📊', __( 'The weekly digest was sent', 'loyal-security' ), __( 'The security digest went out by email.', 'loyal-security' ), $routine, $nothing ),
			'report.client_sent'           => $e( '📊', __( 'A client report was sent', 'loyal-security' ), __( 'The monthly report went out to the client address.', 'loyal-security' ), $routine, $nothing ),
			'telemetry.report.queued'      => $e( 'ℹ️', __( 'An anonymous report was prepared', 'loyal-security' ), __( 'Usage data you agreed to share is waiting to be sent.', 'loyal-security' ), $routine, $nothing ),
			'telemetry.report.sent'        => $e( 'ℹ️', __( 'Anonymous reports were sent', 'loyal-security' ), __( 'Usage data you agreed to share was sent.', 'loyal-security' ), $routine, $nothing ),
			'agency.whitelabel.auto_disabled' => $e( '🏷️', __( 'White-label mode was switched off', 'loyal-security' ), __( 'The plugin shows its own name again, for the reason shown below.', 'loyal-security' ), __( 'Can happen when a licence changes.', 'loyal-security' ), __( 'Check the licence, then switch white-label on again.', 'loyal-security' ) ),
			'under_attack.enabled'         => $e( '🚨', __( 'Under-Attack Mode was switched on', 'loyal-security' ), __( 'Stricter protection is now active: visitors may see a short check and some services are limited until it ends.', 'loyal-security' ), __( 'Expected if you or a colleague switched it on, or set Sentinel AI to do so.', 'loyal-security' ), __( 'If you did not expect it, check who switched it on and turn it off under Under Attack Mode.', 'loyal-security' ) ),
			'under_attack.disabled'        => $e( '🟢', __( 'Under-Attack Mode was switched off', 'loyal-security' ), __( 'The stricter protection ended; normal protection applies again.', 'loyal-security' ), __( 'Expected when its time runs out or you switch it off.', 'loyal-security' ), __( 'No action needed unless the attack is still going on.', 'loyal-security' ) ),
			'agency.hub_action'            => $e( '🛰️', __( 'A command from the Agency Hub was handled', 'loyal-security' ), __( 'This site received a command from the Hub it is connected to. The result is shown below.', 'loyal-security' ), __( 'Expected if your agency manages this site.', 'loyal-security' ), __( 'If you do not expect it, disconnect the site under Agency and Hub.', 'loyal-security' ) ),
			'agency.hub_connected'         => $e( '🛰️', __( 'This site was connected to an Agency Hub', 'loyal-security' ), __( 'The Hub below can now see this site and send it the commands you allow.', 'loyal-security' ), $yours, __( 'If nobody on your team connected it, disconnect it and change the administrator passwords.', 'loyal-security' ) ),
			'agency.hub_sites_stale'       => $e( '🛰️', __( 'Sites stopped reporting to your Agency Hub', 'loyal-security' ), __( 'This Hub has not had a report from the sites below for a long time, so what it shows about them is out of date.', 'loyal-security' ), __( 'Expected if a site was taken offline or removed from the Hub on purpose.', 'loyal-security' ), __( 'Check that each site is up and still connected, or remove it from the Hub.', 'loyal-security' ) ),
			'agency.hub_disconnected'      => $e( '🛰️', __( 'This site was disconnected from its Agency Hub', 'loyal-security' ), __( 'The Hub no longer sees this site.', 'loyal-security' ), $yours, $unknown ),

			/* Small replacements */
			'sentinel.crawler_learned'     => $e( '🤖', __( 'A search crawler network was recognised', 'loyal-security' ), __( 'Sentinel added a network to the crawlers it recognises and leaves alone.', 'loyal-security' ), __( 'Expected while Sentinel AI is on.', 'loyal-security' ), __( 'Remove it on the Sentinel screen if you do not want it recognised.', 'loyal-security' ) ),
			'sentinel.crawler_removed'     => $e( '🤖', __( 'A recognised crawler network was removed', 'loyal-security' ), __( 'A network is no longer on the list of recognised crawlers.', 'loyal-security' ), __( 'Expected if you or a colleague removed it.', 'loyal-security' ), $nothing ),
		);
	}

	/**
	 * What to call each firewall event while the firewall is only watching.
	 *
	 * @return array<string, string>
	 */
	public static function watched(): array {
		return array(
			'waf.block'             => __( 'a request matched an attack rule', 'loyal-security' ),
			'waf.vpatch'            => __( 'a request matched a virtual patch', 'loyal-security' ),
			'waf.bruteforce'        => __( 'repeated sign-in attempts', 'loyal-security' ),
			'waf.ddos'              => __( 'a burst of requests', 'loyal-security' ),
			'waf.ratelimit'         => __( 'a rate limit was reached', 'loyal-security' ),
			'waf.query_cardinality' => __( 'many different search links', 'loyal-security' ),
			'waf.filter_cap'        => __( 'a request with many filters', 'loyal-security' ),
			'waf.campaign_limit'    => __( 'a wave of similar requests', 'loyal-security' ),
			'waf.bot.block'         => __( 'a bot your rules do not allow', 'loyal-security' ),
			'waf.geo.block'         => __( 'a visit from a listed country', 'loyal-security' ),
		);
	}
}
