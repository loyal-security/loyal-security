<?php
/**
 * Admin notices.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Admin;

defined( 'ABSPATH' ) || exit;

/**
 * Surfaces a one-time prompt to run the setup wizard until it has been completed.
 */
class Notices {

	/** Option holding a "snooze until" timestamp for the feed-stale notice. */
	private const FEED_STALE_DISMISS_OPTION = 'loyalsec_feed_stale_dismissed_until';

	/** How long a manual dismiss silences the notice for, if the underlying problem persists. */
	private const FEED_STALE_DISMISS_PERIOD = DAY_IN_SECONDS;

	/** Option holding the addresses whose "redirect on your server" advice was dismissed. */
	private const HOST_REDIRECT_DISMISS_OPTION = 'loyalsec_host_redirect_dismissed';

	/** Option holding a "snooze until" timestamp for the findings-index notice. */
	private const FINDINGS_INDEX_DISMISS_OPTION = 'loyalsec_db_index_notice_until';

	/** Whether the untrusted-proxies notice was printed on this screen. */
	private bool $proxy_peers_shown = false;

	/** User meta flag: this user dismissed the "finish setup" notice. */
	private const SETUP_DISMISS_META = 'loyalsec_setup_notice_dismissed';

	public function register_hooks(): void {
		add_action( 'admin_notices', array( $this, 'setup_notice' ) );
		add_action( 'admin_notices', array( $this, 'autorollback_notice' ) );
		add_action( 'admin_notices', array( $this, 'integrity_stalled_notice' ) );
		add_action( 'admin_notices', array( $this, 'integrity_alert_lost_notice' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_integrity_alert_lost' ) );
		add_action( 'admin_notices', array( $this, 'waf_activation_notice' ) );
		add_action( 'admin_notices', array( $this, 'waf_config_stale_notice' ) );
		add_action( 'admin_notices', array( $this, 'waf_drift_notice' ) );
		add_action( 'admin_notices', array( $this, 'proxy_peers_notice' ) );
		add_action( 'admin_notices', array( $this, 'proxy_misconfig_notice' ) );
		add_action( 'admin_init', array( $this, 'maybe_handle_proxy_peers' ) );
		add_action( 'admin_notices', array( $this, 'feed_stale_notice' ) );
		add_action( 'admin_notices', array( $this, 'backup_budget_notice' ) );
		add_action( 'admin_notices', array( $this, 'findings_index_notice' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_findings_index' ) );
		add_action( 'admin_notices', array( $this, 'host_redirect_advice_notice' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_host_redirect_advice' ) );
		// The Dismiss button of the "add this as a domain alias" suggestion (per person, per host).
		add_action( 'wp_ajax_' . \LoyalSecurity\Modules\Hardening\DomainAliasSuggester::AJAX_ACTION, array( \LoyalSecurity\Modules\Hardening\DomainAliasSuggester::class, 'ajax_dismiss' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_backup_budget' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_autorollback' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_waf_activation' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_feed_stale' ) );
		add_action( 'admin_init', array( $this, 'maybe_dismiss_setup' ) );
		add_action( 'admin_init', array( $this, 'maybe_redirect_after_activation' ) );
	}

	/**
	 * One-time redirect to the guided onboarding flow, set by
	 * {@see \LoyalSecurity\Core\Activator::activate()}. Consumes (deletes) the transient
	 * regardless of outcome so a skipped redirect never re-fires on a later request.
	 *
	 * Points at `#/onboarding` (site-type + protection-level walkthrough) rather than
	 * `#/wizard` (the technical nginx/PHP-FPM server-config deploy page) — a friendlier first
	 * screen for a new install. The technical wizard is still reachable from within onboarding
	 * and from its own notices ({@see waf_config_stale_notice}) for the ongoing server-config
	 * concern it actually addresses.
	 */
	public function maybe_redirect_after_activation(): void {
		if ( ! get_transient( 'loyalsec_activation_redirect' ) ) {
			return;
		}
		delete_transient( 'loyalsec_activation_redirect' );

		if ( wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		// Already configured (e.g. deactivate/reactivate on a site that finished setup long
		// ago) — don't force onboarding on someone who doesn't need it.
		if ( get_option( 'loyalsec_setup_complete', false ) ) {
			return;
		}

		wp_safe_redirect( admin_url( 'admin.php?page=loyal-security#/onboarding' ) );
		exit;
	}

	/**
	 * Warn when the threat-intelligence feed has stopped updating (see
	 * ThreatIntelModule::feed_is_stale()). A silently-dark feed means WAF/malware/CVE data is
	 * frozen at the bundled baseline — a real, invisible protection regression — so the operator
	 * is nudged to run the connection self-test.
	 *
	 * Dismissible, but only for FEED_STALE_DISMISS_PERIOD: the underlying condition is a real,
	 * ongoing problem (not a one-time event like the autorollback notice above), so a permanent
	 * dismiss would let a genuine multi-week outage go silently unnoticed. A fresh sync success
	 * clears the underlying condition anyway (feed_is_stale() starts returning false), which is
	 * the normal way this notice should stop appearing — the dismiss is just for "I know, I'm on
	 * it" in the meantime.
	 */
	public function feed_stale_notice(): void {
		if ( ! class_exists( '\LoyalSecurity\Plugin' ) ) {
			return;
		}
		$module = \LoyalSecurity\Plugin::instance()->module( 'threatintel' );
		if ( ! $module || ! method_exists( $module, 'feed_is_stale' ) || ! $module->feed_is_stale() ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		if ( (int) get_option( self::FEED_STALE_DISMISS_OPTION, 0 ) > time() ) {
			return;
		}

		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_feed_stale', '1' ), 'loyalsec_dismiss_feed_stale' );

		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-secondary">%4$s</a> <a href="%5$s" class="button-link">%6$s</a></p></div>',
			esc_html__( 'Loyal Security: threat intelligence feed is out of date.', 'loyal-security' ),
			esc_html__( 'The plugin has not been able to fetch fresh firewall/malware/vulnerability rules recently, so it is running on the bundled baseline. Check your connection to the update service.', 'loyal-security' ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/threatintel' ) ),
			esc_html__( 'Open Threat Intelligence', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss for 24 hours', 'loyal-security' )
		);
	}

	/**
	 * On the plugin's own screen: the database upgrade of a big findings table is built by a scheduled
	 * WordPress task, and that task has not run for days (WP-Cron turned off without a system cron is the
	 * usual reason). Nothing is broken, but the lookup that matches a new finding against the open ones stays
	 * slow on a big table until the task runs. Snoozed for a week when dismissed; gone once the upgrade is done.
	 */
	public function findings_index_notice(): void {
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only screen check.
		if ( 'loyal-security' !== $page || ! \LoyalSecurity\Core\Installer::findings_index_overdue() ) {
			return;
		}
		if ( (int) get_option( self::FINDINGS_INDEX_DISMISS_OPTION, 0 ) > time() ) {
			return;
		}
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_findings_index', '1' ), 'loyalsec_dismiss_findings_index' );
		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button-link">%4$s</a></p></div>',
			esc_html__( 'Loyal Security: a database upgrade is still waiting.', 'loyal-security' ),
			esc_html__( 'The upgrade of the scan results table runs from a scheduled WordPress task, and that task has not finished for several days. The plugin keeps working, but checking new findings against the open ones stays slow on a large results table. If WP-Cron is turned off on this site (DISABLE_WP_CRON), call wp-cron.php from a real system cron every few minutes, as WordPress recommends; the upgrade then finishes by itself. If cron does run, the debug log (WP_DEBUG_LOG) has the reason the task could not finish.', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss for a week', 'loyal-security' )
		);
	}

	/**
	 * Snooze the findings-index notice for a week when the admin clicks Dismiss.
	 */
	public function maybe_dismiss_findings_index(): void {
		if ( empty( $_GET['loyalsec_dismiss_findings_index'] ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_findings_index' );
		update_option( self::FINDINGS_INDEX_DISMISS_OPTION, time() + WEEK_IN_SECONDS, false );
	}

	/**
	 * On the plugin's own screen, after an upgrade that left the new backup size limit off
	 * (because backups already existed): show what backups use now and suggest a limit.
	 */
	public function backup_budget_notice(): void {
		if ( ! get_option( \LoyalSecurity\Modules\Backup\BackupModule::BUDGET_NOTICE_OPTION ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only screen check.
		if ( 'loyal-security' !== $page ) {
			return;
		}
		if ( (int) \LoyalSecurity\Plugin::instance()->container()->make( 'settings' )->get( 'backup', 'max_storage_mb', 0 ) > 0 ) {
			delete_option( \LoyalSecurity\Modules\Backup\BackupModule::BUDGET_NOTICE_OPTION ); // A limit was set.
			return;
		}
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_backup_budget', '1' ), 'loyalsec_dismiss_backup_budget' );
		printf(
			'<div class="notice loyalsec-notice notice-info"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-secondary">%4$s</a> <a href="%5$s" class="button-link">%6$s</a></p></div>',
			esc_html__( 'Loyal Security: backups can now have a size limit.', 'loyal-security' ),
			esc_html(
				sprintf(
					/* translators: %s: total size of all backups, e.g. 4.2 GB. */
					__( 'Your backups use %s. The limit is off on this site so no backup was deleted by the update. Set “Disk space for backups (MB)” to keep them from filling the server; the oldest backups are then removed first and the newest is always kept.', 'loyal-security' ),
					size_format( \LoyalSecurity\Modules\Backup\BackupModule::total_bytes(), 1 )
				)
			),
			esc_url( admin_url( 'admin.php?page=loyal-security#/settings?highlight=backup.max_storage_mb' ) ),
			esc_html__( 'Set a limit', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' )
		);
	}

	/**
	 * On the plugin's own screen: visitors keep reaching WordPress under another address of this
	 * site (the www or bare twin, or a domain alias) and are redirected by PHP. The redirect is
	 * correct, but the web server could do it faster, before WordPress loads. Lists the addresses
	 * and how to set the redirect. A dismiss is remembered per address, so a new one shows again.
	 */
	public function host_redirect_advice_notice(): void {
		$page = isset( $_GET['page'] ) ? sanitize_key( wp_unslash( $_GET['page'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only screen check.
		if ( 'loyal-security' !== $page || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		$hosts = $this->undismissed_redirect_hosts();
		if ( empty( $hosts ) ) {
			return;
		}
		// The link names the addresses shown, so one that crosses the threshold later is not hidden unseen.
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_host_redirect', rawurlencode( implode( ',', $hosts ) ) ), 'loyalsec_dismiss_host_redirect' );
		// What to set, shown in a dialog by the dashboard script (redirect-help.js) from this data: hosts only ever reach it
		// through ServerRedirectSnippets, which refuses anything that is not a plain host name or IPv4 address. The guard keeps
		// a request that runs mid-update (this file new, the class file not there yet) from failing.
		$help_button = '';
		if ( class_exists( \LoyalSecurity\Modules\Hardening\ServerRedirectSnippets::class ) ) {
			$home = wp_parse_url( home_url() );
			$data = \LoyalSecurity\Modules\Hardening\ServerRedirectSnippets::data(
				$hosts,
				is_array( $home ) && isset( $home['scheme'] ) ? (string) $home['scheme'] : 'https',
				is_array( $home ) && isset( $home['host'] ) ? (string) $home['host'] : '',
				is_array( $home ) && isset( $home['port'] ) ? (int) $home['port'] : null,
				esc_url_raw( wp_specialchars_decode( $dismiss ) )
			);
			if ( null !== $data ) {
				wp_print_inline_script_tag(
					(string) wp_json_encode( $data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ),
					array(
						'type' => 'application/json',
						'id'   => 'loyalsec-redirect-help-data',
					)
				);
				$help_button = '<button type="button" class="button button-primary" data-loyalsec-redirect-help>' . esc_html__( 'Show me what to set', 'loyal-security' ) . '</button> ';
			}
		}
		printf(
			'<div class="notice loyalsec-notice notice-info"><p><strong>%1$s</strong> %2$s</p><p>%3$s</p><p>%6$s<a href="%4$s" class="button-link">%5$s</a></p></div>',
			esc_html__( 'Loyal Security: your server could redirect these addresses itself.', 'loyal-security' ),
			esc_html(
				sprintf(
					/* translators: %s: comma-separated list of web addresses (host names) of this site. */
					__( 'Visitors who open %s reach WordPress before they are sent to your main address. That is safe, but slower than it needs to be.', 'loyal-security' ),
					implode( ', ', $hosts )
				)
			),
			esc_html__( 'Set the redirect on your server instead: in Plesk, Hosting settings → Preferred domain; in cPanel, Domains → Redirects; on other hosts, ask support to redirect these addresses to your main domain.', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' ),
			$help_button // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- built above from a fixed tag and an escaped, translated label.
		);
	}

	/**
	 * Remember the addresses the redirect advice listed, so it stays hidden until a new one appears.
	 */
	public function maybe_dismiss_host_redirect_advice(): void {
		if ( empty( $_GET['loyalsec_dismiss_host_redirect'] ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_host_redirect' );
		$dismissed = get_option( self::HOST_REDIRECT_DISMISS_OPTION, array() );
		$dismissed = is_array( $dismissed ) ? $dismissed : array();
		$shown     = explode( ',', strtolower( sanitize_text_field( wp_unslash( (string) $_GET['loyalsec_dismiss_host_redirect'] ) ) ) );
		foreach ( $shown as $host ) {
			$host = trim( $host );
			if ( '' !== $host && preg_match( '/^[a-z0-9.*-]{1,253}$/', $host ) ) {
				$dismissed[] = $host;
			}
		}
		update_option( self::HOST_REDIRECT_DISMISS_OPTION, array_slice( array_values( array_unique( $dismissed ) ), -50 ), false );
	}

	/**
	 * The addresses the server-redirect advice should list now.
	 *
	 * @return string[]
	 */
	private function undismissed_redirect_hosts(): array {
		$dismissed = get_option( self::HOST_REDIRECT_DISMISS_OPTION, array() );
		$dismissed = is_array( $dismissed ) ? $dismissed : array();
		$hosts     = array();
		foreach ( \LoyalSecurity\Modules\Hardening\HostHeaderGuard::hosts_needing_server_redirect() as $row ) {
			if ( ! in_array( $row['host'], $dismissed, true ) ) {
				$hosts[] = $row['host'];
			}
		}
		return $hosts;
	}

	/**
	 * On the plugin's screens, list every proxy that visitors' requests came through in the last
	 * week without being trusted (KAN-227), with what to add to Trusted proxies. Unlike
	 * {@see untrusted_proxy_notice()} this does not depend on the admin's own request, so a proxy
	 * with several addresses is reported even when the admin always lands on a trusted one.
	 */
	public function proxy_peers_notice(): void {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, 'loyal-security' ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		if ( isset( $_GET['loyalsec_proxy_peers_trusted'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- display only, set by our own redirect.
			printf(
				'<div class="notice loyalsec-notice notice-success is-dismissible"><p>%s</p></div>',
				esc_html__( 'Loyal Security: the proxies were added to Trusted proxies. Visitor addresses are read from them from now on.', 'loyal-security' )
			);
		}
		$peers = $this->pending_proxy_peers();
		if ( empty( $peers ) ) {
			return;
		}
		$this->proxy_peers_shown = true;

		// Internal addresses can be trusted in one click: nobody on the internet can connect from
		// one. A public address could be anybody's, so it is only listed, to be checked and added
		// by hand.
		$internal = array();
		$public   = array();
		foreach ( $peers as $peer => $row ) {
			$item = '<li><code>' . esc_html( $peer ) . '</code> &mdash; ' . esc_html(
				sprintf(
					/* translators: %s: how long ago, e.g. "5 mins". */
					__( 'last seen %s ago', 'loyal-security' ),
					human_time_diff( (int) $row['last'], time() )
				)
			) . '</li>';
			if ( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::is_internal( $peer ) ) {
				$internal[ $peer ] = $item;
			} else {
				$public[ $peer ] = $item;
			}
		}

		// The links name the addresses shown, so one that appears later is never trusted or hidden unseen.
		$shown   = rawurlencode( implode( ',', array_keys( $peers ) ) );
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_proxy_peers', $shown ), 'loyalsec_proxy_peers' );
		$html    = '<p><strong>' . esc_html__( 'Loyal Security: visitors reach this site through proxies that are not trusted.', 'loyal-security' ) . '</strong> '
			. esc_html__( 'Requests through these addresses carry the visitor\'s real address, but it is being ignored, so every visitor behind them looks like the proxy and a ban or rate limit would hit them all at once.', 'loyal-security' ) . '</p>';

		$buttons = '';
		if ( ! empty( $internal ) ) {
			$html .= '<ul style="list-style:disc;margin-left:2em">' . implode( '', $internal ) . '</ul>';
			$html .= '<p>' . esc_html(
				sprintf(
					/* translators: %s: comma-separated list of IP addresses or ranges. */
					__( 'Suggested for Trusted proxies: %s', 'loyal-security' ),
					implode( ', ', \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::suggest( array_keys( $internal ) ) )
				)
			) . '</p>';
			$html .= $this->proxy_trust_side_effects();
			$trust   = wp_nonce_url( add_query_arg( 'loyalsec_trust_proxy_peers', rawurlencode( implode( ',', array_keys( $internal ) ) ) ), 'loyalsec_proxy_peers' );
			$buttons = '<a href="' . esc_url( $trust ) . '" class="button button-primary">' . esc_html__( 'Trust these proxies', 'loyal-security' ) . '</a> ';
		}
		if ( ! empty( $public ) ) {
			$html .= '<p>' . esc_html__( 'These public addresses sit next to a proxy in your Trusted proxies list. If one of them is your own proxy or load balancer, add it under Trusted proxies by hand. Do not add an address you do not recognise: a trusted address can claim to be any visitor.', 'loyal-security' ) . '</p>';
			$html .= '<ul style="list-style:disc;margin-left:2em">' . implode( '', $public ) . '</ul>';
			$buttons .= '<a href="' . esc_url( admin_url( 'admin.php?page=loyal-security#/settings?highlight=firewall.trusted_proxies' ) ) . '" class="button button-secondary">' . esc_html__( 'Firewall Settings', 'loyal-security' ) . '</a> ';
		}
		$buttons .= '<a href="' . esc_url( $dismiss ) . '" class="button-link">' . esc_html__( 'Not my proxies, dismiss', 'loyal-security' ) . '</a>';

		echo '<div class="notice loyalsec-notice notice-warning">' . $html . '<p>' . $buttons . '</p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every part escaped where it was built.
	}

	/**
	 * When "Trust proxy" is off, trusting the listed proxies also switches on the addresses already
	 * in Trusted proxies, and drops entries that are too wide: say which, before the click.
	 */
	private function proxy_trust_side_effects(): string {
		$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
		$current  = \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::configured( $settings );
		$out      = '';
		$rejected = \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::rejected( $current );
		$kept     = array_values( array_diff( $current, $rejected ) );
		if ( ! empty( $kept ) && ! $settings->get( 'firewall', 'trust_proxy', false ) ) {
			$out .= '<p>' . esc_html(
				sprintf(
					/* translators: %s: comma-separated list of IP addresses or ranges. */
					__( 'This also turns on Trust proxy, which trusts the addresses already in your list as well: %s', 'loyal-security' ),
					implode( ', ', $kept )
				)
			) . '</p>';
		}
		if ( ! empty( $rejected ) ) {
			$out .= '<p>' . esc_html(
				sprintf(
					/* translators: %s: comma-separated list of entries. */
					__( 'These entries in your list are not valid or cover too many addresses, and will be removed: %s', 'loyal-security' ),
					implode( ', ', $rejected )
				)
			) . '</p>';
		}
		return $out;
	}

	/**
	 * Trust or dismiss the proxies the notice listed. Only addresses that were shown AND are
	 * still pending are used; the entries to add are worked out here, never taken from the URL.
	 */
	public function maybe_handle_proxy_peers(): void {
		$trust = ! empty( $_GET['loyalsec_trust_proxy_peers'] );
		if ( ( ! $trust && empty( $_GET['loyalsec_dismiss_proxy_peers'] ) ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_proxy_peers' );
		$raw   = $trust ? wp_unslash( (string) $_GET['loyalsec_trust_proxy_peers'] ) : wp_unslash( (string) $_GET['loyalsec_dismiss_proxy_peers'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- each entry is validated as an IP address below.
		$shown = array_map( 'trim', explode( ',', sanitize_text_field( $raw ) ) );
		$peers = array_values( array_intersect( array_keys( $this->pending_proxy_peers() ), $shown ) );
		if ( $trust ) {
			// Never a public address in one click, whatever the link says.
			$peers = array_values( array_filter( $peers, array( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::class, 'is_internal' ) ) );
		}
		$back  = remove_query_arg( array( 'loyalsec_trust_proxy_peers', 'loyalsec_dismiss_proxy_peers', '_wpnonce' ) );

		if ( ! $trust ) {
			$dismissed = get_option( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::DISMISS_OPTION, array() );
			$dismissed = is_array( $dismissed ) ? $dismissed : array();
			// Autoloaded: the request-time watcher reads it to stop recording these.
			update_option( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::DISMISS_OPTION, array_slice( array_values( array_unique( array_merge( $dismissed, $peers ) ) ), -50 ), true );
			wp_safe_redirect( $back );
			exit;
		}

		if ( ! empty( $peers ) ) {
			$settings = \LoyalSecurity\Plugin::instance()->container()->make( 'settings' );
			$current  = (array) $settings->get( 'firewall', 'trusted_proxies', array() );
			$settings->update_module(
				'firewall',
				array(
					'trust_proxy'     => true,
					'trusted_proxies' => \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::merged( $current, \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::suggest( $peers ) ),
				)
			);
			$back = add_query_arg( 'loyalsec_proxy_peers_trusted', '1', $back );
		}
		wp_safe_redirect( $back );
		exit;
	}

	/**
	 * Untrusted proxies to report now, newest first.
	 *
	 * @return array<string, array{first:int,last:int,seen:int}>
	 */
	private function pending_proxy_peers(): array {
		$list = get_option( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::OPTION, array() );
		if ( ! is_array( $list ) || empty( $list ) ) {
			return array();
		}
		$dismissed = get_option( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::DISMISS_OPTION, array() );
		$resolver  = new \LoyalSecurity\Modules\Firewall\IpResolver( \LoyalSecurity\Plugin::instance()->container()->make( 'settings' ) );
		return \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::pending( $list, $resolver->trust()[1], is_array( $dismissed ) ? $dismissed : array(), time() );
	}

	/**
	 * Dismiss the backup size-limit suggestion for good.
	 */
	public function maybe_dismiss_backup_budget(): void {
		if ( empty( $_GET['loyalsec_dismiss_backup_budget'] ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_backup_budget' );
		delete_option( \LoyalSecurity\Modules\Backup\BackupModule::BUDGET_NOTICE_OPTION );
	}

	/**
	 * Snooze the feed-stale notice for FEED_STALE_DISMISS_PERIOD when the admin clicks Dismiss —
	 * same "Dismiss" link + admin_init handler pattern as maybe_dismiss_autorollback() above.
	 */
	public function maybe_dismiss_feed_stale(): void {
		if ( empty( $_GET['loyalsec_dismiss_feed_stale'] ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_feed_stale' );
		update_option( self::FEED_STALE_DISMISS_OPTION, time() + self::FEED_STALE_DISMISS_PERIOD, false );
	}

	/**
	 * Warn when "Trust proxy" is enabled but no trusted proxy ranges are configured. In that
	 * state forwarded IP headers are deliberately IGNORED (client IP falls back to the direct
	 * connection) to prevent header-spoofed ban/rate-limit evasion — but that also means a
	 * CDN/proxy-fronted site resolves every visitor to the edge IP until ranges are added, so
	 * the operator must be told to fix it.
	 */
	public function proxy_misconfig_notice(): void {
		$settings = get_option( LOYALSEC_OPTION_SETTINGS, array() );
		$fw       = is_array( $settings ) && isset( $settings['firewall'] ) && is_array( $settings['firewall'] ) ? $settings['firewall'] : array();
		$trust    = ! empty( $fw['trust_proxy'] );
		$ranges   = array_filter( array_map( 'trim', (array) ( $fw['trusted_proxies'] ?? array() ) ) );
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		if ( ! $trust || ! empty( $ranges ) ) {
			$this->untrusted_proxy_notice( $fw );
			return;
		}

		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-secondary">%4$s</a></p></div>',
			esc_html__( 'Loyal Security: Trust Proxy is on but no trusted ranges are set.', 'loyal-security' ),
			esc_html__( 'For safety, forwarded IP headers (X-Forwarded-For, CF-Connecting-IP…) are being ignored — visitor IPs resolve to the direct connection. Add your proxy/CDN IP ranges (e.g. Cloudflare) in Firewall settings, or turn Trust Proxy off.', 'loyal-security' ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/settings' ) ),
			esc_html__( 'Firewall Settings', 'loyal-security' )
		);
	}

	/**
	 * On the plugin's own screen, tell the admin when this very request came through a proxy
	 * whose visitor address is not being used: a Cloudflare edge while "Trust Cloudflare" is off,
	 * or a private/loopback peer (a load balancer or local reverse proxy) that forwarded the
	 * client address in a header but is not in Trusted proxies. In both cases every visitor
	 * looks like the proxy, so bans and rate limits would hit everyone at once.
	 *
	 * @param array<string, mixed> $fw Stored firewall settings.
	 */
	private function untrusted_proxy_notice( array $fw ): void {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( ! $screen || false === strpos( (string) $screen->id, 'loyal-security' ) ) {
			return;
		}

		$headers  = \LoyalSecurity\Support\RequestVars::ip_headers();
		$peer     = (string) ( $headers['REMOTE_ADDR'] ?? '' );
		$resolver = new \LoyalSecurity\Modules\Firewall\IpResolver( \LoyalSecurity\Plugin::instance()->container()->make( 'settings' ) );
		if ( '' === $peer || $resolver->current() !== $peer ) {
			return; // The visitor address is already being resolved through a trusted proxy.
		}

		// The peer is already trusted, yet the address is still the peer's own: the proxy sent a
		// forwarding header whose value is not an address we can read. Say so, and show the value,
		// rather than asking the admin to add a proxy that is already there.
		[ $trust, $ranges ] = $resolver->trust();
		if ( $trust && \LoyalSecurity\Support\Ip::in_ranges( $peer, $ranges ) ) {
			// The header client_ip() relied on: X-Forwarded-For when present, otherwise the
			// single-value ones. CF-Connecting-IP from a non-Cloudflare proxy is ignored by design.
			foreach ( array( 'HTTP_X_FORWARDED_FOR', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_REAL_IP' ) as $key ) {
				if ( empty( $headers[ $key ] ) ) {
					continue;
				}
				$name = str_replace( ' ', '-', ucwords( strtolower( str_replace( '_', ' ', substr( $key, 5 ) ) ) ) );
				printf(
					'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s</p><p><code>%3$s: %4$s</code></p></div>',
					esc_html__( 'Loyal Security: visitor addresses are not being detected.', 'loyal-security' ),
					esc_html(
						sprintf(
							/* translators: 1: the proxy address the request came from, 2: the HTTP header name. */
							__( 'Your request came through the proxy at %1$s, which is already in Trusted proxies, but its %2$s header does not hold an address the plugin can read, so every visitor looks like the proxy. The value it sent is shown below. Please report it to us so we can support it.', 'loyal-security' ),
							$peer,
							$name
						)
					),
					esc_html( $name ),
					esc_html( substr( (string) $headers[ $key ], 0, 200 ) )
				);
				return;
			}
			return;
		}

		$cloudflare = \LoyalSecurity\Support\Ip::is_cloudflare( $peer ) && ! empty( $headers['HTTP_CF_CONNECTING_IP'] );
		$private    = false === filter_var( $peer, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
		$forwarded  = ! empty( $headers['HTTP_X_FORWARDED_FOR'] ) || ! empty( $headers['HTTP_X_REAL_IP'] );
		if ( ! $cloudflare && ! ( $private && $forwarded ) ) {
			return;
		}
		if ( ! $cloudflare && $this->proxy_peers_shown ) {
			return; // Already listed, with a suggestion, by proxy_peers_notice().
		}
		$dismissed = get_option( \LoyalSecurity\Modules\Firewall\ProxyPeerWatch::DISMISS_OPTION, array() );
		if ( ! $cloudflare && is_array( $dismissed ) && in_array( $peer, $dismissed, true ) ) {
			return; // The admin said this is not their proxy.
		}

		$message = $cloudflare
			/* translators: %s: the Cloudflare edge address the request came from. */
			? sprintf( __( 'This site is behind Cloudflare (your request came from its address %s), but "Trust Cloudflare" is off, so every visitor looks like a Cloudflare address. Turn on "Trust Cloudflare" in Firewall settings.', 'loyal-security' ), $peer )
			/* translators: %s: the proxy address the request came from. */
			: sprintf( __( 'Your request reached WordPress through a proxy or load balancer at %s that is not in Trusted proxies, so every visitor looks like that address. Turn on "Trust proxy" and add it under Trusted proxies in Firewall settings.', 'loyal-security' ), $peer );

		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-secondary">%4$s</a></p></div>',
			esc_html__( 'Loyal Security: visitor addresses are not being detected.', 'loyal-security' ),
			esc_html( $message ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/settings?highlight=firewall.' . ( $cloudflare ? 'trust_cloudflare' : 'trusted_proxies' ) ) ),
			esc_html__( 'Firewall Settings', 'loyal-security' )
		);
	}

	/**
	 * Say so when the pre-WordPress firewall copy that runs is not the one this plugin keeps writing, even after
	 * several refreshes: the setting that loads it points somewhere else, or the host serves old compiled files.
	 * Shown only after the plugin has given up (FirewallModule::maybe_resync_deployed_kernel()); hidden as soon as the copy that
	 * runs matches again, and reset when the recorded stamp changes (a new release).
	 */
	public function waf_drift_notice(): void {
		$track = get_option( \LoyalSecurity\Modules\Firewall\FirewallModule::DRIFT_OPTION, false );
		if ( ! is_array( $track ) || empty( $track['gave_up'] ) || 'optimized' !== \LoyalSecurity\Setup\PrependInstaller::local_mode() || ! \LoyalSecurity\Setup\KernelFingerprint::loaded_copy_differs() ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s</p><p><a href="%3$s" class="button button-secondary">%4$s</a></p></div>',
			esc_html__( 'Loyal Security: the firewall copy that runs before WordPress is not the one this plugin keeps updating.', 'loyal-security' ),
			esc_html__( 'It was refreshed several times and still reports different contents. The setting that loads it (auto_prepend_file) may point at another folder, or the server may keep serving old compiled files. Optimized Mode keeps protecting the site with the old copy until this is fixed. Open the Setup Wizard to redeploy Optimized Mode, or ask your host to restart PHP.', 'loyal-security' ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/wizard' ) ),
			esc_html__( 'Open Setup Wizard', 'loyal-security' )
		);
	}

	/**
	 * Warn when Optimized Mode is selected but the prepend config on disk could not be updated
	 * (the plugin directory is not writable by the web user). In that state a newly-approved
	 * virtual patch or changed firewall setting is applied in the dashboard but never reaches
	 * the pre-WordPress prepend — the firewall silently keeps enforcing the previous config.
	 * The flag auto-clears the moment a write succeeds (see FirewallModule::write_waf_config()).
	 */
	public function waf_config_stale_notice(): void {
		$info = get_option( \LoyalSecurity\Modules\Firewall\FirewallModule::CONFIG_STALE_OPTION, false );
		if ( ! is_array( $info ) || empty( $info ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}

		printf(
			'<div class="notice loyalsec-notice notice-error"><p><strong>%1$s</strong> %2$s</p><p><code>%3$s</code></p><p><a href="%4$s" class="button button-secondary">%5$s</a></p></div>',
			esc_html__( 'Loyal Security: the optimized firewall config is out of date.', 'loyal-security' ),
			esc_html__( 'Changes you make (firewall settings, approved virtual patches) cannot be written to the pre-WordPress firewall because the file below is not writable. The firewall is still running, but on the previous configuration. Make the file (and its folder in wp-content/uploads) writable and save any firewall setting to refresh it, or re-run the Setup Wizard.', 'loyal-security' ),
			esc_html( (string) ( $info['path'] ?? '' ) ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/wizard' ) ),
			esc_html__( 'Open Setup Wizard', 'loyal-security' )
		);
	}

	/**
	 * Notice for a file integrity check that stopped before finishing. It stays until a later check
	 * completes, so a monitoring gap is never quiet.
	 */
	public function integrity_stalled_notice(): void {
		if ( (int) get_option( \LoyalSecurity\Modules\Integrity\IntegrityModule::STALLED_OPTION, 0 ) <= 0 || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		printf(
			'<div class="notice loyalsec-notice notice-warning"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-secondary">%4$s</a></p></div>',
			esc_html__( 'Loyal Security: the last file integrity check did not finish.', 'loyal-security' ),
			esc_html__( 'It stopped before it had looked at everything, so some files have not been checked. This notice stays until a check completes.', 'loyal-security' ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/scanner' ) ),
			esc_html__( 'Run the check again', 'loyal-security' )
		);
	}

	/**
	 * Notice for integrity findings whose alert could not be recorded after every attempt (the audit
	 * log or a listener kept failing). The findings are still listed under Integrity; this stays on
	 * every admin page until a later alert gets through or the admin dismisses it, so the failure is
	 * never quiet. A completed integrity check does not clear it.
	 */
	public function integrity_alert_lost_notice(): void {
		$raw = (string) get_option( \LoyalSecurity\Modules\Integrity\IntegrityModule::ALERT_LOST_OPTION, '' );
		if ( '' === $raw || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		$count   = max( 1, (int) explode( '|', $raw )[0] );
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_integrity_alert', '1' ), 'loyalsec_dismiss_integrity_alert' );
		printf(
			'<div class="notice loyalsec-notice notice-error"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-secondary">%4$s</a> <a href="%5$s" class="button-link">%6$s</a></p></div>',
			esc_html__( 'Loyal Security: an integrity alert could not be recorded.', 'loyal-security' ),
			esc_html(
				sprintf(
					/* translators: %d: number of new integrity findings. */
					_n( 'The alert for %d new integrity finding could not be recorded. The finding is still listed under Integrity.', 'The alert for %d new integrity findings could not be recorded. The findings are still listed under Integrity.', $count, 'loyal-security' ),
					$count
				)
			),
			esc_url( admin_url( 'admin.php?page=loyal-security#/scanner' ) ),
			esc_html__( 'Review the findings', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' )
		);
	}

	/**
	 * Clear the "integrity alert could not be recorded" notice when the admin dismisses it.
	 */
	public function maybe_dismiss_integrity_alert_lost(): void {
		if ( empty( $_GET['loyalsec_dismiss_integrity_alert'] ) || ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_integrity_alert' );
		delete_option( \LoyalSecurity\Modules\Integrity\IntegrityModule::ALERT_LOST_OPTION );
	}

	/**
	 * Tell the admin when the fatal-error watchdog automatically reverted a repair/reinstall that
	 * broke the site. Shown on every admin page until dismissed.
	 */
	public function autorollback_notice(): void {
		$info = get_option( \LoyalSecurity\Modules\Incident\RepairGuard::NOTICE_OPTION, array() );
		if ( ! is_array( $info ) || empty( $info ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}

		$restored = ! empty( $info['restored'] );
		$dismiss  = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_rollback', '1' ), 'loyalsec_dismiss_rollback' );

		printf(
			'<div class="notice loyalsec-notice notice-%1$s"><p><strong>%2$s</strong> %3$s</p><p><code>%4$s</code></p><p><a href="%5$s" class="button button-secondary">%6$s</a> <a href="%7$s" class="button-link">%8$s</a></p></div>',
			$restored ? 'warning' : 'error',
			esc_html__( 'Loyal Security: a repair was automatically rolled back.', 'loyal-security' ),
			esc_html(
				$restored
					? __( 'A plugin reinstall or file fix caused a fatal error, so the previous working version was restored automatically. Your site is back online.', 'loyal-security' )
					: __( 'A plugin reinstall or file fix caused a fatal error and the automatic restore could not complete. Restore the backup manually from the Repair Center.', 'loyal-security' )
			),
			esc_html( (string) ( $info['error'] ?? '' ) ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/repair' ) ),
			esc_html__( 'Open Repair Center', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' )
		);
	}

	/**
	 * Clear the auto-rollback notice when the admin dismisses it.
	 */
	public function maybe_dismiss_autorollback(): void {
		if ( empty( $_GET['loyalsec_dismiss_rollback'] ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_rollback' );
		delete_option( \LoyalSecurity\Modules\Incident\RepairGuard::NOTICE_OPTION );
	}

	/**
	 * Tell the admin when Optimized Mode was switched off because its self-test showed a
	 * problem, or could not be confirmed at all (see PrependInstaller::run_check()). A deploy
	 * still activating is confirmed here first, from this real request, once PHP's settings
	 * cache has expired; while it is activating the Setup Wizard and Firewall screens say so.
	 */
	public function waf_activation_notice(): void {
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		if ( \LoyalSecurity\Setup\PrependInstaller::confirm_from_request() ) {
			return;
		}
		$info  = \LoyalSecurity\Setup\PrependInstaller::activation_status();
		$state = (string) ( $info['state'] ?? '' );
		if ( 'failed' !== $state && 'unverified' !== $state && 'rollback_failed' !== $state ) {
			return;
		}

		// Optimized Mode had to be switched off but the setting that runs it could not be removed: the mode is NOT
		// Standard, the firewall copy still runs, and the owner has to fix a file. No dismiss: it clears itself
		// once the plugin manages to remove the setting (it keeps trying), or when it is removed by hand.
		if ( 'rollback_failed' === $state ) {
			printf(
				'<div class="notice loyalsec-notice notice-error"><p><strong>%1$s</strong> %2$s</p><p><code>%3$s</code></p><p>%4$s <code>%5$s</code></p><p><a href="%6$s" class="button button-secondary">%7$s</a></p></div>',
				esc_html__( 'Loyal Security: Optimized Mode could not be switched off.', 'loyal-security' ),
				esc_html__( 'A check showed a problem with Optimized Mode, but the setting that runs the firewall before WordPress could not be removed automatically, so it is still in force. The plugin keeps trying. To fix it now, delete the “Loyal Security WAF” block from .htaccess, or the auto_prepend_file line from .user.ini, or make the file below writable.', 'loyal-security' ),
				esc_html( (string) ( $info['reason'] ?? '' ) ),
				esc_html__( 'File(s) that could not be changed:', 'loyal-security' ),
				esc_html( implode( ', ', array_map( 'strval', (array) ( $info['files'] ?? array() ) ) ) ),
				esc_url( admin_url( 'admin.php?page=loyal-security#/wizard' ) ),
				esc_html__( 'Open Setup Wizard', 'loyal-security' )
			);
			return;
		}

		$failed  = ( 'failed' === $state );
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_waf_activation', '1' ), 'loyalsec_dismiss_waf_activation' );

		printf(
			'<div class="notice loyalsec-notice notice-%1$s"><p><strong>%2$s</strong> %3$s</p><p><code>%4$s</code></p><p><a href="%5$s" class="button button-secondary">%6$s</a> <a href="%7$s" class="button-link">%8$s</a></p></div>',
			$failed ? 'error' : 'warning',
			esc_html(
				$failed
					? __( 'Loyal Security: Optimized Mode was switched off.', 'loyal-security' )
					: __( 'Loyal Security: Optimized Mode could not be confirmed.', 'loyal-security' )
			),
			esc_html(
				$failed
					? __( 'A check showed a problem, so the site was returned to Standard Mode automatically. Standard Mode still inspects every request once WordPress starts. You can try again from the Setup Wizard.', 'loyal-security' )
					: __( 'The site did not answer the self-test, often because the server was busy or does not allow requests to itself. Optimized Mode stays on, and Standard Mode inspects any request it misses. Open the Setup Wizard and click Verify to check again.', 'loyal-security' )
			),
			esc_html( (string) ( $info['reason'] ?? '' ) ),
			esc_url( admin_url( 'admin.php?page=loyal-security#/wizard' ) ),
			esc_html__( 'Open Setup Wizard', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' )
		);
	}

	/**
	 * Clear the Optimized Mode activation notice when the admin dismisses it.
	 */
	public function maybe_dismiss_waf_activation(): void {
		if ( empty( $_GET['loyalsec_dismiss_waf_activation'] ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_waf_activation' );
		$state = (string) ( \LoyalSecurity\Setup\PrependInstaller::activation_status()['state'] ?? '' );
		if ( 'failed' === $state || 'unverified' === $state ) {
			delete_option( \LoyalSecurity\Setup\PrependInstaller::STATUS_OPTION );
		}
	}

	/**
	 * Whether the current screen is the main Dashboard or the Plugins list — the only screens
	 * outside the plugin's own page where its informational notices appear.
	 */
	public static function on_overview_screen(): bool {
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		return $screen && in_array( (string) $screen->id, array( 'dashboard', 'plugins', 'dashboard-network', 'plugins-network' ), true );
	}

	/**
	 * "Finish setup" reminder until the setup wizard is completed. Shown only on the Dashboard
	 * and Plugins screens, and never again for a user who dismissed it.
	 */
	public function setup_notice(): void {
		if ( get_option( 'loyalsec_setup_complete', false ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		if ( ! self::on_overview_screen() ) {
			return;
		}
		if ( get_user_meta( get_current_user_id(), self::SETUP_DISMISS_META, true ) ) {
			return;
		}

		$url     = admin_url( 'admin.php?page=loyal-security#/onboarding' );
		$dismiss = wp_nonce_url( add_query_arg( 'loyalsec_dismiss_setup', '1' ), 'loyalsec_dismiss_setup' );
		printf(
			'<div class="notice loyalsec-notice notice-info"><p><strong>%1$s</strong> %2$s <a href="%3$s" class="button button-primary">%4$s</a> <a href="%5$s" class="button-link">%6$s</a></p></div>',
			esc_html__( 'Loyal Security:', 'loyal-security' ),
			esc_html__( 'Finish setup to deploy the optimized firewall and harden your site.', 'loyal-security' ),
			esc_url( $url ),
			esc_html__( 'Finish Setup', 'loyal-security' ),
			esc_url( $dismiss ),
			esc_html__( 'Dismiss', 'loyal-security' )
		);
	}

	/**
	 * Remember that the current user dismissed the setup notice.
	 */
	public function maybe_dismiss_setup(): void {
		if ( empty( $_GET['loyalsec_dismiss_setup'] ) ) {
			return;
		}
		if ( ! \LoyalSecurity\Core\Capabilities::can_manage() ) {
			return;
		}
		check_admin_referer( 'loyalsec_dismiss_setup' );
		update_user_meta( get_current_user_id(), self::SETUP_DISMISS_META, 1 );
	}
}
