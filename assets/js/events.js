/**
 * Event humanization layer.
 *
 * Turns raw event types (e.g. `waf.block`) and the structured context recorded with them
 * into something an average site owner can read: a plain-language title, a one-sentence
 * explanation of *what happened and why it matters*, an icon, and a worded severity.
 *
 * Shared by the Dashboard activity feed and the Audit Log viewer so both speak the same
 * language. Pure functions, no dependencies — safe to import anywhere.
 */

import { __, _n, sprintf } from './i18n.js';

/**
 * Friendly descriptions for WAF attack categories (mirrors the `category` field in
 * data/waf-signatures.php). `label` is the attack's common name; `blurb` explains, in
 * lay terms, what the attacker was trying to do.
 */
const ATTACK_CATEGORIES = {
	sqli:      { label: __( 'SQL injection', 'loyal-security' ),        blurb: __( 'an attempt to tamper with or steal data from the site database by smuggling a malicious query', 'loyal-security' ) },
	xss:       { label: __( 'Cross-site scripting', 'loyal-security' ), blurb: __( 'an attempt to inject malicious JavaScript that would run in visitors’ browsers', 'loyal-security' ) },
	traversal: { label: __( 'Directory traversal', 'loyal-security' ),  blurb: __( 'an attempt to break out of the web folder and read files it shouldn’t reach', 'loyal-security' ) },
	lfi:       { label: __( 'Local file inclusion', 'loyal-security' ),  blurb: __( 'an attempt to make the site load a sensitive local file', 'loyal-security' ) },
	rfi:       { label: __( 'Remote file inclusion', 'loyal-security' ), blurb: __( 'an attempt to pull in and execute a file hosted on an attacker’s server', 'loyal-security' ) },
	rce:       { label: __( 'Remote code execution', 'loyal-security' ), blurb: __( 'an attempt to run arbitrary commands on your server', 'loyal-security' ) },
	php:       { label: __( 'PHP code injection', 'loyal-security' ),    blurb: __( 'an attempt to inject and execute PHP code', 'loyal-security' ) },
	proto:     { label: __( 'Protocol abuse', 'loyal-security' ),        blurb: __( 'a malformed or abusive request crafted to confuse the web server', 'loyal-security' ) },
	scanner:   { label: __( 'Vulnerability scan', 'loyal-security' ),    blurb: __( 'an automated tool probing the site for known weaknesses', 'loyal-security' ) },
};

const ATTACK_FALLBACK = { label: __( 'Malicious request', 'loyal-security' ), blurb: __( 'a request that matched a known attack pattern', 'loyal-security' ) };

/**
 * Friendly descriptions for malware/integrity *finding* categories (mirrors the `category`
 * field in data/malware-signatures.php and the integrity engine). `what` names the threat;
 * `off` explains, in lay terms, why it’s dangerous if left in place.
 */
const THREAT_CATEGORIES = {
	backdoor:    { label: __( 'Backdoor', 'loyal-security' ), what: __( 'Code that gives an attacker a hidden way back into your site.', 'loyal-security' ), off: __( 'Left in place, an attacker can return and re-infect the site at any time, even after you change passwords.', 'loyal-security' ) },
	webshell:    { label: __( 'Web shell', 'loyal-security' ), what: __( 'A script that lets an attacker run commands or browse files through the browser.', 'loyal-security' ), off: __( 'Grants remote control of your server — file theft, defacement, sending spam, or attacking other sites.', 'loyal-security' ) },
	obfuscation: { label: __( 'Obfuscated code', 'loyal-security' ), what: __( 'Code deliberately scrambled (base64/eval) to hide what it really does.', 'loyal-security' ), off: __( 'Legitimate code rarely hides itself; this is a strong sign of injected malware that should be reviewed.', 'loyal-security' ) },
	injection:   { label: __( 'Code injection', 'loyal-security' ), what: __( 'Malicious code inserted into an otherwise normal file.', 'loyal-security' ), off: __( 'Can redirect visitors, steal data, or load further malware on every page view.', 'loyal-security' ) },
	suspicious:  { label: __( 'Suspicious code', 'loyal-security' ), what: __( 'A pattern often associated with malware (e.g. remote downloads, dangerous functions).', 'loyal-security' ), off: __( 'May be benign, but warrants a look — attackers use these building blocks.', 'loyal-security' ) },
	integrity:   { label: __( 'Modified file', 'loyal-security' ), what: __( 'A core/plugin/theme file that no longer matches its official version.', 'loyal-security' ), off: __( 'Unexpected changes to trusted files are a classic backdoor technique.', 'loyal-security' ) },
};

const THREAT_FALLBACK = { label: __( 'Potential threat', 'loyal-security' ), what: __( 'A file or database entry that matched a detection signature.', 'loyal-security' ), off: __( 'Review the file; if you didn’t put this code there, quarantine it.', 'loyal-security' ) };

/** Where in the request a payload was found, in plain words. */
const SOURCE_LABELS = {
	query:  __( 'URL query parameter', 'loyal-security' ),
	post:   __( 'form field', 'loyal-security' ),
	body:   __( 'request body field', 'loyal-security' ),
	cookie: __( 'cookie', 'loyal-security' ),
	header: __( 'header', 'loyal-security' ),
	uri:    __( 'URL path', 'loyal-security' ),
	path:   __( 'URL path', 'loyal-security' ),
};

/**
 * Base metadata for every known event type: an icon and a human label. Some entries are
 * refined further by describeEvent() using the event's context (e.g. the attack category).
 */
const EVENT_META = {
	// Firewall / WAF.
	'waf.block':       { icon: '🛡️', label: __( 'Attack blocked', 'loyal-security' ) },
	'waf.vpatch':      { icon: '🩹', label: __( 'Known exploit blocked', 'loyal-security' ) },
	'waf.bruteforce':  { icon: '🔨', label: __( 'Brute-force attack blocked', 'loyal-security' ) },
	'waf.ddos':        { icon: '🌊', label: __( 'Traffic flood blocked', 'loyal-security' ) },
	'waf.ratelimit':   { icon: '🚦', label: __( 'Rate limit triggered', 'loyal-security' ) },
	'waf.query_cardinality': { icon: '🧩', label: __( 'Filter-combination abuse blocked', 'loyal-security' ) },
	'waf.filter_cap': { icon: '🧮', label: __( 'Too many filters refused', 'loyal-security' ) },
	'waf.campaign_limit': { icon: '🕸️', label: __( 'Filter campaign limited', 'loyal-security' ) },
	'waf.geo.block':   { icon: '🌍', label: __( 'Request from blocked country', 'loyal-security' ) },
	'waf.bot.block':   { icon: '🤖', label: __( 'Malicious bot blocked', 'loyal-security' ) },
	'waf.ban.added':   { icon: '⛔', label: __( 'IP address banned', 'loyal-security' ) },
	'notifications.digest': { icon: '🌙', label: __( 'Alerts held during quiet hours', 'loyal-security' ) },
	'waf.ban.refused': { icon: '🚫', label: __( 'Banned visitor refused', 'loyal-security' ) },
	'waf.ban.removed': { icon: '✅', label: __( 'IP ban lifted', 'loyal-security' ) },

	// WooCommerce checkout protection (KAN-289 counting; KAN-290 in mode on: the per-address pause and the shop-wide brake).
	'woo.checkout.would_pause': { icon: '💳', label: __( 'Checkout would have been paused', 'loyal-security' ) },
	'woo.checkout.would_brake': { icon: '🛑', label: __( 'Checkout brake would have started', 'loyal-security' ) },
	'woo.checkout.paused': { icon: '💳', label: __( 'Checkout paused for one address', 'loyal-security' ) },
	'woo.checkout.pause_failed': { icon: '⚠️', label: __( 'A checkout pause could not be saved', 'loyal-security' ) },
	'woo.checkout.brake_on': { icon: '🛑', label: __( 'Checkout brake started', 'loyal-security' ) },
	'woo.checkout.brake_off': { icon: '✅', label: __( 'Checkout brake ended', 'loyal-security' ) },
	'woo.checkout.verify_skipped': { icon: '⚠️', label: __( 'Checkout check skipped', 'loyal-security' ) },

	// Authentication.
	'auth.login.success':     { icon: '🔓', label: __( 'Successful sign-in', 'loyal-security' ) },
	'auth.login.failed':      { icon: '🔑', label: __( 'Failed sign-in attempt', 'loyal-security' ) },
	'auth.logout':            { icon: '🚪', label: __( 'Signed out', 'loyal-security' ) },
	'auth.2fa.enrolled':      { icon: '🔐', label: __( 'Two-factor enabled', 'loyal-security' ) },
	'auth.2fa.failed':        { icon: '🔐', label: __( 'Two-factor check failed', 'loyal-security' ) },
	'auth.2fa.success':       { icon: '🔐', label: __( 'Two-factor verified', 'loyal-security' ) },
	'auth.password.rejected': { icon: '🔑', label: __( 'Weak password rejected', 'loyal-security' ) },
	'auth.session.destroyed': { icon: '🚪', label: __( 'Session ended', 'loyal-security' ) },
	'auth.captcha.unreachable': { icon: '⚠️', label: __( 'The CAPTCHA provider could not be reached', 'loyal-security' ) },
	'login.stuffing.would_verify': { icon: '🔑', label: __( 'Sign-in verification would have started', 'loyal-security' ) },
	'login.stuffing.verify_on': { icon: '🔑', label: __( 'Sign-ins need verification for a while', 'loyal-security' ) },

	// Scanner / integrity.
	'scan.started':      { icon: '🔬', label: __( 'Malware scan started', 'loyal-security' ) },
	'scan.completed':    { icon: '🔬', label: __( 'Malware scan finished', 'loyal-security' ) },
	'scan.finding':      { icon: '🦠', label: __( 'Malware detected', 'loyal-security' ) },
	'scan.incomplete':   { icon: '⏸', label: __( 'Malware scan did not finish', 'loyal-security' ) },
	'integrity.changed': { icon: '📝', label: __( 'Core/plugin file changed', 'loyal-security' ) },
	'integrity.incomplete': { icon: '⏸', label: __( 'File integrity check did not finish', 'loyal-security' ) },
	'integrity.resolved': { icon: '✅', label: __( 'Integrity finding closed (file is back to normal)', 'loyal-security' ) },

	// Incident response.
	'incident.quarantine.add':     { icon: '🧪', label: __( 'File quarantined', 'loyal-security' ) },
	'incident.quarantine.restore': { icon: '♻️', label: __( 'File restored from quarantine', 'loyal-security' ) },
	'incident.recovered':          { icon: '🛟', label: __( 'Files recovered', 'loyal-security' ) },
	'incident.permissions.reset':  { icon: '🔧', label: __( 'File permissions reset', 'loyal-security' ) },

	// Hardening / settings.
	'hardening.applied':  { icon: '🛠️', label: __( 'Hardening applied', 'loyal-security' ) },
	'hardening.reverted': { icon: '↩️', label: __( 'Hardening reverted', 'loyal-security' ) },
	'settings.changed':   { icon: '⚙️', label: __( 'Settings changed', 'loyal-security' ) },

	// WordPress lifecycle.
	'wp.plugin.activated':   { icon: '🔌', label: __( 'Plugin activated', 'loyal-security' ) },
	'wp.plugin.deactivated': { icon: '🔌', label: __( 'Plugin deactivated', 'loyal-security' ) },
	'wp.plugin.installed':   { icon: '📦', label: __( 'Plugin installed', 'loyal-security' ) },
	'wp.theme.switched':     { icon: '🎨', label: __( 'Theme switched', 'loyal-security' ) },
	'wp.user.created':       { icon: '👤', label: __( 'User account created', 'loyal-security' ) },
	'wp.user.role':          { icon: '👑', label: __( 'User role changed', 'loyal-security' ) },
	'wp.core.updated':       { icon: '⬆️', label: __( 'WordPress core updated', 'loyal-security' ) },

	// Authentication (more).
	'auth.login.blocked': { icon: '⛔', label: __( 'Sign-in blocked', 'loyal-security' ) },
	'auth.2fa.disabled': { icon: '🔐', label: __( 'Two-factor disabled', 'loyal-security' ) },
	'auth.breach.detected': { icon: '🚨', label: __( 'Breached password detected', 'loyal-security' ) },
	'auth.device.trusted': { icon: '📱', label: __( 'Device trusted', 'loyal-security' ) },
	'auth.device.trust_revoked': { icon: '📱', label: __( 'Device trust revoked', 'loyal-security' ) },
	'auth.passkey.registered': { icon: '🔑', label: __( 'Passkey added', 'loyal-security' ) },
	'auth.passkey.removed': { icon: '🔑', label: __( 'Passkey removed', 'loyal-security' ) },
	'auth.passkey.login_success': { icon: '🔓', label: __( 'Signed in with a passkey', 'loyal-security' ) },
	'auth.passkey.login_failed': { icon: '🔑', label: __( 'Passkey sign-in failed', 'loyal-security' ) },

	// Firewall (more).
	'waf.geo.escalation': { icon: '🌍', label: __( 'Country block escalated', 'loyal-security' ) },
	'waf.patchgap.protected': { icon: '🩹', label: __( 'Plugin shielded by an early virtual patch', 'loyal-security' ) },
	'http.ajax.nopriv': { icon: '🌐', label: __( 'Unauthenticated AJAX call', 'loyal-security' ) },
	'http.csrf.attempt': { icon: '🛡️', label: __( 'Cross-site request forgery attempt', 'loyal-security' ) },
	'http.redirect.open': { icon: '↪️', label: __( 'Open-redirect attempt', 'loyal-security' ) },

	// Incident response and repairs.
	'incident.core.repaired': { icon: '🩹', label: __( 'WordPress core repaired', 'loyal-security' ) },
	'incident.plugin.repaired': { icon: '🩹', label: __( 'Plugin reinstalled', 'loyal-security' ) },
	'incident.filefix.applied': { icon: '🩹', label: __( 'Infected file cleaned', 'loyal-security' ) },
	'incident.filefix.reverted': { icon: '↩️', label: __( 'File clean-up undone', 'loyal-security' ) },
	'incident.repair.autorollback': { icon: '↩️', label: __( 'Repair rolled back automatically', 'loyal-security' ) },
	'incident.file.deleted': { icon: '🗑️', label: __( 'File deleted', 'loyal-security' ) },
	'incident.file.delete.reverted': { icon: '♻️', label: __( 'File deletion undone', 'loyal-security' ) },
	'incident.backup.created': { icon: '💾', label: __( 'Backup created', 'loyal-security' ) },
	'incident.backup.restored': { icon: '💾', label: __( 'Backup restored', 'loyal-security' ) },
	'incident.backup.storage_high': { icon: '💾', label: __( 'Backups are using a lot of space', 'loyal-security' ) },
	'incident.cleanup.started': { icon: '🧹', label: __( 'Clean-up started', 'loyal-security' ) },
	'incident.cleanup.completed': { icon: '🧹', label: __( 'Clean-up finished', 'loyal-security' ) },
	'incident.cleanup.manual_review': { icon: '🧹', label: __( 'Clean-up needs a manual review', 'loyal-security' ) },

	// Hardening (more).
	'hardening.ssrf.blocked': { icon: '🛡️', label: __( 'Request to an internal address blocked', 'loyal-security' ) },
	'hardening.host_injection': { icon: '🛡️', label: __( 'Forged Host header blocked', 'loyal-security' ) },
	'hardening.host_redirect': { icon: '↪️', label: __( 'Visitor sent to your main domain', 'loyal-security' ) },
	'hardening.xmlrpc.probe': { icon: '🛡️', label: __( 'XML-RPC probe blocked', 'loyal-security' ) },
	'hardening.xmlrpc.multicall': { icon: '🛡️', label: __( 'XML-RPC multicall blocked', 'loyal-security' ) },
	'hardening.rest.learning': { icon: '📚', label: __( 'REST API route learned', 'loyal-security' ) },
	'hardening.cors.blocked': { icon: '🛡️', label: __( 'Cross-origin request blocked', 'loyal-security' ) },
	'hardening.login_url.enabled': { icon: '🔗', label: __( 'Custom login URL enabled', 'loyal-security' ) },
	'hardening.login_url.disabled': { icon: '🔗', label: __( 'Custom login URL disabled', 'loyal-security' ) },
	'hardening.login_url.probe_blocked': { icon: '🔗', label: __( 'Request to the old login URL blocked', 'loyal-security' ) },
	'hardening.author_enum.blocked': { icon: '🛡️', label: __( 'Author enumeration blocked', 'loyal-security' ) },
	'hardening.exposure.finding': { icon: '🔎', label: __( 'Exposed file or setting found', 'loyal-security' ) },
	'hardening.honeypot_hit': { icon: '🍯', label: __( 'Honeypot triggered', 'loyal-security' ) },

	// Content and settings audit.
	'incident.backup.incomplete_removed': { icon: '🗂️', label: __( 'Unfinished backup folder removed', 'loyal-security' ) },
	'audit.log.cleared': { icon: '🧹', label: __( 'Audit log cleared', 'loyal-security' ) },
	'audit.log.dropped': { icon: '📦', label: __( 'Firewall events dropped (log file full)', 'loyal-security' ) },
	'privacy.erased': { icon: '🔏', label: __( 'Personal data erased on request', 'loyal-security' ) },
	'audit.option.critical': { icon: '⚙️', label: __( 'Critical setting changed', 'loyal-security' ) },
	'audit.option.suspicious': { icon: '⚠️', label: __( 'Setting changed to a suspicious value', 'loyal-security' ) },
	'audit.post.created': { icon: '📝', label: __( 'Post created', 'loyal-security' ) },
	'audit.post.suspicious': { icon: '⚠️', label: __( 'Suspicious post content', 'loyal-security' ) },
	'audit.comment.bulk_insert': { icon: '💬', label: __( 'Many comments added at once', 'loyal-security' ) },
	'audit.comment.suspicious_url': { icon: '💬', label: __( 'Comment with a suspicious link', 'loyal-security' ) },
	'audit.mail.bulk_send': { icon: '✉️', label: __( 'Many emails sent at once', 'loyal-security' ) },
	'audit.mail.suspicious': { icon: '✉️', label: __( 'Suspicious email sent', 'loyal-security' ) },
	'wp.cron.scheduled': { icon: '⏰', label: __( 'Scheduled task added', 'loyal-security' ) },
	'wp.user.admin_created': { icon: '👑', label: __( 'Administrator account created', 'loyal-security' ) },
	'wp.user.deleted': { icon: '👤', label: __( 'User account deleted', 'loyal-security' ) },

	// Notifications, monitoring and Pro features.
	'notifications.sent': { icon: '🔔', label: __( 'Alert sent', 'loyal-security' ) },
	'notifications.test': { icon: '🔔', label: __( 'Test alert sent', 'loyal-security' ) },
	'monitoring.site.down': { icon: '📶', label: __( 'Site went down', 'loyal-security' ) },
	'monitoring.site.recovered': { icon: '📶', label: __( 'Site is back up', 'loyal-security' ) },
	'under_attack.enabled': { icon: '🚨', label: __( 'Under Attack Mode enabled', 'loyal-security' ) },
	'under_attack.disabled': { icon: '🚨', label: __( 'Under Attack Mode disabled', 'loyal-security' ) },
	'reporting.digest.sent': { icon: '📄', label: __( 'Security digest sent', 'loyal-security' ) },
	'agency.whitelabel.auto_disabled': { icon: '🏢', label: __( 'White-label branding switched off', 'loyal-security' ) },

	// Threat intelligence and Sentinel.
	'threatintel.synced': { icon: '🌐', label: __( 'Threat-intelligence updated', 'loyal-security' ) },
	'threatintel.sync.failed': { icon: '🌐', label: __( 'Threat-intelligence update failed', 'loyal-security' ) },
	'threatintel.vuln.found': { icon: '🧬', label: __( 'Vulnerable plugin or theme found', 'loyal-security' ) },
	'intel.reputation.refreshed': { icon: '🧭', label: __( 'IP reputation refreshed', 'loyal-security' ) },
	'intel.travel.detected': { icon: '🧭', label: __( 'Sign-in from an unusual location', 'loyal-security' ) },
	'intel.vpatch.auto_applied': { icon: '🩹', label: __( 'Virtual patch applied automatically', 'loyal-security' ) },
	'sentinel.case.opened': { icon: '🧠', label: __( 'Sentinel case opened', 'loyal-security' ) },
	'sentinel.verdict': { icon: '🧠', label: __( 'Sentinel verdict', 'loyal-security' ) },
	'sentinel.action.taken': { icon: '🧠', label: __( 'Sentinel took action', 'loyal-security' ) },
	'sentinel.action.queued': { icon: '🧠', label: __( 'Sentinel action awaiting approval', 'loyal-security' ) },
	'sentinel.action.reversed': { icon: '↩️', label: __( 'Sentinel action reversed', 'loyal-security' ) },
	'sentinel.false_positive': { icon: '🧠', label: __( 'Marked as a false positive', 'loyal-security' ) },
	'sentinel.rate_limited': { icon: '🧠', label: __( 'Sentinel paused (rate limit)', 'loyal-security' ) },
	'sentinel.cleanup': { icon: '🧹', label: __( 'Sentinel cases cleaned up', 'loyal-security' ) },
	'sentinel.analysis_failed': { icon: '🧠', label: __( 'Sentinel could not analyze a case', 'loyal-security' ) },

	// Telemetry.
	'telemetry.consent.changed': { icon: 'ℹ️', label: __( 'Data-sharing choice changed', 'loyal-security' ) },
	'telemetry.report.queued': { icon: 'ℹ️', label: __( 'Bypass report queued', 'loyal-security' ) },
	'telemetry.report.sent': { icon: 'ℹ️', label: __( 'Bypass report sent', 'loyal-security' ) },

	// Events the Pro plugin logs (shown here in the Audit Log and Live Traffic).
	'agency.hub_action': { icon: '🏢', label: __( 'Hub action received', 'loyal-security' ) },
	'agency.hub_connected': { icon: '🏢', label: __( 'Connected to the Hub', 'loyal-security' ) },
	'agency.hub_disconnected': { icon: '🏢', label: __( 'Disconnected from the Hub', 'loyal-security' ) },
	'audit.tamper_detected': { icon: '🚨', label: __( 'Audit log tampering detected', 'loyal-security' ) },
	'audit.chain_restarted': { icon: '📋', label: __( 'Audit log chain restarted', 'loyal-security' ) },
	'auth.step_up_sent': { icon: '🔐', label: __( 'Sign-in confirmation code sent', 'loyal-security' ) },
	'auth.step_up_passed': { icon: '🔐', label: __( 'Sign-in confirmation passed', 'loyal-security' ) },
	'auth.step_up_locked': { icon: '🔐', label: __( 'Sign-in confirmation locked', 'loyal-security' ) },
	'backup.offsite_upload': { icon: '☁️', label: __( 'Backup uploaded off-site', 'loyal-security' ) },
	'backup.offsite_fetch': { icon: '☁️', label: __( 'Backup fetched from off-site storage', 'loyal-security' ) },
	'backup.offsite_failed': { icon: '☁️', label: __( 'Off-site backup failed', 'loyal-security' ) },
	'firewall.rule_builder_saved': { icon: '🛡️', label: __( 'Custom firewall rule saved', 'loyal-security' ) },
	'incident.accounts_demoted': { icon: '👤', label: __( 'Accounts demoted', 'loyal-security' ) },
	'incident.lockdown': { icon: '🚨', label: __( 'Site locked down', 'loyal-security' ) },
	'incident.recovery_started': { icon: '🛟', label: __( 'Recovery started', 'loyal-security' ) },
	'incident.recovery_completed': { icon: '🛟', label: __( 'Recovery finished', 'loyal-security' ) },
	'pro.csp_unknown_script': { icon: '🔒', label: __( 'Unknown script blocked by CSP', 'loyal-security' ) },
	'report.client_sent': { icon: '📄', label: __( 'Client report sent', 'loyal-security' ) },
	'scanner.db_cleaned': { icon: '🧹', label: __( 'Database entry cleaned', 'loyal-security' ) },
	'scanner.db_restored': { icon: '♻️', label: __( 'Database entry restored', 'loyal-security' ) },
	'scanner.vuln_autopatched': { icon: '🩹', label: __( 'Vulnerable plugin updated automatically', 'loyal-security' ) },
	'scanner.vuln_autopatch_failed': { icon: '🩹', label: __( 'Automatic vulnerability update failed', 'loyal-security' ) },
	'scanner.vuln_autoupdate_blocked': { icon: '🩹', label: __( 'Automatic vulnerability update held back', 'loyal-security' ) },
	'test.audit_chain': { icon: '🧪', label: __( 'Audit chain self-test', 'loyal-security' ) },

	// Notification types with the same names as their alerts (Modules/Notifications/GuideTexts.php, EventGuide.php).
	'wp.app_password.created': { icon: '🗝️', label: __( 'An application password was created', 'loyal-security' ) },
	'wp.file.edited': { icon: '✏️', label: __( 'A file was edited in the dashboard', 'loyal-security' ) },
	'attack.surge': { icon: '🌊', label: __( 'Many attacks are being blocked', 'loyal-security' ) },
	'settings.protection_weakened': { icon: '🔓', label: __( 'A protection was switched off or lowered', 'loyal-security' ) },
	'firewall.disabled': { icon: '🔓', label: __( 'The firewall was switched off', 'loyal-security' ) },
	'firewall.allowlist_changed': { icon: '📝', label: __( 'The firewall allow list was changed', 'loyal-security' ) },
	'sentinel.crawler_learned': { icon: '🤖', label: __( 'A search crawler network was recognised', 'loyal-security' ) },
	'sentinel.crawler_removed': { icon: '🤖', label: __( 'A recognised crawler network was removed', 'loyal-security' ) },
	'audit.erasure_unverified': { icon: '❔', label: __( 'An erasure in the audit log could not be verified', 'loyal-security' ) },
	'audit.erasures_adopted': { icon: '🔏', label: __( 'Earlier privacy erasures were accepted', 'loyal-security' ) },
	'notifications.recipient_unreachable': { icon: '📭', label: __( 'A last alert could not be delivered', 'loyal-security' ) },
	'notifications.rules_changed': { icon: '🔔', label: __( 'Notification rules were changed', 'loyal-security' ) },
	'agency.hub_sites_stale': { icon: '🛰️', label: __( 'Sites stopped reporting to your Agency Hub', 'loyal-security' ) },
};

const SEVERITY_LABELS = { 40: __( 'Critical', 'loyal-security' ), 30: __( 'Warning', 'loyal-security' ), 20: __( 'Notice', 'loyal-security' ), 10: __( 'Info', 'loyal-security' ) };

// Sentinel case classification/status — a different enum namespace from EVENT_META above
// (these describe an AI-analyst verdict, not a logged event type), so they get their own
// small maps rather than being forced through eventTypeMeta().
const CLASSIFICATION_LABELS = { malicious: __( 'Malicious', 'loyal-security' ), suspicious: __( 'Suspicious', 'loyal-security' ), benign: __( 'Benign', 'loyal-security' ) };
const CASE_STATUS_LABELS = {
	pending: __( 'Collecting', 'loyal-security' ), analyzing: __( 'Analyzing', 'loyal-security' ), verdict: __( 'Needs review', 'loyal-security' ),
	actioned: __( 'Actioned', 'loyal-security' ), false_positive: __( 'False positive', 'loyal-security' ), dismissed: __( 'Dismissed', 'loyal-security' ),
};

/** Worded label for a Sentinel case's classification (malicious/suspicious/benign). */
export function classificationLabel( classification ) {
	return CLASSIFICATION_LABELS[ classification ] || humanizeType( classification );
}

/** Worded label for a Sentinel case's status. */
export function caseStatusLabel( status ) {
	return CASE_STATUS_LABELS[ status ] || humanizeType( status );
}

/** Translated name of a WAF attack category (sqli, xss, …); unknown ones are shown as stored. */
export function attackCategoryLabel( category ) {
	return ATTACK_CATEGORIES[ category ] ? ATTACK_CATEGORIES[ category ].label : String( category || '' );
}

/** Whether an event type has its own (translated) name in EVENT_META. */
export function isKnownEventType( type ) {
	return Object.prototype.hasOwnProperty.call( EVENT_META, type );
}

/**
 * Friendly icon + label for a bare event type (no context needed). Handy for aggregate
 * views like "Blocks by type" that group by event_type alone.
 *
 * @param {string} type Event type, e.g. "waf.block".
 * @return {{icon:string,label:string}}
 */
export function eventTypeMeta( type ) {
	return EVENT_META[ type ] || { icon: '•', label: humanizeType( type ) };
}

/**
 * Friendly metadata for a malware/integrity finding category, including help text shaped
 * for the InfoTip ({ what, off }).
 *
 * @param {string} category e.g. "backdoor", "webshell", "integrity".
 * @return {{label:string,what:string,off:string}}
 */
export function threatMeta( category ) {
	return THREAT_CATEGORIES[ category ] || THREAT_FALLBACK;
}

/** Worded severity (e.g. "Critical") from the numeric level. */
export function severityLabel( severity ) {
	const n = Number( severity );
	if ( n >= 40 ) return SEVERITY_LABELS[ 40 ];
	if ( n >= 30 ) return SEVERITY_LABELS[ 30 ];
	if ( n >= 20 ) return SEVERITY_LABELS[ 20 ];
	return SEVERITY_LABELS[ 10 ];
}

/** Turn an unknown dotted event type into a Title Cased fallback label. */
function humanizeType( type ) {
	if ( ! type ) return __( 'Event', 'loyal-security' );
	// Same shape as LiveTraffic's formatEventType(): "Agency › Hub action".
	return String( type )
		.split( '.' )
		.map( ( p ) => p.charAt( 0 ).toUpperCase() + p.slice( 1 ).replace( /_/g, ' ' ) )
		.join( ' › ' );
}

function sourceLabel( source ) {
	return SOURCE_LABELS[ String( source || '' ).toLowerCase() ] || __( 'request', 'loyal-security' );
}

/**
 * Describe an event for display.
 *
 * @param {object} ev Event row ({ event_type, severity, context, ip, ... }).
 * @return {{icon:string,title:string,summary:string,sevLabel:string}}
 */
export function describeEvent( ev ) {
	const type = ( ev && ev.event_type ) || '';
	const ctx  = ev && ev.context && typeof ev.context === 'object' ? ev.context : {};
	const meta = EVENT_META[ type ] || { icon: '•', label: humanizeType( type ) };

	let title   = meta.label;
	let summary = '';

	// A summary row written by the log's throttle in place of many repeats of one event.
	if ( ctx.throttle_summary ) {
		const n = Number( ctx.suppressed ) || 0;
		return {
			icon: meta.icon,
			title: sprintf( /* translators: %s: event name, e.g. Rate limit triggered. */ __( '%s (repeats summarised)', 'loyal-security' ), 'waf.ban.added:active_ban' === ctx.throttle_key ? __( 'Repeat requests from a banned IP', 'loyal-security' ) : meta.label ),
			summary: ctx.many_addresses ? sprintf(
				/* translators: 1: number of events, 2: start time, 3: end time (UTC). */
				_n( '%1$s more event like this from many different addresses (%2$s to %3$s UTC) was handled as usual but not stored one by one, to keep the log small.', '%1$s more events like this from many different addresses (%2$s to %3$s UTC) were handled as usual but not stored one by one, to keep the log small.', n, 'loyal-security' ),
				n,
				ctx.window_start || '',
				ctx.window_end || ''
			) : sprintf(
				/* translators: 1: number of events, 2: start time, 3: end time (UTC). */
				_n( '%1$s more event like this from this address (%2$s to %3$s UTC) was handled as usual but not stored one by one, to keep the log small.', '%1$s more events like this from this address (%2$s to %3$s UTC) were handled as usual but not stored one by one, to keep the log small.', n, 'loyal-security' ),
				n,
				ctx.window_start || '',
				ctx.window_end || ''
			),
			sevLabel: severityLabel( ev.severity ),
		};
	}

	switch ( type ) {
		case 'waf.block': {
			const cat = ATTACK_CATEGORIES[ ctx.category ] || ATTACK_FALLBACK;
			const onlyDetected = !! ctx.detection_only;
			title = onlyDetected
				? sprintf( /* translators: %s: attack type, e.g. SQL injection. */ __( '%s detected', 'loyal-security' ), cat.label )
				: sprintf( /* translators: %s: attack type, e.g. SQL injection. */ __( '%s attack blocked', 'loyal-security' ), cat.label );
			summary = onlyDetected
				? sprintf( /* translators: 1: attack type, e.g. SQL injection, 2: what the attacker tried, e.g. "an attempt to run arbitrary commands on your server". */ __( 'A %1$s attempt — %2$s — was detected but allowed through (detection-only mode).', 'loyal-security' ), cat.label, cat.blurb )
				: sprintf( /* translators: 1: attack type, e.g. SQL injection, 2: what the attacker tried, e.g. "an attempt to run arbitrary commands on your server". */ __( 'A %1$s attempt — %2$s — was identified and blocked before it reached your site.', 'loyal-security' ), cat.label, cat.blurb );
			const m = Array.isArray( ctx.matches ) && ctx.matches.length ? ctx.matches[ 0 ] : null;
			if ( m && m.param ) {
				summary += ' ' + sprintf( /* translators: 1: parameter name, 2: where it was found, e.g. "form field". */ __( 'Spotted in the “%1$s” %2$s.', 'loyal-security' ), m.param, sourceLabel( m.source ) );
			}
			break;
		}
		case 'waf.vpatch': {
			const rule = ctx.rule || ( ctx.rule && ctx.rule.id ) || '';
			title = __( 'Known vulnerability exploit blocked', 'loyal-security' );
			summary = rule
				? sprintf( /* translators: %s: virtual patch ID. */ __( 'A request matched a virtual patch shielding a known-vulnerable plugin or theme, and was blocked (patch %s).', 'loyal-security' ), ruleId( rule ) )
				: __( 'A request matched a virtual patch shielding a known-vulnerable plugin or theme, and was blocked.', 'loyal-security' );
			break;
		}
		case 'waf.bruteforce':
			title = __( 'Brute-force login attack blocked', 'loyal-security' );
			summary = ctx.username
				? sprintf( /* translators: %s: username. */ __( 'Repeated failed sign-in attempts from this address crossed the lockout threshold (targeting “%s”), so it was locked out.', 'loyal-security' ), ctx.username )
				: __( 'Repeated failed sign-in attempts from this address crossed the lockout threshold, so it was locked out.', 'loyal-security' );
			break;
		case 'waf.ddos':
			title = __( 'Traffic flood blocked', 'loyal-security' );
			if ( 'challenge' === ctx.response ) {
				title = __( 'Traffic flood: browser check shown', 'loyal-security' );
				summary = __( 'A burst of requests came from an address real visitors may be behind, so instead of banning it the next page view asked the browser to prove itself for a second.', 'loyal-security' );
				break;
			}
			summary = ctx.reason
				? sprintf( /* translators: %s: technical reason. */ __( 'An abnormal burst of requests from this address was throttled to keep the site responsive (%s).', 'loyal-security' ), ctx.reason )
				: __( 'An abnormal burst of requests from this address was throttled to keep the site responsive.', 'loyal-security' );
			break;
		case 'waf.ratelimit':
			title = __( 'Too many requests — rate limited', 'loyal-security' );
			summary = ctx.count
				? sprintf( /* translators: %s: number of requests. */ _n( 'This address sent more requests than allowed in a short window (%s request) and was temporarily slowed down.', 'This address sent more requests than allowed in a short window (%s requests) and was temporarily slowed down.', Number( ctx.count ), 'loyal-security' ), ctx.count )
				: __( 'This address sent more requests than allowed in a short window and was temporarily slowed down.', 'loyal-security' );
			break;
		case 'waf.query_cardinality':
			title = __( 'Filter-combination abuse blocked', 'loyal-security' );
			summary = ctx.count
				? sprintf( /* translators: %s: number of filter/search combinations. */ _n( 'This address requested an unusually high number of distinct filter/search combinations in a short window (%s combination) — a pattern typical of a bot enumerating a faceted-search or archive page rather than a real visitor browsing.', 'This address requested an unusually high number of distinct filter/search combinations in a short window (%s combinations) — a pattern typical of a bot enumerating a faceted-search or archive page rather than a real visitor browsing.', Number( ctx.count ), 'loyal-security' ), ctx.count )
				: __( 'This address requested an unusually high number of distinct filter/search combinations in a short window — a pattern typical of a bot enumerating a faceted-search or archive page rather than a real visitor browsing.', 'loyal-security' );
			break;
		case 'waf.campaign_limit':
			title = __( 'Filter campaign limited', 'loyal-security' );
			summary = __( 'A campaign rule gives the visitors of this page who are not signed in one shared budget, whatever address they use. This request was over that budget and was asked to try again in a minute.', 'loyal-security' );
			break;
		case 'waf.filter_cap':
			title = __( 'Too many filters refused', 'loyal-security' );
			summary = ctx.terms && ctx.max
				? sprintf( /* translators: 1: filter terms the page view asked for, 2: the filter cap. */ __( 'A page view asked for %1$s filters at once; this site allows %2$s. Bots walking a shop’s filters ask for far more than people ticking boxes, whatever address they come from. The visitor was shown a page linking back to the page without filters.', 'loyal-security' ), ctx.terms, ctx.max )
				: __( 'A page view asked for more filters at once than this site allows. The visitor was shown a page linking back to the page without filters.', 'loyal-security' );
			break;
		case 'waf.geo.block':
			title = __( 'Request from a blocked country', 'loyal-security' );
			summary = ctx.reason
				? sprintf( /* translators: %s: technical reason, e.g. a country code. */ __( 'A request was blocked because it came from a country you’ve chosen to restrict (%s).', 'loyal-security' ), ctx.reason )
				: __( 'A request was blocked because it came from a country you’ve chosen to restrict.', 'loyal-security' );
			break;
		case 'waf.bot.block':
			title = __( 'Malicious bot blocked', 'loyal-security' );
			summary = ctx.reason
				? sprintf( /* translators: %s: technical reason. */ __( 'An automated client identified as a bad bot was blocked (%s).', 'loyal-security' ), ctx.reason )
				: __( 'An automated client identified as a bad bot was blocked.', 'loyal-security' );
			break;
		case 'waf.ban.refused':
			summary = sprintf( /* translators: %s: IP address. */ __( '%s is banned and was turned away again.', 'loyal-security' ), ev.ip || __( 'An address', 'loyal-security' ) );
			break;
		case 'waf.ban.added': {
			title = __( 'IP address banned', 'loyal-security' );
			const who = ev.ip || __( 'An address', 'loyal-security' );
			summary = ctx.reason
				? sprintf( /* translators: 1: IP address, 2: reason for the ban. */ __( '%1$s was added to the ban list — %2$s.', 'loyal-security' ), who, ctx.reason )
				: sprintf( /* translators: %s: IP address. */ __( '%s was added to the ban list.', 'loyal-security' ), who );
			if ( ctx.type ) {
				summary += ' ' + ( 'permanent' === ctx.type
					? __( '(permanent ban)', 'loyal-security' )
					: ( 'temporary' === ctx.type ? __( '(temporary ban)', 'loyal-security' ) : sprintf( /* translators: %s: ban type. */ __( '(%s ban)', 'loyal-security' ), ctx.type ) ) );
			}
			break;
		}
		case 'woo.checkout.would_pause':
			title = __( 'Checkout would have been paused', 'loyal-security' );
			if ( 'untrusted_proxy' === ctx.not_paused ) {
				summary = __( 'Payments from one address looked like card testing, but the address is a proxy that is not in Trusted proxies, so it was not paused: that would have paused every visitor behind it. Add the proxy under Firewall > Trusted proxies so each visitor is counted on their own.', 'loyal-security' );
				break;
			}
			summary = 'identities' === ctx.checkout_rule
				? sprintf( /* translators: 1: declined payments, 2: different billing emails. */ __( 'One address had %1$s declined payments in an hour from %2$s different billing emails, which looks like card testing. Checkout protection is only counting for now, so nothing was blocked.', 'loyal-security' ), ctx.declined_payments, ctx.billing_emails )
				: ( 'failures' === ctx.checkout_rule
					? sprintf( /* translators: %s: declined payments. */ __( 'One address had %s declined payments in an hour, which looks like card testing. Checkout protection is only counting for now, so nothing was blocked.', 'loyal-security' ), ctx.declined_payments )
					: sprintf( /* translators: %s: unpaid payment attempts. */ __( 'One address made %s payment attempts in half an hour without paying, which looks like card testing. Checkout protection is only counting for now, so nothing was blocked.', 'loyal-security' ), ctx.unpaid_attempts ) );
			break;
		case 'woo.checkout.pause_failed':
			title = __( 'A checkout pause could not be saved', 'loyal-security' );
			summary = 'brake' === ctx.checkout_rule
				? __( 'The shop\'s checkouts looked like a card-testing run, but the checkout brake could not be saved in the plugin\'s private folder, so it did not start. Checkouts keep working; make sure the folder is writable.', 'loyal-security' )
				: __( 'Payments from one address looked like card testing, but the pause could not be saved in the plugin\'s private folder, so nothing was paused. Checkouts keep working; make sure the folder is writable.', 'loyal-security' );
			break;
		case 'woo.checkout.brake_on':
			title = __( 'Checkout brake started', 'loyal-security' );
			summary = sprintf( /* translators: 1: unpaid attempts, 2: all attempts, 3: addresses with declined payments, 4: minutes. */ __( '%1$s of the last %2$s card payment attempts in half an hour were not paid, far more than usual for this hour, with declined payments from %3$s different addresses. For %4$s minutes guests and customers who have not paid before are asked for a quick check before paying by card.', 'loyal-security' ), ctx.unpaid_attempts, ctx.all_attempts, ctx.decline_addresses, ctx.brake_minutes );
			break;
		case 'woo.checkout.brake_off':
			title = __( 'Checkout brake ended', 'loyal-security' );
			summary = 'manual' === ctx.end_reason
				? sprintf( /* translators: %s: minutes. */ __( 'An administrator ended the checkout brake after %s minutes. Guests and customers who have not paid before are no longer asked for a check.', 'loyal-security' ), ctx.brake_minutes )
				: sprintf( /* translators: %s: minutes. */ __( 'The checkout brake ended by itself after %s minutes. Guests and customers who have not paid before are no longer asked for a check.', 'loyal-security' ), ctx.brake_minutes );
			break;
		case 'woo.checkout.verify_skipped':
			title = __( 'Checkout check skipped', 'loyal-security' );
			summary = __( 'During the checkout brake a visitor came through a proxy that is not in Trusted proxies, so they were not asked for a check: that would have asked everyone behind it. Add the proxy under Firewall > Trusted proxies.', 'loyal-security' );
			break;
		case 'woo.checkout.paused':
			title = __( 'Checkout paused for one address', 'loyal-security' );
			summary = 'identities' === ctx.checkout_rule
				? sprintf( /* translators: 1: declined payments, 2: different billing emails, 3: minutes. */ __( 'One address had %1$s declined payments in an hour from %2$s different billing emails, which looks like card testing. Its card payments are paused for %3$s minutes.', 'loyal-security' ), ctx.declined_payments, ctx.billing_emails, ctx.pause_minutes )
				: ( 'failures' === ctx.checkout_rule
					? sprintf( /* translators: 1: declined payments, 2: minutes. */ __( 'One address had %1$s declined payments in an hour, which looks like card testing. Its card payments are paused for %2$s minutes.', 'loyal-security' ), ctx.declined_payments, ctx.pause_minutes )
					: sprintf( /* translators: 1: unpaid payment attempts, 2: minutes. */ __( 'One address made %1$s payment attempts in half an hour without paying, which looks like card testing. Its card payments are paused for %2$s minutes.', 'loyal-security' ), ctx.unpaid_attempts, ctx.pause_minutes ) );
			if ( 'external' === ctx.checkout_rule ) {
				summary = sprintf( /* translators: %s: minutes. */ __( 'Another security check asked for a pause on one address. Its card payments are paused for %s minutes.', 'loyal-security' ), ctx.pause_minutes );
			}
			break;
		case 'woo.checkout.would_brake':
			title = __( 'Checkout brake would have started', 'loyal-security' );
			summary = sprintf( /* translators: 1: unpaid attempts, 2: all attempts, 3: addresses with declined payments. */ __( '%1$s of the last %2$s card payment attempts in half an hour were not paid, far more than usual for this hour, with declined payments from %3$s different addresses. Checkout protection is only counting for now, so nothing was changed for your customers.', 'loyal-security' ), ctx.unpaid_attempts, ctx.all_attempts, ctx.decline_addresses );
			break;
		case 'scan.finding':
			title = __( 'Malware detected', 'loyal-security' );
			summary = __( 'The scanner flagged a file matching a known malware or web-shell signature. Review it under Quarantine.', 'loyal-security' );
			break;
		case 'integrity.changed':
			title = __( 'Monitored file changed', 'loyal-security' );
			summary = ctx.changed
				? sprintf( /* translators: %s: number of files. */ _n( '%s core/plugin file differs from the official checksums — this can indicate tampering.', '%s core/plugin files differ from the official checksums — this can indicate tampering.', Number( ctx.changed ), 'loyal-security' ), ctx.changed )
				: __( 'A core or plugin file differs from the official checksums — this can indicate tampering.', 'loyal-security' );
			break;
		case 'incident.quarantine.add':
			title = __( 'Suspicious file quarantined', 'loyal-security' );
			summary = ctx.path
				? sprintf( /* translators: %s: file path. */ __( 'A flagged file was moved to secure, non-executable storage so it can no longer run: %s', 'loyal-security' ), shortPath( ctx.path ) )
				: __( 'A flagged file was moved to secure, non-executable storage so it can no longer run.', 'loyal-security' );
			break;
		case 'auth.login.failed':
			title = __( 'Failed sign-in attempt', 'loyal-security' );
			summary = ctx.username
				? sprintf( /* translators: %s: username. */ __( 'Someone tried to sign in with the wrong credentials for “%s”.', 'loyal-security' ), ctx.username )
				: __( 'Someone tried to sign in with the wrong credentials.', 'loyal-security' );
			break;
		case 'auth.2fa.failed':
			title = __( 'Two-factor check failed', 'loyal-security' );
			summary = __( 'A correct password was given but the two-factor code was wrong — the sign-in was stopped.', 'loyal-security' );
			break;
		case 'wp.user.role':
			title = __( 'User role changed', 'loyal-security' );
			summary = __( 'A user account’s role was changed — watch for unexpected escalations to Administrator.', 'loyal-security' );
			break;
		default:
			summary = '';
	}

	return { icon: meta.icon, title, summary, sevLabel: severityLabel( ev && ev.severity ) };
}

/** A virtual-patch rule may be a string id or an object — normalize to an id string. */
function ruleId( rule ) {
	if ( rule && typeof rule === 'object' ) return rule.id || rule.name || JSON.stringify( rule );
	return String( rule );
}

/** Trim long filesystem paths to the trailing, meaningful part. */
function shortPath( path ) {
	const p = String( path );
	const parts = p.split( /[\\/]/ );
	return parts.length > 3 ? '…/' + parts.slice( -3 ).join( '/' ) : p;
}

/**
 * The request URL of an event row as text: a WP-Cron request reads "Background task (WP-Cron) — /wp-cron.php"
 * (the server sends the label; the URL itself never carries the internal cron token).
 *
 * @param {object} ev Event row.
 * @return {string}
 */
export function requestUrlText( ev ) {
	const uri = ev && ev.request_uri ? String( ev.request_uri ) : '';
	if ( ev && ev.request_label ) {
		return uri ? ev.request_label + ' — ' + uri : String( ev.request_label );
	}
	return uri;
}

/**
 * Build a structured, human-readable detail list for an event's incident report.
 * Returns an array of { label, value } rows ready to render. Skips empty values.
 *
 * @param {object} ev Event row with decoded context.
 * @return {Array<{label:string,value:string}>}
 */
export function incidentDetails( ev ) {
	const ctx  = ev && ev.context && typeof ev.context === 'object' ? ev.context : {};
	const rows = [];
	const push = ( label, value ) => {
		if ( value !== undefined && value !== null && value !== '' ) rows.push( { label, value: String( value ) } );
	};

	push( __( 'Source IP', 'loyal-security' ), ev.ip );
	push( __( 'When', 'loyal-security' ), ev.created_at );
	push( __( 'Method', 'loyal-security' ), ev.method );
	push( __( 'Target URL', 'loyal-security' ), requestUrlText( ev ) );

	if ( ctx.category ) {
		const cat = ATTACK_CATEGORIES[ ctx.category ];
		push( __( 'Attack type', 'loyal-security' ), cat ? cat.label : ctx.category );
	}
	push( __( 'Anomaly score', 'loyal-security' ), ctx.score );
	push( __( 'Triggered rule', 'loyal-security' ), ctx.rule ? ruleId( ctx.rule ) : '' );
	if ( ctx.detection_only ) push( __( 'Mode', 'loyal-security' ), __( 'Detection only (not blocked)', 'loyal-security' ) );
	push( __( 'Reason', 'loyal-security' ), ctx.reason );
	push( __( 'Failed attempts', 'loyal-security' ), ctx.count );
	push( __( 'Targeted user', 'loyal-security' ), ctx.username );
	push( __( 'File', 'loyal-security' ), ctx.path ? shortPath( ctx.path ) : '' );
	push( __( 'User agent', 'loyal-security' ), ev.user_agent );

	return rows;
}

/**
 * The individual signature matches behind a WAF block (the strongest forensic evidence):
 * which rule fired, where, and a short description. Empty array when not applicable.
 *
 * @param {object} ev Event row with decoded context.
 * @return {Array<{rule:string,where:string,category:string,score:(number|string),desc:string}>}
 */
export function attackMatches( ev ) {
	const ctx = ev && ev.context && typeof ev.context === 'object' ? ev.context : {};
	if ( ! Array.isArray( ctx.matches ) ) return [];
	return ctx.matches.map( ( m ) => ( {
		rule:     m.rule || '',
		where:    m.param ? sprintf( /* translators: 1: parameter name, 2: where it was found, e.g. form field. */ __( '%1$s (%2$s)', 'loyal-security' ), m.param, sourceLabel( m.source ) ) : sourceLabel( m.source ),
		category: ( ATTACK_CATEGORIES[ m.category ] || {} ).label || m.category || '',
		score:    m.score != null ? m.score : '',
		desc:     m.desc || '',
	} ) );
}

/** Human-friendly relative time, e.g. "3 min ago". Falls back to the raw string. */
export function relativeTime( iso ) {
	if ( ! iso ) return '';
	// Events are stored as UTC ("Y-m-d H:i:s"); normalize to ISO so Date parses as UTC.
	const ts = Date.parse( String( iso ).replace( ' ', 'T' ) + 'Z' );
	if ( Number.isNaN( ts ) ) return String( iso );
	const diff = Math.round( ( Date.now() - ts ) / 1000 );
	if ( diff < 45 ) return __( 'just now', 'loyal-security' );
	if ( diff < 3600 ) {
		const min = Math.max( 1, Math.round( diff / 60 ) );
		return sprintf( /* translators: %s: number of minutes. */ _n( '%s min ago', '%s min ago', min, 'loyal-security' ), min );
	}
	if ( diff < 86400 ) {
		const hours = Math.max( 1, Math.round( diff / 3600 ) );
		return sprintf( /* translators: %s: number of hours. */ _n( '%s hour ago', '%s hours ago', hours, 'loyal-security' ), hours );
	}
	if ( diff < 172800 ) return __( 'yesterday', 'loyal-security' );
	const days = Math.round( diff / 86400 );
	return sprintf( /* translators: %s: number of days. */ _n( '%s day ago', '%s days ago', days, 'loyal-security' ), days );
}
