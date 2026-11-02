/**
 * Firewall panel — WAF mode, activity stats, and IP ban management.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, LoadError, Toggle, Modal, confirmAction } from './ui.js';
import { eventTypeMeta } from '../events.js';
import { useStore } from '../store.js';
import { ConsentModal } from './ConsentModal.js';
import { ProGate, useIsPro } from './ProGate.js';
import { __, _n, _x, sprintf, interpolate } from '../i18n.js';

/** Who created a ban (BanStore `source`). Unknown sources are shown as stored. */
const BAN_SOURCE_LABELS = {
	manual: __( 'Manual', 'loyal-security' ),
	bruteforce: __( 'Brute-force protection', 'loyal-security' ),
	ddos: __( 'DDoS protection', 'loyal-security' ),
	imported: __( 'Imported', 'loyal-security' ),
	// Sources the Pro plugin adds.
	ip_reputation: __( 'IP reputation feed', 'loyal-security' ),
	cloudflare: __( 'Cloudflare', 'loyal-security' ),
	under_attack: __( 'Under Attack Mode', 'loyal-security' ),
	ai_sentinel: __( 'Sentinel AI', 'loyal-security' ),
};

export function FirewallPanel() {
	const store = useStore();
	const viewMode = store ? store.state.viewMode : 'advanced';
	const [ stats, setStats ] = useState( null );
	const [ statsError, setStatsError ] = useState( null );
	const [ bans, setBans ] = useState( null );
	const [ bansError, setBansError ] = useState( null );
	const [ bansOffset, setBansOffset ] = useState( 0 );
	const [ form, setForm ] = useState( { ip: '', reason: '', type: 'temporary', ttl: 3600 } );
	const [ busy, setBusy ] = useState( false );
	const [ settings, setSettings ] = useState( null );
	const [ suggestions, setSuggestions ] = useState( null );
	const [ virtualPatches, setVirtualPatches ] = useState( null );
	const [ patchError, setPatchError ] = useState( null );
	const [ patchBusy, setPatchBusy ] = useState( '' );
	const [ patchTab, setPatchTab ] = useState( 'suggested' );
	const [ consentPromptFor, setConsentPromptFor ] = useState( null );
	const [ botRules, setBotRules ] = useState( null );
	const [ botRulesError, setBotRulesError ] = useState( null );
	const [ botForm, setBotForm ] = useState( { signature: '', type: 'verified', trustedSuffix: '', note: '' } );
	const [ botBusy, setBotBusy ] = useState( false );
	const [ botToggling, setBotToggling ] = useState( '' );
	const isPro = useIsPro();
	const [ botModalOpen, setBotModalOpen ] = useState( false );
	const [ importSources, setImportSources ] = useState( null );
	const [ importBusy, setImportBusy ] = useState( false );
	const [ importResults, setImportResults ] = useState( null );
	const [ loginProtectionModalOpen, setLoginProtectionModalOpen ] = useState( false );
	// Spec-aware DDoS burst-shield recommendation + warnings for the saved values (see
	// /firewall/ddos-advice and the DdosCapacity class). Reloaded after the fields change.
	const [ ddosAdvice, setDdosAdvice ] = useState( null );
	// Summary stats for the collapsed Bot Management card — the detailed cards (rules table, AI
	// suggestions, faceted-search settings) still load their data on panel mount as before; only
	// their on-screen presentation moved into the popup, so these counts are ready before it opens.
	const botTrustedCount = ( botRules || [] ).filter( ( r ) => 'verified' === r.type && r.enabled ).length;
	const botBlockedCount = ( botRules || [] ).filter( ( r ) => 'blocked' === r.type && r.enabled ).length;
	const botFacetedOn = settings ? ( settings.query_cardinality_enabled !== false ) : null;
	// Real evidence this specific site would benefit from Sentinel AI's bot suggestions —
	// only shown when it's true, tied to this site's own last-7-days activity, not a generic
	// upsell shown to everyone regardless of whether it applies to them.
	const botBlocks7d = ( ( stats && stats.by_type ) || [] ).find( ( r ) => 'waf.bot.block' === r.event_type );
	const botBlocks7dCount = botBlocks7d ? Number( botBlocks7d.c ) || 0 : 0;
	// Anonymous data-sharing consent (shared with Bypass Telemetry / Cloud Reputation). When
	// already given, approving a suggestion submits it to the cloud automatically (server side)
	// — the "Submit to Cloud" action only needs to appear while consent is still missing, where
	// it doubles as the consent prompt.
	const consentGiven = !! ( window.LoyalSecurity && window.LoyalSecurity.telemetry && window.LoyalSecurity.telemetry.consent_given );

	const BANS_PER_PAGE = 50;
	const loadStats = () => api.get( '/firewall/stats' ).then( ( d ) => { setStats( d ); setStatsError( null ); } )
		.catch( ( e ) => setStatsError( e.message || __( 'Failed to load firewall stats.', 'loyal-security' ) ) );
	// Paginated: without passing offset/per_page the server capped at 50, so bans beyond the
	// first page were invisible AND unremovable while the badge still reported the true total.
	const loadBans = ( offset = bansOffset ) => api.get( '/firewall/bans', { per_page: BANS_PER_PAGE, offset } )
		.then( ( d ) => { setBans( d ); setBansOffset( offset ); setBansError( null ); } )
		.catch( ( e ) => setBansError( e.message || __( 'Failed to load active bans.', 'loyal-security' ) ) );
	// On failure, set the list to [] (not left null) so renderPatchList shows the empty state
	// under the error banner instead of an eternal spinner.
	const loadSuggestions = () => api.get( '/firewall/patch-suggestions' ).then( ( d ) => { setSuggestions( d.items || [] ); setPatchError( null ); } ).catch( ( e ) => { setSuggestions( [] ); setPatchError( e.message || __( 'Failed to load virtual patches.', 'loyal-security' ) ); } );
	const loadVirtualPatches = () => api.get( '/firewall/virtual-patches' ).then( ( d ) => { setVirtualPatches( d.items || [] ); setPatchError( null ); } ).catch( ( e ) => { setVirtualPatches( [] ); setPatchError( e.message || __( 'Failed to load virtual patches.', 'loyal-security' ) ); } );
	const loadBotRules = () => api.get( '/firewall/bot-rules' ).then( ( d ) => { setBotRules( d.items || [] ); setBotRulesError( null ); } ).catch( ( e ) => { setBotRules( [] ); setBotRulesError( e.message || __( 'Failed to load bot rules.', 'loyal-security' ) ); } );
	const loadDdosAdvice = () => api.get( '/firewall/ddos-advice' ).then( setDdosAdvice ).catch( () => {} );


	useEffect( () => {
		loadStats();
		loadBans();
		loadSuggestions();
		loadVirtualPatches();
		loadBotRules();
		loadDdosAdvice();
		api.get( '/settings' ).then( ( d ) => d.firewall && setSettings( d.firewall ) ).catch( () => {} );
		api.get( '/firewall/import/detect' ).then( ( d ) => setImportSources( d.sources || {} ) ).catch( () => setImportSources( {} ) );
	}, [] );

	const runCompetitorImport = async () => {
		setImportBusy( true );
		try {
			const res = await api.post( '/firewall/import/run', {} );
			setImportResults( res.results || {} );
			const totalImported = Object.values( res.results || {} ).reduce( ( sum, r ) => sum + ( r.imported || 0 ) + ( r.whitelisted || 0 ), 0 );
			store.toast( totalImported > 0 ? sprintf( /* translators: %s: number of IP entries. */ _n( 'Imported %s IP entry.', 'Imported %s IP entries.', totalImported, 'loyal-security' ), totalImported ) : __( 'Nothing new to import.', 'loyal-security' ), 'success' );
			loadBans();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setImportBusy( false );
		}
	};

	const addBotRule = async () => {
		const signature = botForm.signature.trim();
		if ( ! signature ) {
			store.toast( __( 'Enter a user-agent signature to match.', 'loyal-security' ), 'warning' );
			return;
		}
		setBotBusy( true );
		try {
			await api.post( '/firewall/bot-rules', {
				signature,
				type: botForm.type,
				trusted_suffix: botForm.trustedSuffix.trim(),
				note: botForm.note.trim(),
			} );
			store.toast( __( 'Bot rule added.', 'loyal-security' ), 'success' );
			setBotForm( { signature: '', type: 'verified', trustedSuffix: '', note: '' } );
			loadBotRules();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBotBusy( false );
		}
	};

	const toggleBotRule = async ( rule, enabled ) => {
		setBotToggling( rule.id );
		const prev = botRules;
		setBotRules( botRules.map( ( r ) => ( r.id === rule.id ? { ...r, enabled } : r ) ) );
		try {
			await api.post( '/firewall/bot-rules/toggle', { id: rule.id, enabled } );
		} catch ( e ) {
			setBotRules( prev );
			store.toast( e.message, 'error' );
		} finally {
			setBotToggling( '' );
		}
	};

	const removeBotRule = async ( rule ) => {
		if ( ! await confirmAction( sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Remove the bot rule for "%s"?', 'loyal-security' ), rule.signature ) ) ) return;
		try {
			await api.post( '/firewall/bot-rules/delete', { id: rule.id } );
			store.toast( __( 'Bot rule removed.', 'loyal-security' ), 'success' );
			loadBotRules();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	// Enable/disable an already-approved virtual patch without deleting it.
	const toggleVirtualPatch = async ( rule, enabled ) => {
		setPatchBusy( 'vp-toggle:' + rule.id );
		const prev = virtualPatches;
		setVirtualPatches( virtualPatches.map( ( r ) => ( r.id === rule.id ? { ...r, enabled } : r ) ) );
		try {
			await api.post( '/firewall/virtual-patches/toggle', { id: rule.id, enabled } );
			store.toast( enabled ? __( 'Virtual patch enabled.', 'loyal-security' ) : __( 'Virtual patch disabled.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			setVirtualPatches( prev );
			store.toast( e.message, 'error' );
		} finally {
			setPatchBusy( '' );
		}
	};

	const deleteVirtualPatch = async ( rule ) => {
		if ( ! await confirmAction( __( 'Remove this virtual patch permanently? This cannot be undone.', 'loyal-security' ) ) ) {
			return;
		}
		setPatchBusy( 'vp-delete:' + rule.id );
		try {
			await api.post( '/firewall/virtual-patches/delete', { id: rule.id } );
			store.toast( __( 'Virtual patch removed.', 'loyal-security' ), 'success' );
			loadVirtualPatches();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setPatchBusy( '' );
		}
	};

	// Review action on a finding's auto-drafted virtual-patch suggestion (see PatchSuggester).
	const patchAction = async ( f, action ) => {
		setPatchBusy( 'patch:' + action + ':' + f.id );
		try {
			const res = await api.post( '/scan/findings/patch', { id: f.id, action } );
			if ( 'approve' === action && res.patch_status !== 'submitted' && res.cloud_error ) {
				// Applying locally always succeeds independently — this only means the
				// same-step cloud auto-submit didn't, and why (surfaced instead of silently
				// staying "Applied locally" with no explanation). cloud_error_body is
				// LicenseKit's actual response body (e.g. a Zod validation message) — shown
				// so a rejection is diagnosable from the browser, no server log access needed.
				store.toast(
					sprintf( /* translators: %s: error message from the cloud service. */ __( 'Virtual patch applied locally, but cloud submission failed: %s', 'loyal-security' ), res.cloud_error + ( res.cloud_error_body ? ' — ' + res.cloud_error_body : '' ) ),
					'warning'
				);
			} else {
				store.toast(
					action === 'reject' ? __( 'Suggestion dismissed.', 'loyal-security' )
						: action === 'submit_cloud' ? __( 'Submitted to cloud for review.', 'loyal-security' )
						: res.patch_status === 'submitted' ? __( 'Virtual patch applied and submitted to cloud — live now.', 'loyal-security' )
						: __( 'Virtual patch applied — live now.', 'loyal-security' ),
					'success'
				);
			}
			loadSuggestions();
			// Approving adds the rule to CustomVirtualPatches server-side, so the Active/Disabled
			// tab lists and their counts are now stale until the virtual-patch list is reloaded
			// too. (reject/submit_cloud don't change that list.)
			if ( 'approve' === action ) {
				loadVirtualPatches();
			}
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setPatchBusy( '' );
		}
	};

	// Save a single setting change immediately; optimistic update with rollback on error.
	const toggleSetting = async ( key, value ) => {
		const prev = settings;
		const next = { ...settings, [ key ]: value };
		setSettings( next );
		try {
			const saved = await api.post( '/settings/firewall', next );
			setSettings( saved );
		} catch ( e ) {
			setSettings( prev );
			store.toast( e.message, 'error' );
		}
	};

	// Commit one DDoS burst-shield field, then refresh the recommendation/warnings so the hint
	// below the fields reflects the value just saved.
	const commitDdos = async ( key, value ) => {
		await toggleSetting( key, value );
		loadDdosAdvice();
	};

	// Apply the server-derived recommendation to every burst-shield field in a single save.
	const applyRecommendedDdos = async () => {
		const rec = ddosAdvice && ddosAdvice.recommended;
		if ( ! rec ) {
			return;
		}
		const prev = settings;
		const next = {
			...settings,
			ddos_enabled: true,
			ddos_burst: rec.burst,
			ddos_window: rec.window,
			ddos_ban: rec.ban,
			ddos_escalation_enabled: rec.escalation_enabled,
			ddos_escalation_multiplier: rec.escalation_multiplier,
			ddos_escalation_cap: rec.escalation_cap,
			ddos_escalation_window: rec.escalation_window,
		};
		setSettings( next );
		try {
			const saved = await api.post( '/settings/firewall', next );
			setSettings( saved );
			store.toast( __( 'Applied the recommended burst-shield settings for your server.', 'loyal-security' ), 'success' );
			loadDdosAdvice();
		} catch ( e ) {
			setSettings( prev );
			store.toast( e.message, 'error' );
		}
	};

	const addBan = async () => {
		if ( ! form.ip ) {
			store.toast( __( 'Enter an IP or CIDR range.', 'loyal-security' ), 'warning' );
			return;
		}
		setBusy( true );
		try {
			await api.post( '/firewall/bans', form );
			store.toast( __( 'Ban added.', 'loyal-security' ), 'success' );
			setForm( { ip: '', reason: '', type: 'temporary', ttl: 3600 } );
			loadBans();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const removeBan = async ( ip ) => {
		try {
			await api.post( '/firewall/bans/delete', { ip } );
			store.toast( __( 'Ban removed.', 'loyal-security' ), 'success' );
			loadBans();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const mode = stats ? stats.mode : '…';
	const firewallEnabled = settings ? settings.enabled !== false : true;
	const trustBadgeEnabled = !! ( settings && settings.trust_badge_enabled );
	const trustBadgeFloating = ! settings || settings.trust_badge_floating !== false;
	const trustBadgePosition = ( settings && settings.trust_badge_position ) || 'bottom-right';
	const trustBadgeStyle = ( settings && settings.trust_badge_style ) || 'dark';

	return h(
		Fragment,
		null,

		/* ---- Migrate from another security plugin (only shown if one is detected) ------- */
		importSources && Object.values( importSources ).some( ( s ) => s.detected ) && ! importResults && h(
			Card,
			{ title: __( '📦 Switching from another security plugin?', 'loyal-security' ) },
			h( 'p', { style: { marginTop: 0 } },
				interpolate(
					/* translators: <sources /> is the list of security plugins found, e.g. Wordfence. */
					__( 'Found IP allow/block list data from: <sources />. Import it here instead of retyping it by hand — nothing already in your lists is changed or removed.', 'loyal-security' ),
					{ sources: h( 'strong', null, Object.values( importSources ).filter( ( s ) => s.detected ).map( ( s ) => s.name ).join( ', ' ) ) }
				)
			),
			h( Button, { variant: 'primary', disabled: importBusy, onClick: runCompetitorImport }, importBusy ? __( 'Importing…', 'loyal-security' ) : __( 'Import IP lists', 'loyal-security' ) )
		),
		importResults && h(
			Card,
			{ title: __( '📦 Import results', 'loyal-security' ) },
			h( 'table', { className: 'ts-table' },
				h( 'thead', null, h( 'tr', null, h( 'th', null, __( 'Source', 'loyal-security' ) ), h( 'th', null, __( 'Found', 'loyal-security' ) ), h( 'th', null, __( 'Blocked imported', 'loyal-security' ) ), h( 'th', null, __( 'Whitelisted', 'loyal-security' ) ) ) ),
				h( 'tbody', null, Object.keys( importResults ).map( ( slug ) => {
					const r = importResults[ slug ];
					const name = ( importSources && importSources[ slug ] && importSources[ slug ].name ) || slug;
					return h( 'tr', { key: slug },
						h( 'td', null, name ),
						h( 'td', null, r.error ? h( Badge, { tone: 'danger' }, __( 'Error', 'loyal-security' ) ) : r.found ),
						h( 'td', null, r.imported || 0 ),
						h( 'td', null, r.whitelisted || 0 )
					);
				} ) )
			)
		),

		h(
			Card,
			{
				title: __( '🏷️ Trust Badge', 'loyal-security' ),
				actions: settings !== null && h( Toggle, {
					checked: trustBadgeEnabled,
					onChange: ( v ) => toggleSetting( 'trust_badge_enabled', v ),
					label: trustBadgeEnabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ),
				} ),
			},
			h( 'p', { style: { marginTop: 0 } },
				__( 'Show visitors this site is actively protected, with a real, live 30-day attack count. Costs nothing, and every site that displays it is a bit of free word-of-mouth for the plugin.', 'loyal-security' )
			),
			! trustBadgeEnabled && h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Off by default. Once enabled it appears on its own as a floating badge — like a cookie notice — no shortcode needed.', 'loyal-security' )
			),
			trustBadgeEnabled && h( Fragment, null,
				settingRow(
					__( 'Show as floating badge', 'loyal-security' ),
					__( 'Appears automatically in the corner of every public page. Turn this off to place it yourself instead, using the shortcode below.', 'loyal-security' ),
					trustBadgeFloating,
					( v ) => toggleSetting( 'trust_badge_floating', v )
				),
				trustBadgeFloating && h( 'div', { style: { display: 'flex', gap: '16px', flexWrap: 'wrap', marginTop: '4px' } },
					field( __( 'Position', 'loyal-security' ), h( 'select', {
						id: 'ts-badge-position', name: 'trust_badge_position', value: trustBadgePosition,
						onChange: ( e ) => toggleSetting( 'trust_badge_position', e.target.value ),
					},
						h( 'option', { value: 'bottom-right' }, __( 'Bottom right', 'loyal-security' ) ),
						h( 'option', { value: 'bottom-left' }, __( 'Bottom left', 'loyal-security' ) )
					), 'ts-badge-position' ),
					field( __( 'Appearance', 'loyal-security' ), h( 'select', {
						id: 'ts-badge-style', name: 'trust_badge_style', value: trustBadgeStyle,
						onChange: ( e ) => toggleSetting( 'trust_badge_style', e.target.value ),
					},
						h( 'option', { value: 'dark' }, __( 'Dark', 'loyal-security' ) ),
						h( 'option', { value: 'light' }, __( 'Light', 'loyal-security' ) )
					), 'ts-badge-style' )
				)
			),
			h( 'p', { className: 'ts-hint', style: { marginTop: '14px', marginBottom: '4px' } },
				trustBadgeEnabled && trustBadgeFloating
					? __( 'Want it in a specific spot instead of floating? Place it yourself with this shortcode:', 'loyal-security' )
					: __( 'Place it yourself with this shortcode:', 'loyal-security' )
			),
			h( 'div', { style: { display: 'flex', gap: '8px', alignItems: 'center', opacity: trustBadgeEnabled ? 1 : 0.5 } },
				h( 'code', { style: { flex: '1 1 auto', background: 'var(--ts-bg)', padding: '8px 10px', borderRadius: '6px', fontSize: '13px' } }, '[loyal_security_badge]' ),
				h( Button, {
					variant: 'ghost',
					onClick: () => {
						const failed = () => store.toast( __( 'Copy failed — select the text manually.', 'loyal-security' ), 'error' );
						try {
							navigator.clipboard.writeText( '[loyal_security_badge]' )
								.then( () => store.toast( __( 'Shortcode copied.', 'loyal-security' ), 'success' ) )
								.catch( failed );
						} catch ( e ) { failed(); }
					},
				}, __( 'Copy', 'loyal-security' ) )
			),
			h( 'p', { className: 'ts-hint', style: { marginBottom: 0 } },
				interpolate(
					/* translators: <attr /> is style="light"; <shortcode /> is the full shortcode. Both stay in English. */
					__( 'Paste it into any widget, page, or post. Add <attr /> for a light-background version: <shortcode />', 'loyal-security' ),
					{ attr: h( 'code', null, 'style="light"' ), shortcode: h( 'code', null, '[loyal_security_badge style="light"]' ) }
				)
			)
		),

		/* ---- Global enable/disable ---------------------------------------- */
		h(
			Card,
			{
				title: __( '🔥 Web Application Firewall', 'loyal-security' ),
				actions: settings !== null && h(
					Toggle,
					{
						checked: firewallEnabled,
						onChange: ( v ) => toggleSetting( 'enabled', v ),
						label: firewallEnabled ? __( 'Active', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ),
					}
				),
			},
			h( 'p', null,
				firewallEnabled
					? __( 'The firewall is actively protecting your site. Toggle off to temporarily disable all WAF checks.', 'loyal-security' )
					: h( 'strong', { style: { color: '#dc2626' } }, __( '⚠️ Firewall is disabled. Your site is not protected by the Loyal Security firewall.', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{
				title: __( '🔐 Login Protection & Access Rules', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', onClick: () => setLoginProtectionModalOpen( true ) }, __( 'Manage', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Audit mode, admin bypass rules, and brute-force lockout thresholds for the login form.', 'loyal-security' )
			),
			settings && h( 'div', { style: { display: 'flex', gap: '10px', flexWrap: 'wrap' } },
				h( Badge, { tone: settings.detection_only ? 'warning' : 'success' }, settings.detection_only ? __( 'Audit mode: On', 'loyal-security' ) : __( 'Blocking: Active', 'loyal-security' ) ),
				h( Badge, { tone: 'neutral' }, sprintf( /* translators: %s: number of failed attempts. */ _n( 'Lockout after %s attempt', 'Lockout after %s attempts', settings.bruteforce_max ?? 5, 'loyal-security' ), settings.bruteforce_max ?? 5 ) ),
				h( Badge, { tone: settings.bruteforce_escalation_enabled !== false ? 'success' : 'neutral' }, settings.bruteforce_escalation_enabled !== false ? __( 'Escalating lockouts: On', 'loyal-security' ) : __( 'Escalating lockouts: Off', 'loyal-security' ) )
			)
		),

		h( Modal, {
			open: loginProtectionModalOpen,
			onClose: () => setLoginProtectionModalOpen( false ),
			title: __( 'Login Protection & Access Rules', 'loyal-security' ),
			icon: '🔐',
			size: 'lg',
		},

		h(
			Card,
			{ title: __( 'Protection mode', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					settingRow(
						__( 'Audit mode (log-only)', 'loyal-security' ),
						__( 'Detects and logs attacks but never blocks them. Use this for a few days to confirm no false positives before enabling full protection.', 'loyal-security' ),
						!! settings.detection_only,
						( v ) => toggleSetting( 'detection_only', v )
					),
					settingRow(
						__( 'Auto-whitelist admin IPs on login', 'loyal-security' ),
						__( 'Adds your IP to the bypass list the moment you log in as an administrator, preventing accidental self-lockout from DDoS burst or rate-limit bans.', 'loyal-security' ),
						settings.auto_whitelist_admins !== false,
						( v ) => toggleSetting( 'auto_whitelist_admins', v )
					),
					settingRow(
						__( 'Skip heuristic checks for logged-in admins', 'loyal-security' ),
						__( 'Bypasses bot, geo, rate-limit, and signature checks for users with admin rights. Active IP bans still apply.', 'loyal-security' ),
						settings.whitelist_admins !== false,
						( v ) => toggleSetting( 'whitelist_admins', v )
					)
				)
		),

		h(
			Card,
			{ title: __( '🔐 Login Protection', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					h( NumberRow, {
						id: 'firewall.bruteforce_max',
						label: __( 'Failed attempts before lockout', 'loyal-security' ),
						hint: __( 'How many failed logins from one IP within the window below trigger a lockout.', 'loyal-security' ),
						value: settings.bruteforce_max ?? 5,
						onCommit: ( v ) => toggleSetting( 'bruteforce_max', v ),
					} ),
					h( NumberRow, {
						id: 'firewall.bruteforce_window',
						label: __( 'Window', 'loyal-security' ),
						hint: __( 'How far back failed attempts are counted toward the threshold above.', 'loyal-security' ),
						value: settings.bruteforce_window ?? 600,
						suffix: __( 'seconds', 'loyal-security' ),
						onCommit: ( v ) => toggleSetting( 'bruteforce_window', v ),
					} ),
					h( NumberRow, {
						id: 'firewall.bruteforce_lockout',
						label: __( 'Base lockout', 'loyal-security' ),
						hint: __( 'How long a first-time lockout lasts. Repeat offenders get progressively longer bans below.', 'loyal-security' ),
						value: settings.bruteforce_lockout ?? 1800,
						suffix: __( 'seconds', 'loyal-security' ),
						onCommit: ( v ) => toggleSetting( 'bruteforce_lockout', v ),
					} ),
					settingRow(
						__( 'Escalating lockouts for repeat offenders', 'loyal-security' ),
						__( 'Each time the same IP earns another lockout within the escalation window, the ban duration multiplies instead of staying flat.', 'loyal-security' ),
						settings.bruteforce_escalation_enabled !== false,
						( v ) => toggleSetting( 'bruteforce_escalation_enabled', v )
					),
					settings.bruteforce_escalation_enabled !== false && h(
						Fragment,
						null,
						h( NumberRow, {
							id: 'firewall.bruteforce_escalation_multiplier',
							label: __( 'Escalation multiplier', 'loyal-security' ),
							hint: __( 'Each repeat lockout is this many times longer than the last, up to the cap below.', 'loyal-security' ),
							value: settings.bruteforce_escalation_multiplier ?? 2,
							suffix: '×',
							onCommit: ( v ) => toggleSetting( 'bruteforce_escalation_multiplier', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.bruteforce_escalation_cap',
							label: __( 'Maximum lockout', 'loyal-security' ),
							hint: __( 'Escalation never pushes a temporary lockout past this length.', 'loyal-security' ),
							value: settings.bruteforce_escalation_cap ?? 86400,
							suffix: __( 'seconds', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'bruteforce_escalation_cap', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.bruteforce_escalation_window',
							label: __( 'Escalation memory', 'loyal-security' ),
							hint: __( 'How far back past lockouts still count as repeat offenses. Older lockouts age out and stop escalating the next one.', 'loyal-security' ),
							value: settings.bruteforce_escalation_window ?? 604800,
							suffix: __( 'seconds', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'bruteforce_escalation_window', v ),
						} )
					)
				)
		)
		),

		h(
			Card,
			{ title: __( '🚦 DDoS / Burst Protection', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'Bans an IP that floods the site with far more requests in a few seconds than any real visitor makes. In Optimized Mode this is enforced before WordPress loads, so a banned flood is rejected on the cheap fast-path. Static files (images, CSS, JS) are served by the web server and never count toward the limit.', 'loyal-security' ) ),
					settingRow(
						__( 'Burst shield', 'loyal-security' ),
						__( 'Turn the burst/DDoS ban on or off. This is separate from the steady-state rate limit.', 'loyal-security' ),
						settings.ddos_enabled !== false,
						( v ) => commitDdos( 'ddos_enabled', v )
					),
					settings.ddos_enabled !== false && h(
						Fragment,
						null,
						h( NumberRow, {
							id: 'firewall.ddos_burst',
							label: __( 'Requests before ban', 'loyal-security' ),
							hint: __( 'Requests from one IP within the window below that trip a ban. Set it above what a real visitor does, but low enough that a flood is caught before it piles up.', 'loyal-security' ),
							value: settings.ddos_burst ?? 60,
							onCommit: ( v ) => commitDdos( 'ddos_burst', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.ddos_window',
							label: __( 'Burst window', 'loyal-security' ),
							hint: __( 'The short window those requests are counted over. Around 10 seconds catches a flood while it is still building.', 'loyal-security' ),
							value: settings.ddos_window ?? 10,
							suffix: __( 'seconds', 'loyal-security' ),
							onCommit: ( v ) => commitDdos( 'ddos_window', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.ddos_ban',
							label: __( 'Base ban length', 'loyal-security' ),
							hint: __( 'How long a first-time flood ban lasts. Repeat offenders get progressively longer bans below.', 'loyal-security' ),
							value: settings.ddos_ban ?? 900,
							suffix: __( 'seconds', 'loyal-security' ),
							onCommit: ( v ) => commitDdos( 'ddos_ban', v ),
						} ),
						ddosAdvice && ddosAdvice.recommended && h(
							'div',
							{ className: 'ts-notice ts-notice--info', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap' } },
							h( 'div', null,
								h( 'strong', null, __( 'Recommended for your server', 'loyal-security' ) ),
								h( 'p', { className: 'ts-hint', style: { margin: '4px 0 0' } }, sprintf(
									/* translators: 1: request count, 2: window seconds, 3: ban seconds, 4: basis sentence. */
									__( 'Burst %1$d requests / %2$d s, ban %3$d s. %4$s', 'loyal-security' ),
									ddosAdvice.recommended.burst,
									ddosAdvice.recommended.window,
									ddosAdvice.recommended.ban,
									ddosAdvice.recommended.basis
								) )
							),
							h( Button, { variant: 'secondary', onClick: applyRecommendedDdos }, __( 'Apply recommended', 'loyal-security' ) )
						),
						( ddosAdvice && ddosAdvice.warnings || [] ).map( ( w, i ) => h(
							'p',
							{ key: 'ddosw' + i, className: 'ts-notice ts-notice--warning', style: { marginBottom: 0 } },
							'⚠️ ' + w
						) ),
						settingRow(
							__( 'Escalating bans for repeat offenders', 'loyal-security' ),
							__( 'Each time the same IP floods again within the memory window, its ban multiplies instead of staying flat.', 'loyal-security' ),
							settings.ddos_escalation_enabled !== false,
							( v ) => commitDdos( 'ddos_escalation_enabled', v )
						),
						settings.ddos_escalation_enabled !== false && h(
							Fragment,
							null,
							h( NumberRow, {
								id: 'firewall.ddos_escalation_multiplier',
								label: __( 'Escalation multiplier', 'loyal-security' ),
								hint: __( 'Each repeat ban is this many times longer than the last, up to the cap below.', 'loyal-security' ),
								value: settings.ddos_escalation_multiplier ?? 2,
								suffix: '×',
								onCommit: ( v ) => commitDdos( 'ddos_escalation_multiplier', v ),
							} ),
							h( NumberRow, {
								id: 'firewall.ddos_escalation_cap',
								label: __( 'Maximum ban', 'loyal-security' ),
								hint: __( 'Escalation never pushes a temporary ban past this length.', 'loyal-security' ),
								value: settings.ddos_escalation_cap ?? 86400,
								suffix: __( 'seconds', 'loyal-security' ),
								onCommit: ( v ) => commitDdos( 'ddos_escalation_cap', v ),
							} ),
							h( NumberRow, {
								id: 'firewall.ddos_escalation_window',
								label: __( 'Escalation memory', 'loyal-security' ),
								hint: __( 'How far back past floods still count as repeat offenses before they age out.', 'loyal-security' ),
								value: settings.ddos_escalation_window ?? 604800,
								suffix: __( 'seconds', 'loyal-security' ),
								onCommit: ( v ) => commitDdos( 'ddos_escalation_window', v ),
							} )
						)
					),
					settingRow(
						__( 'Also refuse banned addresses at the web server', 'loyal-security' ),
						__( 'Writes every active ban into your site\'s .htaccess (Apache/LiteSpeed), so a banned address is turned away before WordPress or the firewall even runs and costs no PHP worker. Applies to all bans, not only floods. Each change is self-tested and undone automatically if the site stops answering.', 'loyal-security' ),
						settings.webserver_ban === true,
						( v ) => commitDdos( 'webserver_ban', v )
					),
					( () => {
						const ws = ddosAdvice && ddosAdvice.webserver;
						if ( ! ws || settings.webserver_ban !== true ) {
							return null;
						}
						if ( ws.behind_proxy ) {
							return h( 'p', { className: 'ts-notice ts-notice--warning', style: { marginBottom: 0 } },
								'⚠️ ' + __( 'This site is reached through a proxy or CDN, so the web server sees the CDN\'s address instead of the visitor\'s and cannot match banned visitors here. Block them at the CDN instead (Loyal Security Pro pushes bans to Cloudflare automatically).', 'loyal-security' ) );
						}
						if ( 'nginx' === ws.mode ) {
							return h( 'p', { className: 'ts-notice ts-notice--info', style: { marginBottom: 0 } }, sprintf(
								/* translators: %s: nginx include directive with the snippet path. */
								__( 'Nginx can\'t be reconfigured from WordPress. Add %s inside your server { } block and reload nginx once; the file is kept up to date automatically as bans change.', 'loyal-security' ),
								'include ' + ws.snippet + ';'
							) );
						}
						return h( 'p', { className: 'ts-notice ts-notice--success', style: { marginBottom: 0 } }, sprintf(
							/* translators: %d: number of banned addresses written to .htaccess. */
							_n( '%d banned address is refused by the web server before WordPress loads.', '%d banned addresses are refused by the web server before WordPress loads.', ws.count, 'loyal-security' ),
							ws.count
						) );
					} )()
				)
		),

		h(
			Card,
			{
				title: __( '🤖 Bot Management', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', onClick: () => setBotModalOpen( true ) }, __( 'Manage bot rules', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Trusted crawlers, blocked signatures, the verified-bot rate tier and faceted-search abuse protection, all in one place.', 'loyal-security' )
			),
			h( 'div', { style: { display: 'flex', gap: '10px', flexWrap: 'wrap' } },
				h( Badge, { tone: 'success' }, sprintf( /* translators: %s: number of trusted bots. */ __( '%s trusted', 'loyal-security' ), botTrustedCount ) ),
				h( Badge, { tone: botBlockedCount ? 'danger' : 'neutral' }, sprintf( /* translators: %s: number of blocked bots. */ __( '%s blocked', 'loyal-security' ), botBlockedCount ) ),
				null !== botFacetedOn && h( Badge, { tone: botFacetedOn ? 'success' : 'neutral' }, botFacetedOn ? __( 'Faceted-search: On', 'loyal-security' ) : __( 'Faceted-search: Off', 'loyal-security' ) )
			),
			botBlocks7dCount > 0 && h( 'p', { className: 'ts-hint', style: { marginTop: '12px', marginBottom: 0 } },
				interpolate(
					sprintf(
						/* translators: %s: number of blocked bot requests. */
						_n( 'This site blocked <strong>%s</strong> bot request in the last 7 days.', 'This site blocked <strong>%s</strong> bot requests in the last 7 days.', botBlocks7dCount, 'loyal-security' ),
						botBlocks7dCount
					),
					{ strong: h( 'strong' ) }
				)
			)
		),

		h( Modal, {
			open: botModalOpen,
			onClose: () => setBotModalOpen( false ),
			title: __( 'Bot Management', 'loyal-security' ),
			icon: '🤖',
			size: 'lg',
		},
		h( ProGate, {
			feature: 'firewall.cloudflare',
			title: __( 'Cloudflare Edge Sync', 'loyal-security' ),
			bullets: [
				__( 'Push blocked bot signatures to Cloudflare Custom Rules — rejected at the edge, before they reach your server.', 'loyal-security' ),
				__( 'Works alongside the origin firewall below; your own Cloudflare dashboard rules are never touched.', 'loyal-security' ),
			],
		} ),
		h(
			Card,
			{ title: __( '🤖 Verified Bots', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'A request claiming to be Googlebot, Bingbot, or another known crawler is checked with forward-confirmed reverse DNS — never live, in the request path; verification runs in the background and a claim is treated as an ordinary visitor until confirmed. A verified bot gets the more generous rate tier below instead of the everyday visitor limit.', 'loyal-security' )
					),
					settingRow(
						__( 'Enable verified-bot rate tier', 'loyal-security' ),
						__( 'When off, known-bot user agents are still never blocked outright (see the bot list below), they just get no rate-limit concession.', 'loyal-security' ),
						settings.bot_verify_enabled !== false,
						( v ) => toggleSetting( 'bot_verify_enabled', v )
					),
					settings.bot_verify_enabled !== false && h(
						Fragment,
						null,
						h( NumberRow, {
							id: 'firewall.bot_verify_requests',
							label: __( 'Verified-bot request limit', 'loyal-security' ),
							hint: __( 'Requests allowed per window for a confirmed bot — separate from, and typically higher than, the everyday visitor limit.', 'loyal-security' ),
							value: settings.bot_verify_requests ?? 600,
							suffix: __( 'requests', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'bot_verify_requests', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.bot_verify_window',
							label: __( 'Window', 'loyal-security' ),
							hint: __( 'The time window the request limit above applies over.', 'loyal-security' ),
							value: settings.bot_verify_window ?? 60,
							suffix: __( 'seconds', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'bot_verify_window', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.bot_verify_ttl_days',
							label: __( 'Re-verify after', 'loyal-security' ),
							hint: __( 'How long a verified verdict is trusted before that IP is checked again.', 'loyal-security' ),
							value: settings.bot_verify_ttl_days ?? 30,
							suffix: __( 'days', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'bot_verify_ttl_days', v ),
						} )
					)
				)
		),

		h(
			Card,
			{ title: __( '🚫 Blocked Bot Groups', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'Vulnerability scanners and attack tools (sqlmap, Nikto, WPScan and similar) are always blocked. The two groups below are off by default because legitimate services use them.', 'loyal-security' )
					),
					settingRow(
						__( 'Block generic HTTP clients (curl, python-requests, Go)', 'loyal-security' ),
						__( 'Payment webhooks, shipping and accounting integrations, uptime checks and server cron jobs often use these clients. Turn this on only if nothing on your site receives such calls.', 'loyal-security' ),
						!! settings.block_http_clients,
						( v ) => toggleSetting( 'block_http_clients', v )
					),
					settingRow(
						__( 'Block SEO crawlers (Ahrefs, Semrush, Majestic, Moz, Petal)', 'loyal-security' ),
						__( 'These crawlers can be heavy, but SEO tools you use on your own site rely on them, and Petal is a search engine.', 'loyal-security' ),
						!! settings.block_seo_crawlers,
						( v ) => toggleSetting( 'block_seo_crawlers', v )
					)
				)
		),

		h(
			Card,
			{ title: __( '📋 Bot Rules', 'loyal-security' ), actions: botRules ? h( Badge, { tone: 'neutral' }, botRules.length ) : null },
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Every trusted crawler and every bot you have blocked or added by hand, in one list. Built-in entries can be disabled but not removed; anything you add here can be fully removed.', 'loyal-security' )
			),
			h( 'div', { className: 'ts-banform' },
				field( __( 'Signature (UA substring)', 'loyal-security' ), h( 'input', {
					id: 'ts-bot-signature', name: 'bot_signature', type: 'text',
					value: botForm.signature, placeholder: __( 'e.g. mycustombot', 'loyal-security' ),
					onChange: ( e ) => setBotForm( { ...botForm, signature: e.target.value } ),
				} ), 'ts-bot-signature' ),
				field( __( 'Type', 'loyal-security' ), h( 'select', {
					id: 'ts-bot-type', name: 'bot_type', value: botForm.type,
					onChange: ( e ) => setBotForm( { ...botForm, type: e.target.value } ),
				},
					h( 'option', { value: 'verified' }, __( 'Verified / trusted', 'loyal-security' ) ),
					h( 'option', { value: 'blocked' }, __( 'Blocked', 'loyal-security' ) )
				), 'ts-bot-type' ),
				'verified' === botForm.type && field(
					__( 'Trusted DNS suffix (optional)', 'loyal-security' ),
					h( 'input', {
						id: 'ts-bot-suffix', name: 'bot_trusted_suffix', type: 'text',
						value: botForm.trustedSuffix, placeholder: __( 'e.g. googlebot.com', 'loyal-security' ),
						onChange: ( e ) => setBotForm( { ...botForm, trustedSuffix: e.target.value } ),
					} ),
					'ts-bot-suffix'
				),
				'verified' === botForm.type && h( 'p', { className: 'ts-hint', style: { marginTop: '-8px' } },
					__( 'Without a suffix this bot is still always trusted (never blocked), it just never earns the verified-bot rate tier above, since nothing confirms the claim. With one, a matching IP is forward-confirmed by reverse DNS the same way Googlebot/Bingbot are.', 'loyal-security' )
				),
				field( __( 'Note (optional)', 'loyal-security' ), h( 'input', {
					id: 'ts-bot-note', name: 'bot_note', type: 'text',
					value: botForm.note, placeholder: __( 'Why you added this', 'loyal-security' ),
					onChange: ( e ) => setBotForm( { ...botForm, note: e.target.value } ),
				} ), 'ts-bot-note' ),
				h( Button, { variant: 'primary', disabled: botBusy, onClick: addBotRule }, botBusy ? __( 'Adding…', 'loyal-security' ) : __( 'Add bot rule', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{ title: __( 'All Bot Rules', 'loyal-security' ) },
			! botRules
				? ( botRulesError ? h( LoadError, { message: botRulesError, onRetry: loadBotRules } ) : h( Spinner, null ) )
				: ( botRules.length
					? h( 'div', { className: 'ts-table-wrap' }, h( 'table', { className: 'ts-table' },
							h( 'thead', null, h( 'tr', null,
								h( 'th', null, __( 'Signature', 'loyal-security' ) ), h( 'th', null, __( 'Type', 'loyal-security' ) ), h( 'th', null, __( 'Origin', 'loyal-security' ) ),
								h( 'th', null, __( 'Trusted suffix', 'loyal-security' ) ), h( 'th', null, __( 'Rate limit', 'loyal-security' ) ), h( 'th', null, __( 'Note', 'loyal-security' ) ),
								h( 'th', null, __( 'Enabled', 'loyal-security' ) ), h( 'th', null, '' )
							) ),
							h( 'tbody', null, botRules.map( ( r ) =>
								h( 'tr', { key: r.id },
									h( 'td', null, h( 'code', null, r.signature ) ),
									h( 'td', null, h( Badge, { tone: 'verified' === r.type ? 'success' : 'danger' }, 'verified' === r.type ? __( 'Verified', 'loyal-security' ) : __( 'Blocked', 'loyal-security' ) ) ),
									h( 'td', null, h( Badge, { tone: 'builtin' === r.origin ? 'neutral' : 'info' }, 'builtin' === r.origin ? __( 'Built-in', 'loyal-security' ) : __( 'Custom', 'loyal-security' ) ) ),
									h( 'td', { className: 'ts-muted' }, r.trusted_suffix || '—' ),
									h( 'td', null, 'verified' === r.type ? h( BotRateCell, { rule: r, onSaved: loadBotRules } ) : '—' ),
									h( 'td', { className: 'ts-muted' }, r.note || '—' ),
									h( 'td', null, h( Toggle, {
										checked: !! r.enabled,
										disabled: botToggling === r.id,
										onChange: ( v ) => toggleBotRule( r, v ),
									} ) ),
									h( 'td', null, 'custom' === r.origin && h( Button, { variant: 'ghost', onClick: () => removeBotRule( r ) }, __( 'Remove', 'loyal-security' ) ) )
								)
							) )
					  ) )
					: h( EmptyState, { icon: '🤖', title: __( 'No bot rules', 'loyal-security' ), hint: __( 'Add one above.', 'loyal-security' ) } ) )
		),

		h( ProGate, {
			feature: 'sentinel.ai',
			title: __( 'AI Bot Suggestions', 'loyal-security' ),
			bullets: [
				__( 'Sentinel AI reviews recent bot/crawler traffic and suggests which signatures to trust or block.', 'loyal-security' ),
				__( 'Runs automatically in the background (and on demand) — every suggestion is a one-click Accept/Reject.', 'loyal-security' ),
				__( 'Never touches a signature the site already trusts, like Googlebot or Bingbot.', 'loyal-security' ),
			],
		} ),

		h(
			Card,
			{ title: __( '🧩 Faceted-Search Abuse Protection', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'Tracks how many DIFFERENT filter/search combinations one IP requests on the same page — catches a bot walking every combination on a shop or archive page even when each individual combination is only requested once, which a plain request-rate limit would miss entirely.', 'loyal-security' )
					),
					settingRow(
						__( 'Enable faceted-search abuse protection', 'loyal-security' ),
						__( 'Legitimate browsing (a shopper clicking through a few filters) stays well under the default threshold — this targets enumeration, not normal use.', 'loyal-security' ),
						settings.query_cardinality_enabled !== false,
						( v ) => toggleSetting( 'query_cardinality_enabled', v )
					),
					settings.query_cardinality_enabled !== false && h(
						Fragment,
						null,
						h( NumberRow, {
							id: 'firewall.query_cardinality_max',
							label: __( 'Distinct combinations before blocking', 'loyal-security' ),
							hint: __( 'How many different filter/query combinations one IP can request within the window below before it is treated as abuse.', 'loyal-security' ),
							value: settings.query_cardinality_max ?? 120,
							suffix: __( 'combinations', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'query_cardinality_max', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.query_cardinality_window',
							label: __( 'Window', 'loyal-security' ),
							hint: __( 'The time window the combination count above is tracked over.', 'loyal-security' ),
							value: settings.query_cardinality_window ?? 600,
							suffix: __( 'seconds', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'query_cardinality_window', v ),
						} )
					)
				)
		)
		),

		h(
			Card,
			{
				title: __( 'Firewall mode', 'loyal-security' ),
				actions: h( Fragment, null,
					stats && stats.patch_gap > 0 && h( Badge, {
						tone: 'warning',
						title: __( 'Installed plugins currently shielded by an early virtual patch (patch-gap protection)', 'loyal-security' ),
					}, sprintf( /* translators: %s: number of shielded plugins. */ __( '🛡️ %s patch-gap protected', 'loyal-security' ), stats.patch_gap ) ),
					h( Badge, { tone: mode === 'optimized' ? 'success' : 'info' }, mode === 'optimized' ? __( 'Optimized', 'loyal-security' ) : __( 'Standard', 'loyal-security' ) )
				),
			},
			h( 'p', null,
				mode === 'optimized'
					? __( 'The standalone firewall runs before WordPress loads (best protection & performance).', 'loyal-security' )
					: __( 'The firewall runs inside WordPress. Run the Setup Wizard to enable Optimized Mode.', 'loyal-security' )
			),
			// The stored mode can run ahead of what requests actually do (PHP-FPM caches .user.ini).
			mode === 'optimized' && stats && ( 'pending' === stats.activation || false === stats.live ) && h( 'p', { className: 'ts-notice ts-notice--warn' },
				'pending' === stats.activation
					? __( 'Optimized Mode is still activating, and is checked again automatically. Until then Standard Mode keeps inspecting every request.', 'loyal-security' )
					: __( 'Optimized Mode is selected, but the firewall did not run before WordPress on this page load, so Standard Mode is inspecting requests instead. Open the Setup Wizard and click Verify.', 'loyal-security' )
			),
			stats && stats.patch_gap > 0 && h( 'p', { className: 'ts-notice ts-notice--info' },
				interpolate(
					sprintf(
						/* translators: %s: number of plugins. */
						_n( '🛡️ %s installed plugin is shielded by early virtual patching. See <a>Threat Intelligence</a> for details, and update it when convenient.', '🛡️ %s installed plugins are shielded by early virtual patching. See <a>Threat Intelligence</a> for details, and update those plugins when convenient.', stats.patch_gap, 'loyal-security' ),
						stats.patch_gap
					),
					{ a: h( 'a', { href: '#/threatintel' } ) }
				)
			),
			h( 'a', { href: '#/wizard', className: 'ts-btn ts-btn--primary' }, __( 'Open Setup Wizard', 'loyal-security' ) )
		),

		h(
			Card,
			{
				title: __( '🛡️ Virtual Patches', 'loyal-security' ),
				actions: h( 'div', { className: 'ts-tabs' },
					patchTabs( suggestions, virtualPatches ).map( ( t ) =>
						h( 'button', {
							key: t.key,
							type: 'button',
							className: 'ts-tab' + ( patchTab === t.key ? ' is-active' : '' ),
							onClick: () => setPatchTab( t.key ),
						}, t.label )
					)
				),
			},
			// A load failure otherwise left every tab spinning forever (renderPatchList shows a
			// Spinner whenever its list is still null) with no message or retry.
			patchError && h( 'div', { className: 'ts-notice ts-notice--danger', style: { marginBottom: '12px', display: 'flex', gap: '10px', alignItems: 'center' } },
				h( 'span', null, '⚠️ ' + patchError ),
				h( Button, { variant: 'ghost', onClick: () => { loadSuggestions(); loadVirtualPatches(); } }, __( 'Retry', 'loyal-security' ) )
			),
			patchTab === 'suggested' && renderPatchList( suggestions, pendingOnly, suggestionItem,
				{ icon: '✅', title: __( 'No suggestions yet', 'loyal-security' ), hint: __( 'The scanner drafts a virtual-patch rule automatically when it finds a vulnerable request handler (not a planted malware file) in an installed plugin.', 'loyal-security' ) } ),
			patchTab === 'active' && renderPatchList( virtualPatches, ( r ) => r.enabled, virtualPatchItem,
				{ icon: '🌿', title: __( 'No active virtual patches', 'loyal-security' ), hint: __( 'Approve a suggestion from the Suggested tab, or re-enable one from Disabled.', 'loyal-security' ) } ),
			patchTab === 'disabled' && renderPatchList( virtualPatches, ( r ) => ! r.enabled, virtualPatchItem,
				{ icon: '✅', title: __( 'Nothing disabled', 'loyal-security' ), hint: __( 'Rules you turn off from the Active tab appear here — re-enable any time.', 'loyal-security' ) } ),
			patchTab === 'dismissed' && renderPatchList( suggestions, dismissedOnly, suggestionItem,
				{ icon: '🌿', title: __( 'Nothing dismissed', 'loyal-security' ), hint: __( 'Suggestions you dismiss from the Suggested tab appear here.', 'loyal-security' ) } )
		),
		consentPromptFor && h( ConsentModal, {
			onResolved: ( accepted ) => {
				const target = consentPromptFor;
				setConsentPromptFor( null );
				if ( accepted ) patchAction( target, 'submit_cloud' );
			},
		} ),

		h(
			'div',
			{ className: 'ts-grid ts-grid--cols' },
			h(
				Card,
				{ title: __( 'Blocks by type (7 days)', 'loyal-security' ) },
				! stats ? ( statsError ? h( LoadError, { message: statsError, onRetry: loadStats } ) : h( Spinner, null ) )
					: ( stats.by_type && stats.by_type.length
						? h( 'ul', { className: 'ts-modlist' }, stats.by_type.map( ( r ) =>
								h( 'li', { key: r.event_type, className: 'ts-modlist__item' },
									h( 'span', { className: 'ts-evt', title: r.event_type }, h( 'span', { className: 'ts-evt__icon', 'aria-hidden': 'true' }, eventTypeMeta( r.event_type ).icon ), h( 'span', null, eventTypeMeta( r.event_type ).label ) ),
									h( Badge, { tone: 'warning' }, r.c )
								) ) )
						: h( EmptyState, { icon: '🌿', title: __( 'No blocks', 'loyal-security' ), hint: __( 'No firewall activity in the last 7 days.', 'loyal-security' ) } ) )
			),
			h(
				Card,
				{ title: __( 'Top offending IPs (7 days)', 'loyal-security' ) },
				! stats ? ( statsError ? h( LoadError, { message: statsError, onRetry: loadStats } ) : h( Spinner, null ) )
					: ( stats.top_ips && stats.top_ips.length
						? h( 'ul', { className: 'ts-modlist' }, stats.top_ips.map( ( r ) =>
								h( 'li', { key: r.ip, className: 'ts-modlist__item' },
									h( 'span', null, r.ip ),
									h( 'span', null,
										h( Badge, { tone: 'danger' }, r.c ),
										' ',
										h( Button, { variant: 'ghost', onClick: () => addBanQuick( r.ip ) }, __( 'Ban', 'loyal-security' ) )
									)
								) ) )
						: h( EmptyState, { icon: '🌿', title: __( 'Nothing here', 'loyal-security' ), hint: __( 'No offenders recorded.', 'loyal-security' ) } ) )
			)
		),

		h(
			Card,
			{ title: __( 'Add IP ban', 'loyal-security' ) },
			h( 'div', { className: 'ts-banform' },
				field( __( 'IP or CIDR', 'loyal-security' ), h( 'input', { id: 'ts-ban-ip', name: 'ban_ip', type: 'text', value: form.ip, placeholder: __( '203.0.113.5 or 203.0.113.0/24', 'loyal-security' ), onChange: ( e ) => setForm( { ...form, ip: e.target.value } ) } ), 'ts-ban-ip' ),
				field( __( 'Reason', 'loyal-security' ), h( 'input', { id: 'ts-ban-reason', name: 'ban_reason', type: 'text', value: form.reason, onChange: ( e ) => setForm( { ...form, reason: e.target.value } ) } ), 'ts-ban-reason' ),
				field( __( 'Type', 'loyal-security' ), h( 'select', { id: 'ts-ban-type', name: 'ban_type', value: form.type, onChange: ( e ) => setForm( { ...form, type: e.target.value } ) },
					h( 'option', { value: 'temporary' }, __( 'Temporary', 'loyal-security' ) ),
					h( 'option', { value: 'permanent' }, __( 'Permanent', 'loyal-security' ) )
				), 'ts-ban-type' ),
				// Basic view: a plain duration picker (this is the field most likely to confuse a
				// non-technical owner — "3600" means nothing without doing the seconds math).
				// Advanced view keeps the raw seconds field power users actually want precise
				// control over.
				form.type === 'temporary' && viewMode !== 'advanced' && field( __( 'Ban duration', 'loyal-security' ), h( 'select', {
					id: 'ts-ban-duration', name: 'ban_duration', value: String( form.ttl ),
					onChange: ( e ) => setForm( { ...form, ttl: Number( e.target.value ) } ),
				},
					h( 'option', { value: '3600' }, __( '1 hour', 'loyal-security' ) ),
					h( 'option', { value: '86400' }, __( '1 day', 'loyal-security' ) ),
					h( 'option', { value: '604800' }, __( '1 week', 'loyal-security' ) )
				), 'ts-ban-duration' ),
				form.type === 'temporary' && viewMode === 'advanced' && field( __( 'TTL (seconds)', 'loyal-security' ), h( 'input', { id: 'ts-ban-ttl', name: 'ban_ttl', type: 'number', value: form.ttl, onChange: ( e ) => setForm( { ...form, ttl: Number( e.target.value ) } ) } ), 'ts-ban-ttl' ),
				h( Button, { variant: 'primary', disabled: busy, onClick: addBan }, busy ? __( 'Adding…', 'loyal-security' ) : __( 'Add ban', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{ title: __( 'Active bans', 'loyal-security' ), actions: bans ? h( Badge, { tone: 'neutral' }, bans.total ) : null },
			! bans ? ( bansError ? h( LoadError, { message: bansError, onRetry: loadBans } ) : h( Spinner, null ) )
				: ( bans.items && bans.items.length
					? h( 'table', { className: 'ts-table' },
							h( 'thead', null, h( 'tr', null,
								h( 'th', null, __( 'IP / CIDR', 'loyal-security' ) ), h( 'th', null, __( 'Reason', 'loyal-security' ) ), h( 'th', null, __( 'Type', 'loyal-security' ) ),
								h( 'th', null, __( 'Source', 'loyal-security' ) ), h( 'th', null, __( 'Expires', 'loyal-security' ) ), h( 'th', null, '' )
							) ),
							h( 'tbody', null, bans.items.map( ( b ) =>
								h( 'tr', { key: b.id },
									h( 'td', null, b.cidr || b.ip ),
									h( 'td', null, b.reason ),
									h( 'td', null, h( Badge, { tone: b.type === 'permanent' ? 'danger' : 'warning' }, b.type === 'permanent' ? __( 'Permanent', 'loyal-security' ) : __( 'Temporary', 'loyal-security' ) ) ),
									h( 'td', null, BAN_SOURCE_LABELS[ b.source ] || b.source ),
									h( 'td', null, b.expires_at || '—' ),
									h( 'td', null, h( Button, { variant: 'ghost', onClick: () => removeBan( b.ip ) }, __( 'Remove', 'loyal-security' ) ) )
								) ) )
					  )
					: h( EmptyState, { icon: '✅', title: __( 'No active bans', 'loyal-security' ), hint: __( 'No IPs are currently blocked.', 'loyal-security' ) } ) ),
				bans && bans.total > BANS_PER_PAGE && h( 'div', { className: 'ts-pager', style: { display: 'flex', gap: '10px', alignItems: 'center', marginTop: '10px' } },
					h( Button, { variant: 'ghost', disabled: bansOffset <= 0, onClick: () => loadBans( Math.max( 0, bansOffset - BANS_PER_PAGE ) ) }, __( '← Prev', 'loyal-security' ) ),
					h( 'span', { className: 'ts-muted' },
						sprintf( /* translators: 1: first item shown, 2: last item shown, 3: total number of items. */ __( '%1$s–%2$s of %3$s', 'loyal-security' ), bansOffset + 1, Math.min( bansOffset + BANS_PER_PAGE, bans.total ), bans.total )
					),
					h( Button, { variant: 'ghost', disabled: bansOffset + BANS_PER_PAGE >= bans.total, onClick: () => loadBans( bansOffset + BANS_PER_PAGE ) }, __( 'Next →', 'loyal-security' ) )
				)
		)
	);

	function addBanQuick( ip ) {
		setForm( { ip, reason: __( 'Repeat offender', 'loyal-security' ), type: 'temporary', ttl: 3600 } );
		store.toast( __( 'IP filled into the ban form below.', 'loyal-security' ), 'info' );
	}

	// One auto-drafted virtual-patch suggestion (see PatchSuggester). Never applied on its
	// own — Approve/Dismiss/Submit are explicit reviews.
	function suggestionItem( f ) {
		let s;
		try {
			s = JSON.parse( f.suggested_patch );
		} catch ( e ) {
			return null;
		}
		if ( ! s || ! s.rule ) return null;

		const rule = s.rule;
		const status = f.patch_status || '';
		const busyKey = ( a ) => 'patch:' + a + ':' + f.id;

		return h( 'li', { key: f.id, className: 'ts-modlist__item ts-patch-suggestion' },
			h( 'div', { className: 'ts-patch-suggestion__box' },
				h( Badge, { tone: 'high' === s.confidence ? 'success' : 'warning' }, 'high' === s.confidence ? __( 'High confidence', 'loyal-security' ) : __( 'Low confidence', 'loyal-security' ) ),
				// Identical rules drafted from several sink lines arrive collapsed into one
				// queue item (see ScannerModule::dedupe_suggestions) — show how many it covers.
				f.duplicate_count > 1 && h( Fragment, null, ' ', h( Badge, { tone: 'neutral' }, sprintf( /* translators: %s: number of findings. */ _n( '×%s finding', '×%s findings', f.duplicate_count, 'loyal-security' ), f.duplicate_count ) ) ),
				' ',
				h( 'span', { className: 'ts-muted', title: f.path }, rule.slug ),
				h( 'div', { style: { margin: '4px 0' } },
					rule.require_auth
						? interpolate(
							/* translators: <cap /> is a capability such as "login"; <route /> is a URL pattern or plugin slug. */
							__( 'Requires <cap /> on <route />', 'loyal-security' ),
							{ cap: h( 'code', null, rule.require_cap || 'login' ), route: h( 'code', null, rule.path_regex || sprintf( /* translators: %s: plugin slug. */ __( '%s (route not resolved — plugin-wide)', 'loyal-security' ), rule.slug ) ) }
						)
						: rule.param
							? interpolate(
								/* translators: <param /> is a request parameter name; <route /> is a URL pattern or plugin slug. */
								__( 'Blocks param <param /> on <route />', 'loyal-security' ),
								{ param: h( 'code', null, rule.param ), route: h( 'code', null, rule.path_regex || sprintf( /* translators: %s: plugin slug. */ __( '%s (route not resolved — plugin-wide)', 'loyal-security' ), rule.slug ) ) }
							)
							: interpolate(
								/* translators: <route /> is a URL pattern or plugin slug. */
								__( 'Blocks requests on <route />', 'loyal-security' ),
								{ route: h( 'code', null, rule.path_regex || sprintf( /* translators: %s: plugin slug. */ __( '%s (route not resolved — plugin-wide)', 'loyal-security' ), rule.slug ) ) }
							)
				),
				h( 'div', { className: 'ts-muted' }, s.reason ),
				h( 'div', { style: { marginTop: '8px' } },
					status === 'rejected' ? h( Badge, { tone: 'neutral' }, __( 'Dismissed', 'loyal-security' ) )
						: status === 'submitted' ? h( Fragment, null,
							h( Badge, { tone: 'success' }, __( 'Applied locally — live now', 'loyal-security' ) ), ' ',
							h( Badge, { tone: 'success' }, __( 'Submitted to cloud', 'loyal-security' ) )
						)
						: status === 'approved' ? h( Fragment, null,
							h( Badge, { tone: 'success' }, __( 'Applied locally — live now', 'loyal-security' ) ),
							' ',
							h( Button, {
								variant: 'default',
								disabled: !! patchBusy,
								// Consent already given (the common way to land in 'approved' rather
								// than 'submitted' is the inline auto-submit-on-approve attempt
								// failing) → retry submit_cloud directly, no need to ask again.
								// Consent not yet given → same consent-prompt flow as before.
								onClick: () => ( consentGiven ? patchAction( f, 'submit_cloud' ) : setConsentPromptFor( f ) ),
								title: consentGiven
								? __( 'Shares this rule with LicenseKit so it can be reviewed and redistributed to other sites running the same plugin.', 'loyal-security' )
								: __( 'Shares this rule with LicenseKit so it can be reviewed and redistributed to other sites running the same plugin. Asks for anonymous data-sharing consent first.', 'loyal-security' ),
							}, patchBusy === busyKey( 'submit_cloud' ) ? __( 'Submitting…', 'loyal-security' ) : ( consentGiven ? __( 'Retry Submit to Cloud', 'loyal-security' ) : __( 'Submit to Cloud', 'loyal-security' ) ) )
						)
						: h( Fragment, null,
							h( Button, { variant: 'primary', disabled: !! patchBusy, onClick: () => patchAction( f, 'approve' ) }, patchBusy === busyKey( 'approve' ) ? __( 'Applying…', 'loyal-security' ) : __( 'Apply locally', 'loyal-security' ) ),
							' ',
							h( Button, { variant: 'ghost', disabled: !! patchBusy, onClick: () => patchAction( f, 'reject' ) }, __( 'Dismiss', 'loyal-security' ) )
						)
				)
			)
		);
	}

	// The originating scan finding for an active rule, if any (hand-added rules have none) —
	// looked up by rule id so the Active tab can also surface cloud-submission state, which
	// lives on the finding (patch_status), not the CustomVirtualPatches rule itself. Suggested/
	// Dismissed only cover the not-yet-decided and rejected states; 'approved'/'submitted' are
	// findings whose rule already moved to Active, so their cloud status belongs here instead.
	function findingForRule( ruleId ) {
		return ( suggestions || [] ).find( ( f ) => {
			try {
				return JSON.parse( f.suggested_patch ).rule.id === ruleId;
			} catch ( e ) {
				return false;
			}
		} );
	}

	// One already-applied virtual patch (approved suggestion or hand-added), with an
	// enable/disable toggle and a permanent-remove action. Disabling keeps the rule around
	// (and out of prepend/waf-config.php + the merged Standard-Mode ruleset) so it can be
	// re-enabled later without having to re-approve the original suggestion.
	function virtualPatchItem( rule ) {
		const where = rule.path_regex
			|| ( rule.slug ? sprintf( /* translators: %s: plugin slug. */ __( '%s (plugin-wide)', 'loyal-security' ), rule.slug ) : __( 'every request', 'loyal-security' ) );
		const scope = rule.require_auth
			? sprintf( /* translators: 1: capability such as "login", 2: URL pattern, or plugin slug followed by "(plugin-wide)". */ __( 'Requires %1$s on %2$s', 'loyal-security' ), rule.require_cap || 'login', where )
			: rule.param
				? sprintf( /* translators: 1: request parameter name, 2: URL pattern, or plugin slug followed by "(plugin-wide)". */ __( 'Blocks param %1$s on %2$s', 'loyal-security' ), rule.param, where )
				: sprintf( /* translators: %s: URL pattern, or plugin slug followed by "(plugin-wide)". */ __( 'Blocks requests on %s', 'loyal-security' ), where );
		const busy = ( a ) => patchBusy === 'vp-' + a + ':' + rule.id;
		const finding = findingForRule( rule.id );
		const cloudStatus = finding ? ( finding.patch_status || 'approved' ) : null;
		// Bundled (shipped with the plugin) and feed (synced from LicenseKit's cloud `patches`
		// dataset) rules have no CustomVirtualPatches record — only 'local' ones (hand-added or
		// an approved scanner suggestion) can be permanently removed; the other two can only be
		// toggled on/off (see FirewallModule::set_virtual_patch_disabled()).
		const origin = rule.origin || 'local';
		const originLabel = { local: __( 'Local', 'loyal-security' ), bundled: __( 'Bundled', 'loyal-security' ), feed: __( 'Cloud feed', 'loyal-security' ) }[ origin ] || origin;

		return h( 'li', { key: rule.id, className: 'ts-modlist__item ts-patch-suggestion' },
			h( 'div', { className: 'ts-patch-suggestion__box' },
				h( Badge, { tone: rule.enabled ? 'success' : 'neutral' }, rule.enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ) ),
				' ',
				h( Badge, { tone: 'neutral' }, originLabel ),
				rule.require_auth && h( Fragment, null, ' ', h( Badge, { tone: 'info' }, __( 'Auth gate', 'loyal-security' ) ) ),
				' ',
				h( 'span', { className: 'ts-muted' }, rule.slug ),
				h( 'div', { style: { margin: '4px 0' } }, scope ),
				rule.desc && h( 'div', { className: 'ts-muted' }, rule.desc ),
				h( 'div', { style: { marginTop: '8px', display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' } },
					h( Toggle, {
						checked: !! rule.enabled,
						disabled: busy( 'toggle' ),
						onChange: ( enabled ) => toggleVirtualPatch( rule, enabled ),
						label: rule.enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ),
					} ),
					'local' === origin
						? h( Button, { variant: 'ghost', disabled: !! patchBusy, onClick: () => deleteVirtualPatch( rule ) }, busy( 'delete' ) ? __( 'Removing…', 'loyal-security' ) : __( 'Remove', 'loyal-security' ) )
						: h( 'span', { className: 'ts-muted', title: 'bundled' === origin ? __( 'Ships with the plugin — can be disabled but not removed.', 'loyal-security' ) : __( 'Synced from the cloud patches feed — can be disabled but not removed.', 'loyal-security' ) }, __( 'Not removable', 'loyal-security' ) ),
					'submitted' === cloudStatus && h( Badge, { tone: 'success' }, __( 'Submitted to cloud', 'loyal-security' ) ),
					'approved' === cloudStatus && h( Fragment, null,
						h( Badge, { tone: 'neutral' }, __( 'Not submitted to cloud', 'loyal-security' ) ),
						h( Button, {
							variant: 'default',
							disabled: !! patchBusy,
							onClick: () => ( consentGiven ? patchAction( finding, 'submit_cloud' ) : setConsentPromptFor( finding ) ),
							title: consentGiven
								? __( 'Shares this rule with LicenseKit so it can be reviewed and redistributed to other sites running the same plugin.', 'loyal-security' )
								: __( 'Shares this rule with LicenseKit so it can be reviewed and redistributed to other sites running the same plugin. Asks for anonymous data-sharing consent first.', 'loyal-security' ),
						}, patchBusy === 'patch:submit_cloud:' + finding.id ? __( 'Submitting…', 'loyal-security' ) : ( consentGiven ? __( 'Retry Submit to Cloud', 'loyal-security' ) : __( 'Submit to Cloud', 'loyal-security' ) ) )
					)
				)
			)
		);
	}
}

/** A suggestion still awaiting a review action (approve/reject/submit_cloud). */
function pendingOnly( f ) {
	return ! f.patch_status;
}

/** A suggestion the admin explicitly declined — never became a virtual patch at all. */
function dismissedOnly( f ) {
	return f.patch_status === 'rejected';
}

/**
 * Suggested / Active / Disabled / Dismissed are kept as four separate tabs rather than
 * merging Disabled into Dismissed: they're different data (Disabled rules already live in
 * CustomVirtualPatches and re-enable with one click; Dismissed suggestions never became a
 * rule and there's no "un-reject" path back), so collapsing them would hide that distinction.
 */
function patchTabs( suggestions, virtualPatches ) {
	const count = ( list, pred ) => ( list ? list.filter( pred ).length : null );
	const label = ( name, n ) => name + ( null === n ? '' : ` (${ n })` );
	return [
		{ key: 'suggested', label: label( __( 'Suggested', 'loyal-security' ), count( suggestions, pendingOnly ) ) },
		{ key: 'active', label: label( __( 'Active', 'loyal-security' ), count( virtualPatches, ( r ) => r.enabled ) ) },
		{ key: 'disabled', label: label( __( 'Disabled', 'loyal-security' ), count( virtualPatches, ( r ) => ! r.enabled ) ) },
		{ key: 'dismissed', label: label( __( 'Dismissed', 'loyal-security' ), count( suggestions, dismissedOnly ) ) },
	];
}

/** Shared loading/empty/list rendering for each Virtual Patches tab. */
function renderPatchList( items, predicate, renderItem, empty ) {
	if ( ! items ) {
		return h( Spinner, null );
	}
	const filtered = items.filter( predicate );
	if ( filtered.length === 0 ) {
		return h( EmptyState, empty );
	}
	return h( 'ul', { className: 'ts-modlist' }, filtered.map( ( item ) => renderItem( item ) ) );
}

function field( label, control, id ) {
	return h( 'div', { className: 'ts-field' }, h( 'label', { htmlFor: id }, label ), control );
}

function settingRow( label, hint, checked, onChange ) {
	return h(
		'div',
		{ className: 'ts-row' },
		h(
			'div',
			{ className: 'ts-row__label' },
			h( 'span', { className: 'ts-row__name' }, h( 'strong', null, label ) ),
			h( 'span', { className: 'ts-hint' }, hint )
		),
		h( 'div', { className: 'ts-row__control' }, h( Toggle, { checked, onChange } ) )
	);
}

/**
 * Compact, inline requests/window editor for one bot rule's row in the Bot Rules table — saves
 * on blur, same as NumberRow, but two fields side by side since table cells are tight on space.
 * Shows a reset-to-default (↺) button only when this signature currently has a real override
 * (rule.rate_limit_custom), so the common case (everyone shares the default tier) stays clean.
 */
function BotRateCell( { rule, onSaved } ) {
	const store = useStore();
	const [ requests, setRequests ] = useState( String( rule.rate_limit_requests ) );
	const [ windowSec, setWindowSec ] = useState( String( rule.rate_limit_window ) );
	const [ busy, setBusy ] = useState( false );

	useEffect( () => {
		setRequests( String( rule.rate_limit_requests ) );
		setWindowSec( String( rule.rate_limit_window ) );
	}, [ rule.rate_limit_requests, rule.rate_limit_window ] );

	const save = async () => {
		const req = Math.max( 1, parseInt( requests, 10 ) || 0 );
		const win = Math.max( 1, parseInt( windowSec, 10 ) || 0 );
		setRequests( String( req ) );
		setWindowSec( String( win ) );
		if ( req === rule.rate_limit_requests && win === rule.rate_limit_window ) {
			return; // No actual change — skip the round trip.
		}
		setBusy( true );
		try {
			await api.post( '/firewall/bot-rules/rate-limit', { signature: rule.signature, requests: req, window: win } );
			store.toast( sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Rate limit updated for %s.', 'loyal-security' ), rule.signature ), 'success' );
			onSaved();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const resetToDefault = async () => {
		setBusy( true );
		try {
			await api.post( '/firewall/bot-rules/rate-limit', { signature: rule.signature, clear: true } );
			store.toast( sprintf( /* translators: %s: bot signature (user-agent text). */ __( 'Rate limit for %s reset to the shared default.', 'loyal-security' ), rule.signature ), 'success' );
			onSaved();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	return h( 'div', { style: { display: 'flex', gap: '4px', alignItems: 'center' } },
		h( 'input', {
			id: 'ts-bot-rate-req-' + rule.id, name: 'bot_rate_requests_' + rule.id,
			type: 'number', min: '1', value: requests, disabled: busy,
			onChange: ( e ) => setRequests( e.target.value ), onBlur: save,
			style: { width: '60px' },
		} ),
		h( 'span', { className: 'ts-muted', style: { fontSize: '11px' } }, '/' ),
		h( 'input', {
			id: 'ts-bot-rate-win-' + rule.id, name: 'bot_rate_window_' + rule.id,
			type: 'number', min: '1', value: windowSec, disabled: busy,
			onChange: ( e ) => setWindowSec( e.target.value ), onBlur: save,
			style: { width: '50px' },
		} ),
		h( 'span', { className: 'ts-muted', style: { fontSize: '11px' } }, _x( 's', 'abbreviation for seconds', 'loyal-security' ) ),
		rule.rate_limit_custom && h( Button, {
			variant: 'ghost', disabled: busy, onClick: resetToDefault,
			title: __( 'Reset to the shared default tier', 'loyal-security' ),
		}, '↺' )
	);
}

/**
 * A settingRow-style row for a numeric field, saved on blur rather than per-keystroke. `id`
 * follows the `module.key` convention (e.g. "firewall.bruteforce_max") so the Settings page's
 * deep-link/highlight mechanism can also target this same field when it's reached from there.
 */
function NumberRow( { id, label, hint, value, suffix, onCommit } ) {
	const [ local, setLocal ] = useState( String( value ) );
	useEffect( () => { setLocal( String( value ) ); }, [ value ] );

	const commit = () => {
		const n = Math.max( 1, parseInt( local, 10 ) || 1 );
		setLocal( String( n ) );
		if ( n !== value ) onCommit( n );
	};

	return h(
		'div',
		{ className: 'ts-row' },
		h(
			'div',
			{ className: 'ts-row__label' },
			h( 'label', { htmlFor: id }, h( 'span', { className: 'ts-row__name' }, h( 'strong', null, label ) ) ),
			h( 'span', { className: 'ts-hint' }, hint )
		),
		h( 'div', { className: 'ts-row__control', style: { display: 'flex', gap: '6px', alignItems: 'center' } },
			h( 'input', {
				id,
				name: id,
				type: 'number',
				min: '1',
				value: local,
				onChange: ( e ) => setLocal( e.target.value ),
				onBlur: commit,
				onKeyDown: ( e ) => { if ( 'Enter' === e.key ) e.target.blur(); },
				style: { width: '90px' },
			} ),
			suffix && h( 'span', { className: 'ts-muted' }, suffix )
		)
	);
}
