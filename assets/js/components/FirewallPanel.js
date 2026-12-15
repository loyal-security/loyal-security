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
import { BotRulesPanel } from './BotRulesPanel.js';
import { BansPanel } from './BansPanel.js';
import { DdosPanel } from './DdosPanel.js';
import { CampaignsCard } from './CampaignsCard.js';
import { BotTiles } from './BotTiles.js';
import { RangeSuggestions } from './RangeSuggestions.js';
import { __, _n, sprintf, interpolate } from '../i18n.js';

export function FirewallPanel() {
	const store = useStore();
	const viewMode = store ? store.state.viewMode : 'advanced';
	const [ stats, setStats ] = useState( null );
	const [ statsError, setStatsError ] = useState( null );
	// The Active bans card (BansPanel) loads its own pages; this key makes it load again after a ban is added.
	const [ bansReload, setBansReload ] = useState( 0 );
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
	// "Open full settings" from a tile's popup: open the Bot Management popup and scroll to the card, or (for the range
	// suggestions, which sit on this screen) scroll to it. The card takes focus so the next Tab starts there.
	const openFullSettings = ( section ) => {
		if ( ! section ) return;
		if ( section.inModal ) setBotModalOpen( true );
		setTimeout( () => {
			const el = document.getElementById( section.id );
			if ( el ) {
				el.scrollIntoView( { block: 'start' } );
				el.focus( { preventScroll: true } );
			}
		}, section.inModal ? 150 : 0 );
	};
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

	const loadStats = () => api.get( '/firewall/stats' ).then( ( d ) => { setStats( d ); setStatsError( null ); } )
		.catch( ( e ) => setStatsError( e.message || __( 'Failed to load firewall stats.', 'loyal-security' ) ) );
	const loadBans = () => setBansReload( ( n ) => n + 1 );
	// On failure, set the list to [] (not left null) so renderPatchList shows the empty state
	// under the error banner instead of an eternal spinner.
	const loadSuggestions = () => api.get( '/firewall/patch-suggestions' ).then( ( d ) => { setSuggestions( d.items || [] ); setPatchError( null ); } ).catch( ( e ) => { setSuggestions( [] ); setPatchError( e.message || __( 'Failed to load virtual patches.', 'loyal-security' ) ); } );
	const loadVirtualPatches = () => api.get( '/firewall/virtual-patches' ).then( ( d ) => { setVirtualPatches( d.items || [] ); setPatchError( null ); } ).catch( ( e ) => { setVirtualPatches( [] ); setPatchError( e.message || __( 'Failed to load virtual patches.', 'loyal-security' ) ); } );
	const loadBotRules = () => api.get( '/firewall/bot-rules' ).then( ( d ) => { setBotRules( d.items || [] ); setBotRulesError( null ); } ).catch( ( e ) => { setBotRules( [] ); setBotRulesError( e.message || __( 'Failed to load bot rules.', 'loyal-security' ) ); } );
	const loadDdosAdvice = () => api.get( '/firewall/ddos-advice' ).then( setDdosAdvice ).catch( () => {} );


	useEffect( () => {
		// The reads are paced (api.js), so what the card needs first goes first; the competitor-plugin
		// check only decides whether an optional import banner shows, so it waits for the rest.
		const first = [
			loadStats(),
			loadBotRules(),
			loadDdosAdvice(),
			api.get( '/settings' ).then( ( d ) => d.firewall && setSettings( d.firewall ) ).catch( () => {} ),
			loadSuggestions(),
			loadVirtualPatches(),
		];
		Promise.allSettled( first ).then( () => {
			api.get( '/firewall/import/detect' ).then( ( d ) => setImportSources( d.sources || {} ) ).catch( () => setImportSources( {} ) );
		} );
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

	// Save part of the firewall settings (merged into the saved ones) for the DDoS card and its popup (DdosPanel).
	// Resolves true when saved; on failure the old values come back and the error is shown.
	const saveFirewallSettings = async ( patch ) => {
		const prev = settings;
		const next = { ...settings, ...patch };
		setSettings( next );
		try {
			const saved = await api.post( '/settings/firewall', next );
			setSettings( saved );
			return true;
		} catch ( e ) {
			setSettings( prev );
			store.toast( e.message, 'error' );
			return false;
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
						h( 'td', null,
							r.whitelisted || 0,
							r.skipped > 0 && h( 'span', { className: 'ts-hint', title: r.skipped_note || undefined }, ' ' + sprintf( /* translators: %s: number of allowed entries that were not imported. */ __( '(%s skipped)', 'loyal-security' ), r.skipped ) )
						)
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
			h( 'div', { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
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
					: h( 'strong', { style: { color: 'var(--ts-bad-text)' } }, __( '⚠️ Firewall is disabled. Your site is not protected by the Loyal Security firewall.', 'loyal-security' ) )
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
						__( 'The firewall’s request inspection, rate limits and DDoS burst shield record what they detect instead of blocking. This includes the bot signatures you block yourself, in Standard and Optimized Mode alike. Addresses already on the ban list stay blocked. With Pro, Sentinel queues what it would block for your approval, and a country blocked after repeated failed sign-ins is only recorded. A bot rule or ban you have pushed to Cloudflare is enforced by Cloudflare and still blocks. Sign-in lockouts and honeypot bans still apply. Use this for a few days to confirm no false positives before enabling full protection.', 'loyal-security' ),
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

		// A simple card (switch, one status line, Apply recommended) with the rest in a popup (DdosPanel, KAN-150).
		h( DdosPanel, { settings, advice: ddosAdvice, saveSettings: saveFirewallSettings, reloadAdvice: loadDdosAdvice } ),

		h(
			Card,
			{
				title: __( '🤖 Bot Management', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', onClick: () => setBotModalOpen( true ) }, __( 'Manage bot rules', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Trusted crawlers, blocked signatures, the verified-bot rate tier, faceted-search abuse protection and filter campaigns. Select a tile for a summary.', 'loyal-security' )
			),
			h( BotTiles, { rules: botRules, settings, stats, onOpenFull: openFullSettings } ),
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
			size: 'xl',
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
			{ id: 'ts-bot-sec-verified', title: __( '🤖 Verified Bots', 'loyal-security' ) },
			settings === null
				? h( Spinner, null )
				: h(
					Fragment,
					null,
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'A request claiming to be Googlebot, a Meta crawler, or another known crawler is verified when its address is inside the IP ranges that operator publishes (instant, no DNS lookup) or when its reverse DNS, forward-confirmed, belongs to the operator. DNS checks never run live in the request path: they run in the background, and a claim stays an ordinary visitor until confirmed. The User-Agent alone is never trusted. A verified bot gets the more generous rate tier below instead of the everyday visitor limit. AI crawlers (GPTBot, ClaudeBot, PerplexityBot, CCBot, Amazonbot and similar) are verified in the same way but keep the everyday limit, unless you give one its own rate in the list below.', 'loyal-security' )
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

		// The add-a-rule form and the list of every rule (KAN-151/152/153) live in their own component.
		h( BotRulesPanel, { rules: botRules, setRules: setBotRules, error: botRulesError, reload: loadBotRules } ),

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
			{ id: 'ts-bot-sec-faceted', title: __( '🧩 Faceted-Search Abuse Protection', 'loyal-security' ) },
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
					),
					h( 'h4', { style: { margin: '18px 0 4px' } }, __( 'Filter cap', 'loyal-security' ) ),
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'Refuses a page view that asks for more filters at once than the number below, whatever address it comes from — so it still works against a bot that spreads a filter walk over thousands of addresses. The visitor sees a short page linking back to the page without filters.', 'loyal-security' )
					),
					settingRow(
						__( 'Enable the filter cap', 'loyal-security' ),
						__( 'Signed-in users, cart and checkout actions, AJAX and the REST API are never capped.', 'loyal-security' ),
						settings.filter_cap_enabled !== false,
						( v ) => toggleSetting( 'filter_cap_enabled', v )
					),
					settings.filter_cap_enabled !== false && h( NumberRow, {
						id: 'firewall.filter_cap_max',
						label: __( 'Most filters per page view', 'loyal-security' ),
						hint: __( 'Each value counts: ?filter_color=red,blue&filter_size=m is 3 filters. Between 4 and 500.', 'loyal-security' ),
						value: settings.filter_cap_max ?? 24,
						suffix: __( 'filters', 'loyal-security' ),
						onCommit: ( v ) => toggleSetting( 'filter_cap_max', v ),
					} ),
					filterUsageNote( stats && stats.filter_usage, settings.filter_cap_max ?? 24, ( v ) => toggleSetting( 'filter_cap_max', v ) ),
					h( 'h4', { style: { margin: '18px 0 4px' } }, __( 'Protect real customers', 'loyal-security' ) ),
					h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
						__( 'A busy address (an office, a mobile network, a shop’s own customers) can trip the burst shield without being an attack. When a signed-in visit, an order or a verified crawler is seen behind the address, the burst shield slows it down for a while instead of banning it. A burst far beyond the limit is still banned.', 'loyal-security' )
					),
					settingRow(
						__( 'Slow down instead of banning when real customers are behind an address', 'loyal-security' ),
						__( 'Only the burst shield is affected. Nothing is remembered about a visitor except a short-lived, hashed note that an address had a signed-in visit or an order.', 'loyal-security' ),
						settings.response_scaling_enabled !== false,
						( v ) => toggleSetting( 'response_scaling_enabled', v )
					),
					settings.response_scaling_enabled !== false && h( Fragment, null,
						h( NumberRow, {
							id: 'firewall.throttle_requests',
							label: __( 'Requests a minute while slowed down', 'loyal-security' ),
							hint: __( 'The rate an address gets while it is slowed down. Between 5 and 240.', 'loyal-security' ),
							value: settings.throttle_requests ?? 30,
							suffix: __( 'requests', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'throttle_requests', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.throttle_minutes',
							label: __( 'How long it lasts', 'loyal-security' ),
							hint: __( 'Between 1 and 240 minutes.', 'loyal-security' ),
							value: settings.throttle_minutes ?? 15,
							suffix: __( 'minutes', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'throttle_minutes', v ),
						} ),
						h( NumberRow, {
							id: 'firewall.ddos_hard_multiplier',
							label: __( 'Ban anyway above this many times the burst limit', 'loyal-security' ),
							hint: __( 'A flood this far past the burst limit is banned whoever is behind it. Between 2 and 10.', 'loyal-security' ),
							value: settings.ddos_hard_multiplier ?? 3,
							suffix: __( 'times', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'ddos_hard_multiplier', v ),
						} ),
						h( SelectRow, {
							id: 'firewall.challenge_mode',
							label: __( 'Browser check for a busy address', 'loyal-security' ),
							hint: __( 'When the burst shield trips for an address that real visitors may be behind, but it is not clear enough to slow it down, the next page view can ask the browser to prove itself for a second instead of banning the address. “Count only” changes nothing: it records what the check would have done, so you can see its effect first.', 'loyal-security' ),
							value: settings.challenge_mode || 'shadow',
							options: [
								[ 'off', __( 'Off', 'loyal-security' ) ],
								[ 'shadow', __( 'Count only', 'loyal-security' ) ],
								[ 'on', __( 'On', 'loyal-security' ) ],
							],
							onCommit: ( v ) => toggleSetting( 'challenge_mode', v ),
						} ),
						settings.challenge_mode !== 'off' && h( NumberRow, {
							id: 'firewall.impact_medium',
							label: __( 'Score from which an address is asked the browser check', 'loyal-security' ),
							hint: __( 'Between 10 and 90, and below the score from which an address is slowed down (50). Below this an address is banned for a burst as before; from here up to that score it is asked the check.', 'loyal-security' ),
							value: settings.impact_medium ?? 35,
							suffix: __( 'points', 'loyal-security' ),
							onCommit: ( v ) => toggleSetting( 'impact_medium', v ),
						} ),
						settings.challenge_mode !== 'off' && stats && stats.challenge && h( 'p', { className: 'ts-hint', style: { margin: '4px 0 0' } },
							( stats.challenge.asked > 0 || stats.challenge.would > 0 )
								? sprintf(
									/* translators: 1: how many times the browser check was asked in 7 days, 2: how many times it would have been asked (count-only mode). */
									__( 'Last 7 days: asked %1$d times, would have been asked %2$d times (count-only mode).', 'loyal-security' ),
									stats.challenge.asked,
									stats.challenge.would
								)
								: __( 'Last 7 days: no burst came from an address like that.', 'loyal-security' )
						)
					)
				)
		)
		,
		settings !== null && h( CampaignsCard, {
			watchEnabled: settings.campaign_watch_enabled !== false,
			onToggleWatch: ( v ) => toggleSetting( 'campaign_watch_enabled', v ),
		} )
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
		// The Pro rule builder: your own block, login or rate-limit rules. Its rules land in the
		// Virtual Patches list above.
		h( ProGate, {
			feature: 'firewall.rule_builder',
			title: __( 'Firewall rule builder', 'loyal-security' ),
			bullets: [
				__( 'Block a kind of request, require a login for a path, or rate-limit a form or endpoint, without writing regular expressions.', 'loyal-security' ),
				__( 'Start from a request you saw in your logs, or from a ready-made rule such as limiting login attempts.', 'loyal-security' ),
				__( 'Every rule is tested against everyday requests before it is saved.', 'loyal-security' ),
			],
			proProps: { onSaved: loadVirtualPatches },
		} ),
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

		// Ranges a filter-walking bot keeps coming from (a suggestion; nothing is banned until the person confirms).
		stats && h( RangeSuggestions, { data: stats, store, onBanned: loadBans } ),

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

		// The bans this site made itself, with the feed's bans behind a button (BansPanel, KAN-155/156).
		h( BansPanel, { reloadKey: bansReload } )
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
		const rate = rule.rate && ! rule.require_auth ? rule.rate : null;
		const scope = rule.require_auth
			? sprintf( /* translators: 1: capability such as "login", 2: URL pattern, or plugin slug followed by "(plugin-wide)". */ __( 'Requires %1$s on %2$s', 'loyal-security' ), rule.require_cap || 'login', where )
			: rate
				? sprintf( /* translators: 1: number of requests, 2: a length of time, e.g. "1 minute", 3: URL pattern, or plugin slug followed by "(plugin-wide)". */ __( 'Allows %1$s requests per %2$s from one address on %3$s, then answers “Too many requests”', 'loyal-security' ), Number( rate.limit ) || 0, rateWindow( rate.window ), where )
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
				rate && h( Fragment, null, ' ', h( Badge, { tone: 'info' }, __( 'Rate limit', 'loyal-security' ) ) ),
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

/** "1 minute", "10 minutes", "1 hour": a rate-limit rule's window in words. */
function rateWindow( seconds ) {
	const s = Math.max( 1, Number( seconds ) || 60 );
	if ( 0 === s % 3600 ) {
		return sprintf( /* translators: %d: number of hours. */ _n( '%d hour', '%d hours', s / 3600, 'loyal-security' ), s / 3600 );
	}
	if ( 0 === s % 60 ) {
		return sprintf( /* translators: %d: number of minutes. */ _n( '%d minute', '%d minutes', s / 60, 'loyal-security' ), s / 60 );
	}
	return sprintf( /* translators: %d: number of seconds. */ _n( '%d second', '%d seconds', s, 'loyal-security' ), s );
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

/**
 * What this site's visitors really asked for in filters (last 14 days), and a suggested cap once
 * there is enough history (KAN-206). Advice only: nothing changes until the owner applies it.
 */
function filterUsageNote( usage, cap, apply ) {
	if ( ! usage ) {
		return null;
	}
	if ( ! usage.total ) {
		return h( 'p', { className: 'ts-hint' }, __( 'No filtered page views recorded yet. Once visitors use your filters, this shows how many they really ask for.', 'loyal-security' ) );
	}
	const top = ( n ) => ( n > usage.top ? sprintf( /* translators: %s: a number of filters. */ __( 'more than %s', 'loyal-security' ), usage.top ) : String( n ) );
	return h( 'div', { className: 'ts-hint', style: { marginTop: 8 } },
		h( 'p', { style: { margin: '0 0 4px' } },
			sprintf(
				/* translators: 1: number of filtered page views, 2: days, 3: filters 99% stayed within, 4: filters 99.9% stayed within, 5: the largest. */
				__( 'Last %2$s days: %1$s filtered page views. 99%% asked for %3$s filters or fewer, 99.9%% for %4$s or fewer; the largest asked for %5$s.', 'loyal-security' ),
				usage.total, usage.days, top( usage.p99 ), top( usage.p999 ), top( usage.max )
			)
		),
		usage.over_cap > 0 && h( 'p', { style: { margin: '0 0 4px' } },
			sprintf( /* translators: %s: number of page views. */ _n( '%s page view asked for more than the current cap.', '%s page views asked for more than the current cap.', Number( usage.over_cap ), 'loyal-security' ), usage.over_cap )
		),
		usage.suggested
			? h( 'p', { style: { margin: 0 } },
				sprintf( /* translators: %s: suggested number of filters. */ __( 'Suggested cap for this site: %s.', 'loyal-security' ), usage.suggested ),
				' ',
				Number( usage.suggested ) !== Number( cap ) && h( Button, { variant: 'secondary', onClick: () => apply( usage.suggested ) }, __( 'Use the suggestion', 'loyal-security' ) )
			)
			: h( 'p', { style: { margin: 0 } }, __( 'A suggested cap appears after 200 filtered page views.', 'loyal-security' ) )
	);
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
 * A row with a drop-down: the value is applied as soon as it is chosen.
 */
function SelectRow( { id, label, hint, value, options, onCommit } ) {
	return h(
		'div',
		{ className: 'ts-row' },
		h(
			'div',
			{ className: 'ts-row__label' },
			h( 'label', { htmlFor: id }, h( 'span', { className: 'ts-row__name' }, h( 'strong', null, label ) ) ),
			h( 'span', { className: 'ts-hint' }, hint )
		),
		h( 'div', { className: 'ts-row__control' },
			h( 'select', { id, name: id, value, style: { minWidth: '140px' }, onChange: ( e ) => onCommit( e.target.value ) },
				options.map( ( o ) => h( 'option', { key: o[ 0 ], value: o[ 0 ] }, o[ 1 ] ) )
			)
		)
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
