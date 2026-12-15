/**
 * OnboardingWizard — a full-panel, Wordfence-style activation plan shown at `#/onboarding`.
 *
 * Site-type (what the site IS: blog/store/agency) and protection level (Basic/Good/Advanced —
 * how much to turn on) are two independent questions, not one combined choice: a store owner
 * needs payment-page integrity monitoring regardless of how thorough they want everything else,
 * and someone who wants Advanced protection on a simple blog shouldn't have to pretend it's an
 * agency site to get it. Each RECOMMENDED item is tagged with the minimum level it turns on at,
 * so the same site-type list serves all three levels by filtering.
 *
 * After both choices, the user picks how they want to apply them: "Quick setup" (today's flat
 * pre-checked list, one click) or "Guide me" (one item at a time with a short explanation and an
 * Enable/Skip choice) — both end up calling the same applySettings() with whatever's checked.
 *
 * The wizard is informational + best-effort: it tries to push the chosen settings to a batch
 * endpoint; a failed save is reported and the wizard stays where it is. Completion is recorded in localStorage
 * (`loyalsec_onboarding_done`) so the OnboardingBanner stops nagging.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge } from './ui.js';
import { useStore } from '../store.js';
import { __, _n, sprintf, interpolate } from '../i18n.js';

const LEVELS = [ 'basic', 'good', 'advanced' ];
const LEVEL_RANK = { basic: 0, good: 1, advanced: 2 };

/**
 * Recommended settings per site type, each tagged with the minimum protection level it turns
 * on at. `itemsFor(type, level)` filters this down to what a given site-type + level
 * combination should have pre-checked. The "advanced" items lean on this session's newest
 * Firewall capabilities (escalating lockout, verified-bot rate tier, faceted-search abuse
 * protection) — genuinely new protection, not just deeper settings-page trivia.
 */
const RECOMMENDED = {
	blog: [
		{ id: 'firewall', level: 'basic', label: __( 'Enable WAF firewall', 'loyal-security' ),
			why: __( 'Blocks common attack patterns (SQL injection, XSS, known exploit signatures) before they reach your site.', 'loyal-security' ),
			path: { firewall: { enabled: true } } },
		{ id: 'login', level: 'basic', label: __( 'Enable login protection', 'loyal-security' ),
			why: __( 'Slows down and locks out repeated failed login attempts — the single most common attack every WordPress site sees.', 'loyal-security' ),
			path: { auth: { login_protection: true } } },
		{ id: 'alerts', level: 'basic', label: __( 'Email alerts for critical events', 'loyal-security' ),
			why: __( 'So you find out about a real problem from an email, not from a customer or Google noticing first.', 'loyal-security' ),
			path: { notifications: { enabled: true } } },
		{ id: 'integrity', level: 'good', label: __( 'Enable integrity monitoring', 'loyal-security' ),
			why: __( 'Detects when a core, plugin, or theme file changes unexpectedly — usually the first sign of a compromise.', 'loyal-security' ),
			path: { integrity: { enabled: true } } },
		{ id: 'escalation', level: 'advanced', label: __( 'Escalating login lockouts', 'loyal-security' ),
			why: __( 'A repeat attacker gets a longer lockout each time instead of the same short one — most sites never need to think about this again once it’s on.', 'loyal-security' ),
			path: { firewall: { bruteforce_escalation_enabled: true } } },
		{ id: 'bot_verify', level: 'advanced', label: __( 'Verified-bot rate tier', 'loyal-security' ),
			why: __( 'Confirms Googlebot/Bingbot are really who they claim (reverse-DNS, not just the User-Agent string) and gives real ones more headroom instead of throttling your own SEO crawls.', 'loyal-security' ),
			path: { firewall: { bot_verify_enabled: true } } },
	],
	store: [
		{ id: 'firewall', level: 'basic', label: __( 'Enable WAF firewall', 'loyal-security' ),
			why: __( 'Blocks common attack patterns before they reach your storefront or checkout.', 'loyal-security' ),
			path: { firewall: { enabled: true } } },
		{ id: 'login', level: 'basic', label: __( 'Enable login protection', 'loyal-security' ),
			why: __( 'Protects admin and customer accounts from repeated login-guessing attempts.', 'loyal-security' ),
			path: { auth: { login_protection: true } } },
		{ id: 'integrity', level: 'basic', label: __( 'Enable integrity monitoring', 'loyal-security' ),
			why: __( 'Payment-page tampering (a skimmer script quietly added to checkout) is exactly what this catches — worth having on from day one for a store.', 'loyal-security' ),
			path: { integrity: { enabled: true } } },
		{ id: 'alerts', level: 'good', label: __( 'Email alerts for critical events', 'loyal-security' ),
			why: __( 'So a payment-page change or a blocked attack reaches your inbox immediately, not whenever you next check the dashboard.', 'loyal-security' ),
			path: { notifications: { enabled: true } } },
		{ id: 'backup', level: 'good', label: __( 'Enable daily backups', 'loyal-security' ),
			why: __( 'Orders and inventory change constantly — a weekly backup can lose a full week of sales data if something goes wrong.', 'loyal-security' ),
			path: { backup: { enabled: true, schedule: 'daily' } } },
		{ id: 'query_cardinality', level: 'advanced', label: __( 'Faceted-search abuse protection', 'loyal-security' ),
			why: __( 'Stops a bot from hammering every filter/size/color combination on your product pages — a very common load problem on WooCommerce-style catalogs, invisible to a plain rate limit.', 'loyal-security' ),
			path: { firewall: { query_cardinality_enabled: true } } },
		{ id: 'escalation', level: 'advanced', label: __( 'Escalating login lockouts', 'loyal-security' ),
			why: __( 'A repeat attacker on your admin or customer accounts gets a longer lockout each time.', 'loyal-security' ),
			path: { firewall: { bruteforce_escalation_enabled: true } } },
	],
	agency: [
		{ id: 'firewall', level: 'basic', label: __( 'Enable WAF firewall', 'loyal-security' ),
			why: __( 'Blocks common attack patterns before they reach any site you manage.', 'loyal-security' ),
			path: { firewall: { enabled: true } } },
		{ id: 'login', level: 'basic', label: __( 'Enable login protection', 'loyal-security' ),
			why: __( 'Protects every admin account on this site from repeated login-guessing attempts.', 'loyal-security' ),
			path: { auth: { login_protection: true } } },
		{ id: 'integrity', level: 'basic', label: __( 'Enable integrity monitoring', 'loyal-security' ),
			why: __( 'Catches unexpected core/plugin/theme changes — the thing you don’t want to explain to a client after the fact.', 'loyal-security' ),
			path: { integrity: { enabled: true } } },
		{ id: 'alerts', level: 'good', label: __( 'Email alerts for critical events', 'loyal-security' ),
			why: __( 'So you hear about a problem before the client does.', 'loyal-security' ),
			path: { notifications: { enabled: true } } },
		{ id: 'backup', level: 'good', label: __( 'Enable backup (weekly)', 'loyal-security' ),
			why: __( 'A baseline safety net across every site you manage — tune the schedule per client later.', 'loyal-security' ),
			path: { backup: { enabled: true, schedule: 'weekly' } } },
		{ id: 'hardening', level: 'good', label: __( 'Enable hardening checklist', 'loyal-security' ),
			why: __( 'A one-page rundown of server/WordPress hardening items, useful when you’re reviewing a new client site.', 'loyal-security' ),
			path: { hardening: { enabled: true } } },
		{ id: 'csp', level: 'advanced', label: __( 'Enable CSP (report-only mode)', 'loyal-security' ),
			why: __( 'Starts collecting Content-Security-Policy violation reports without blocking anything yet — the safe way to build a real policy over time.', 'loyal-security' ),
			path: { csp: { enabled: true, mode: 'report-only' } } },
		{ id: 'query_cardinality', level: 'advanced', label: __( 'Faceted-search abuse protection', 'loyal-security' ),
			why: __( 'Stops a bot from enumerating every filter combination on a client’s shop or directory pages.', 'loyal-security' ),
			path: { firewall: { query_cardinality_enabled: true } } },
		{ id: 'bot_verify', level: 'advanced', label: __( 'Verified-bot rate tier', 'loyal-security' ),
			why: __( 'Confirmed search-engine crawlers get more headroom instead of being throttled like everyone else.', 'loyal-security' ),
			path: { firewall: { bot_verify_enabled: true } } },
		{ id: 'escalation', level: 'advanced', label: __( 'Escalating login lockouts', 'loyal-security' ),
			why: __( 'Repeat attackers across any site you manage get progressively longer lockouts.', 'loyal-security' ),
			path: { firewall: { bruteforce_escalation_enabled: true } } },
	],
};

const SITE_TYPE_LABEL = { blog: __( 'Blog/content site', 'loyal-security' ), store: __( 'Store/eCommerce', 'loyal-security' ), agency: __( 'Agency-managed site', 'loyal-security' ) };
const LEVEL_LABEL = { basic: __( 'Basic', 'loyal-security' ), good: __( 'Good', 'loyal-security' ), advanced: __( 'Advanced', 'loyal-security' ) };

// Dashboard density follows the protection LEVEL, not the site type — an agency operator who
// picks Basic still gets the simpler view; anyone who picks Advanced gets the fuller one.
// Either can still switch it themselves from the sidebar at any time.
const VIEW_FOR_LEVEL = { basic: 'basic', good: 'basic', advanced: 'advanced' };

/** Items for a site type at-or-below the given level. */
function itemsFor( siteType, level ) {
	const items = RECOMMENDED[ siteType ] || [];
	const rank  = LEVEL_RANK[ level ] ?? 0;
	return items.filter( ( r ) => ( LEVEL_RANK[ r.level ] ?? 0 ) <= rank );
}

function PlanCard( { name, tone, badge, bullets, cta, onClick, highlight } ) {
	return h(
		'div',
		{ className: 'ts-plan-card' + ( highlight ? ' ts-plan-card--featured' : '' ) },
		h(
			'div',
			{ className: 'ts-plan-card__head' },
			h( 'h3', { className: 'ts-plan-card__name' }, name ),
			badge && h( Badge, { tone }, badge )
		),
		h(
			'ul',
			{ className: 'ts-plan-card__list' },
			bullets.map( ( b, i ) => h( 'li', { key: i }, b ) )
		),
		h(
			'button',
			{ type: 'button', className: 'ts-plan-card__cta', onClick },
			cta
		)
	);
}

/**
 * Read `?type=blog|store|agency` off the current hash (e.g. `#/onboarding?type=store`) — lets
 * the Dashboard's quick-switch shortcuts jump straight past the site-type step instead of
 * forcing a full re-run through screen 1 every time an admin just wants to change presets.
 * Mirrors the `paramFromHash` convention already used by LogTable.js and SettingsForm.js.
 */
function siteTypeFromHash() {
	try {
		const hash = window.location.hash || '';
		const query = hash.split( '?' )[ 1 ] || '';
		const type = new URLSearchParams( query ).get( 'type' ) || '';
		return RECOMMENDED[ type ] ? type : '';
	} catch ( _ ) {
		return '';
	}
}

function deepMerge( target, src ) {
	const out = { ...target };
	Object.keys( src ).forEach( ( k ) => {
		out[ k ] = src[ k ] && typeof src[ k ] === 'object' && ! Array.isArray( src[ k ] )
			? deepMerge( out[ k ] || {}, src[ k ] )
			: src[ k ];
	} );
	return out;
}

export function OnboardingWizard() {
	const store = useStore();
	// A deep-linked `?type=` (from the Dashboard's quick-switch card) skips straight to the
	// level step with that site type already chosen, instead of forcing screen 1 again.
	const hashType = siteTypeFromHash();
	const [ screen, setScreen ] = useState( hashType ? 'level' : 'site-type' ); // site-type -> level -> mode-choice -> checklist | guided -> success
	const [ siteType, setSiteType ] = useState( hashType || null );
	const [ level, setLevel ] = useState( null );
	const [ checked, setChecked ] = useState( {} ); // id -> bool
	const [ guidedIndex, setGuidedIndex ] = useState( 0 );
	const [ busy, setBusy ] = useState( false );
	// Real proof for the closing screen — fetched once, only once the wizard actually reaches
	// "success", never blocking the flow if it fails (falls back to the generic copy below).
	const [ proofStats, setProofStats ] = useState( null );

	useEffect( () => {
		if ( 'success' !== screen || null !== proofStats ) {
			return;
		}
		api.get( '/firewall/stats' ).then( ( d ) => setProofStats( d || {} ) ).catch( () => setProofStats( {} ) );
	}, [ screen ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const upgradeUrl = ( window.LoyalSecurity && window.LoyalSecurity.upgrade_url ) || '';

	const chooseSiteType = ( type ) => {
		setSiteType( type );
		setScreen( 'level' );
	};

	const chooseLevel = ( lvl ) => {
		setLevel( lvl );
		const next = {};
		itemsFor( siteType, lvl ).forEach( ( r ) => { next[ r.id ] = true; } );
		setChecked( next );
		if ( store && store.setViewMode ) {
			store.setViewMode( VIEW_FOR_LEVEL[ lvl ] || 'advanced' );
		}
		setScreen( 'mode-choice' );
	};

	const toggle = ( id ) => setChecked( ( c ) => ( { ...c, [ id ]: ! c[ id ] } ) );

	const applySettings = async ( checkedOverride ) => {
		const effectiveChecked = checkedOverride || checked;
		const items = itemsFor( siteType, level ).filter( ( r ) => effectiveChecked[ r.id ] );
		let settings = {};
		items.forEach( ( r ) => { settings = deepMerge( settings, r.path ); } );

		setBusy( true );
		try {
			await api.post( '/settings/batch', { settings } );
		} catch ( e ) {
			// A save that failed (the server refused it, or did not answer) is reported as that: no "applied" message,
			// the setup is not marked complete, and the wizard stays on this screen so the choices can be tried again.
			store.toast(
				/* translators: %s: the reason the server gave. */
				sprintf( __( 'The settings were not saved: %s', 'loyal-security' ), e && e.message ? e.message : __( 'unknown error', 'loyal-security' ) ),
				'error'
			);
			setBusy( false );
			return;
		}
		store.toast( __( 'Settings applied.', 'loyal-security' ), 'success' );
		// Reaching the end of onboarding IS "initial setup done" — shares the same loyalsec_setup_complete flag the
		// technical Setup Wizard's own "Mark complete" step sets, so the "Finish setup" admin notice stops nagging
		// either way. Never worth blocking the success screen on.
		api.post( '/wizard/complete' ).catch( () => {} );
		setBusy( false );
		setScreen( 'success' );
	};

	const goHash = ( hash ) => { window.location.hash = hash; };

	const dismissForever = () => {
		try { window.localStorage.setItem( 'loyalsec_onboarding_done', '1' ); } catch ( e ) {}
		goHash( '#/dashboard' );
	};

	/* ------------------------------ Site type -------------------------------- */
	if ( 'site-type' === screen ) {
		return h(
			Card,
			{ title: __( 'Welcome — what kind of site is this?', 'loyal-security' ) },
			h( 'p', { className: 'ts-muted', style: { marginTop: 0 } },
				__( 'Next you\'ll pick how much protection to turn on. You can change any setting later, and switch the dashboard between Basic and Advanced any time from the sidebar — nothing here is permanent.', 'loyal-security' )
			),
			h(
				'div',
				{ className: 'ts-plan-grid' },
				h( PlanCard, {
					name: __( 'Blog / content site', 'loyal-security' ),
					tone: 'neutral',
					badge: __( 'Free', 'loyal-security' ),
					bullets: [
						__( 'WAF firewall protection', 'loyal-security' ),
						__( 'Malware scanner', 'loyal-security' ),
						__( 'File integrity monitoring', 'loyal-security' ),
						__( 'Login protection & 2FA', 'loyal-security' ),
						__( 'Audit logging', 'loyal-security' ),
						__( 'Email alerts', 'loyal-security' ),
					],
					cta: __( 'Set up for a blog →', 'loyal-security' ),
					onClick: () => chooseSiteType( 'blog' ),
				} ),
				h( PlanCard, {
					name: __( 'Store / eCommerce', 'loyal-security' ),
					tone: 'success',
					badge: __( 'Free · Recommended', 'loyal-security' ),
					highlight: true,
					bullets: [
						__( 'Everything in Blog', 'loyal-security' ),
						__( 'Daily backups', 'loyal-security' ),
						__( 'Payment-page tamper detection', 'loyal-security' ),
						__( 'Email alerts for critical events', 'loyal-security' ),
					],
					cta: __( 'Set up for a store →', 'loyal-security' ),
					onClick: () => chooseSiteType( 'store' ),
				} ),
				h( PlanCard, {
					name: __( 'Agency-managed site', 'loyal-security' ),
					tone: 'info',
					badge: __( 'Free', 'loyal-security' ),
					bullets: [
						__( 'Everything in Store', 'loyal-security' ),
						__( 'Hardening checklist', 'loyal-security' ),
						__( 'CSP Manager', 'loyal-security' ),
						__( 'Advanced dashboard view by default', 'loyal-security' ),
					],
					cta: __( 'Set up for agency management →', 'loyal-security' ),
					onClick: () => chooseSiteType( 'agency' ),
				} )
			),
			upgradeUrl && h( 'p', { className: 'ts-muted', style: { marginTop: '16px', textAlign: 'center' } },
				interpolate(
					__( 'Managing many client sites? The separate Loyal Security Pro plugin adds agency tools. <a>About Pro →</a>', 'loyal-security' ),
					{ a: h( 'a', { href: upgradeUrl } ) }
				)
			)
		);
	}

	/* -------------------------------- Level ----------------------------------- */
	if ( 'level' === screen ) {
		const levelCard = ( lvl, name, tone, bullets, cta ) => h( PlanCard, {
			name, tone, bullets, cta,
			onClick: () => chooseLevel( lvl ),
		} );
		const levelLabels = ( lvl ) => ( RECOMMENDED[ siteType ] || [] ).filter( ( r ) => r.level === lvl ).map( ( r ) => r.label );
		return h(
			Card,
			{
				title: sprintf( /* translators: %s: site type, e.g. Blog/content site. */ __( 'How much protection? · %s', 'loyal-security' ), SITE_TYPE_LABEL[ siteType ] || '' ),
				actions: h( Button, { variant: 'ghost', onClick: () => setScreen( 'site-type' ) }, __( '← Back', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0 } },
				__( 'Each level includes everything in the one before it. You can raise or lower this any time — it only decides what\'s pre-checked next.', 'loyal-security' )
			),
			h(
				'div',
				{ className: 'ts-plan-grid' },
				// The bullets are this site type's own steps for each level, so a card never
				// promises a step the guided flow doesn't have.
				levelCard( 'basic', __( 'Basic', 'loyal-security' ), 'neutral',
					[ ...levelLabels( 'basic' ), __( 'The essentials, nothing else', 'loyal-security' ) ],
					__( 'Set up Basic →', 'loyal-security' ) ),
				levelCard( 'good', __( 'Good', 'loyal-security' ), 'success',
					[ __( 'Everything in Basic', 'loyal-security' ), ...levelLabels( 'good' ), __( 'Recommended for most sites', 'loyal-security' ) ],
					__( 'Set up Good →', 'loyal-security' ) ),
				levelCard( 'advanced', __( 'Advanced', 'loyal-security' ), 'info',
					[ __( 'Everything in Good', 'loyal-security' ), ...levelLabels( 'advanced' ) ],
					__( 'Set up Advanced →', 'loyal-security' ) )
			)
		);
	}

	/* ----------------------------- Mode choice --------------------------------- */
	if ( 'mode-choice' === screen ) {
		const count = itemsFor( siteType, level ).length;
		return h(
			Card,
			{
				title: __( 'How would you like to set this up?', 'loyal-security' ),
				actions: h( Button, { variant: 'ghost', onClick: () => setScreen( 'level' ) }, __( '← Back', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0 } },
				sprintf(
					/* translators: 1: number of settings, 2: site type (e.g. Blog/content site), 3: protection level (Basic, Good or Advanced). */
					_n( '%1$s setting recommended for %2$s · %3$s.', '%1$s settings recommended for %2$s · %3$s.', count, 'loyal-security' ),
					count, SITE_TYPE_LABEL[ siteType ], LEVEL_LABEL[ level ]
				)
			),
			h(
				'div',
				{ className: 'ts-plan-grid' },
				h( PlanCard, {
					name: __( 'Quick setup', 'loyal-security' ),
					tone: 'success',
					badge: __( 'Fastest', 'loyal-security' ),
					bullets: [ __( 'Everything pre-checked', 'loyal-security' ), __( 'Uncheck anything you want to skip', 'loyal-security' ), __( 'One click to apply', 'loyal-security' ) ],
					cta: __( 'Quick setup →', 'loyal-security' ),
					onClick: () => setScreen( 'checklist' ),
				} ),
				h( PlanCard, {
					name: __( 'Guide me', 'loyal-security' ),
					tone: 'info',
					badge: __( 'One at a time', 'loyal-security' ),
					bullets: [ __( 'A short explanation for each item', 'loyal-security' ), __( 'Enable or skip as you go', 'loyal-security' ), sprintf( /* translators: %s: number of screens. */ _n( '%s quick screen', '%s quick screens', count, 'loyal-security' ), count ) ],
					cta: __( 'Guide me →', 'loyal-security' ),
					onClick: () => { setGuidedIndex( 0 ); setScreen( 'guided' ); },
				} )
			)
		);
	}

	/* ------------------------------- Checklist ---------------------------------- */
	if ( 'checklist' === screen ) {
		const items = itemsFor( siteType, level );
		return h(
			Card,
			{
				title: sprintf( /* translators: 1: site type, e.g. Blog/content site, 2: protection level (Basic, Good or Advanced). */ __( 'Enable recommended settings · %1$s · %2$s', 'loyal-security' ), SITE_TYPE_LABEL[ siteType ] || '', LEVEL_LABEL[ level ] || '' ),
				actions: h( Button, { variant: 'ghost', onClick: () => setScreen( 'mode-choice' ) }, __( '← Back', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0 } },
				__( 'These are pre-selected for you. Uncheck anything you would rather configure later.', 'loyal-security' )
			),
			h(
				'div',
				{ className: 'ts-onboard-checklist' },
				items.map( ( r ) =>
					h(
						'label',
						{ key: r.id, className: 'ts-onboard-check', htmlFor: 'ts-onboard-check-' + r.id },
						h( 'input', {
							id: 'ts-onboard-check-' + r.id,
							name: 'onboard_check_' + r.id,
							type: 'checkbox',
							checked: !! checked[ r.id ],
							onChange: () => toggle( r.id ),
						} ),
						h( 'span', null, r.label )
					)
				)
			),
			h(
				'div',
				{ className: 'ts-actions-row', style: { marginTop: '16px' } },
				h( Button, { variant: 'primary', disabled: busy, onClick: applySettings },
					busy ? __( 'Applying…', 'loyal-security' ) : __( 'Apply selected settings', 'loyal-security' )
				)
			)
		);
	}

	/* --------------------------------- Guided ------------------------------------ */
	if ( 'guided' === screen ) {
		const items = itemsFor( siteType, level );
		const item  = items[ guidedIndex ];

		// Shouldn't normally happen (every site type has basic-level items), but never render a
		// blank card — and never call setState during render (that's the actual anti-pattern to
		// avoid here, not just the empty state itself).
		if ( ! item ) {
			return h(
				Card,
				{ title: __( 'Nothing left to guide through', 'loyal-security' ) },
				h( Button, { variant: 'primary', onClick: () => setScreen( 'checklist' ) }, __( 'Use the checklist instead →', 'loyal-security' ) )
			);
		}

		const isLast = guidedIndex === items.length - 1;
		const advance = ( enable ) => {
			const next = { ...checked, [ item.id ]: enable };
			setChecked( next );
			if ( isLast ) {
				// Pass the just-computed map explicitly — setChecked() above won't have been
				// applied yet by the time this runs (state updates aren't synchronous), so
				// applySettings() reading component state here would still see the PREVIOUS
				// checked map and silently drop this last item's choice.
				applySettings( next );
			} else {
				setGuidedIndex( guidedIndex + 1 );
			}
		};

		return h(
			Card,
			{
				title: item.label,
				actions: h( Button, { variant: 'ghost', onClick: () => setScreen( 'mode-choice' ) }, __( '← Back', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0, fontSize: '12px' } },
				sprintf( /* translators: 1: current step number, 2: number of steps, 3: site type, 4: protection level. */ __( '%1$s of %2$s · %3$s · %4$s', 'loyal-security' ), guidedIndex + 1, items.length, SITE_TYPE_LABEL[ siteType ], LEVEL_LABEL[ level ] )
			),
			h( 'p', { style: { fontSize: '15px', lineHeight: '1.5' } }, item.why ),
			h(
				'div',
				{ className: 'ts-actions-row', style: { marginTop: '20px', justifyContent: 'flex-start', gap: '10px' } },
				h( Button, { variant: 'primary', disabled: busy, onClick: () => advance( true ) },
					busy ? __( 'Applying…', 'loyal-security' ) : ( isLast ? __( 'Enable & finish →', 'loyal-security' ) : __( 'Enable & continue →', 'loyal-security' ) ) ),
				h( Button, { variant: 'default', disabled: busy, onClick: () => advance( false ) },
					isLast ? __( 'Skip & finish', 'loyal-security' ) : __( 'Skip', 'loyal-security' ) )
			)
		);
	}

	/* --------------------------------- Success ------------------------------------ */
	const enabled = itemsFor( siteType, level ).filter( ( r ) => checked[ r.id ] );
	const totalBlocks7d = proofStats && Array.isArray( proofStats.by_type )
		? proofStats.by_type.reduce( ( sum, r ) => sum + ( Number( r.c ) || 0 ), 0 )
		: null;
	return h(
		Card,
		{ title: __( 'You\'re protected!', 'loyal-security' ) },
		h(
			'div',
			{ className: 'ts-onboard-success' },
			h( 'div', { className: 'ts-onboard-success__icon' }, '🛡️' ),
			h( 'h2', null, __( 'Your site is now protected', 'loyal-security' ) ),
			h( 'p', { className: 'ts-muted' },
				enabled.length
					? sprintf( /* translators: 1: site type, e.g. Blog/content site, 2: protection level (Basic, Good or Advanced). */ __( '%1$s · %2$s protection is active. Here\'s what was enabled:', 'loyal-security' ), SITE_TYPE_LABEL[ siteType ] || '', LEVEL_LABEL[ level ] || '' )
					: __( 'You skipped every step, so your settings stay exactly as they were.', 'loyal-security' )
			),
			null !== totalBlocks7d && h( 'p', { className: 'ts-onboard-proof' },
				totalBlocks7d > 0
					? interpolate(
						sprintf(
							/* translators: %s: number of blocked requests. */
							_n( '🔥 Your firewall has already blocked <strong>%s</strong> malicious request in the last 7 days.', '🔥 Your firewall has already blocked <strong>%s</strong> malicious requests in the last 7 days.', totalBlocks7d, 'loyal-security' ),
							totalBlocks7d
						),
						{ strong: h( 'strong' ) }
					)
					: __( '🔥 Your firewall is active and watching every request — no attacks recorded yet, which is normal right after a fresh install.', 'loyal-security' )
			),
			h(
				'ul',
				{ className: 'ts-onboard-summary' },
				enabled.length
					? enabled.map( ( r ) => h( 'li', { key: r.id }, '✓ ', r.label ) )
					: h( 'li', null, __( 'No settings were changed — adjust them any time from Settings.', 'loyal-security' ) )
			),
			// This wizard covers WHICH settings to turn on; it doesn't touch the server
			// environment. Two things there are worth two minutes: whitelisting your own IP (so
			// a firewall rule can never lock you out) and Optimized Mode (runs the firewall
			// before WordPress loads — faster, and it self-tests with automatic rollback). Both
			// live in the technical Setup Wizard, not duplicated here.
			h( 'p', { className: 'ts-muted', style: { textAlign: 'center' } },
				interpolate(
					__( 'Two more things worth doing: <a>whitelist your IP and deploy Optimized Mode →</a>', 'loyal-security' ),
					{ a: h( 'a', { href: '#/wizard' } ) }
				)
			),
			h(
				'div',
				{ className: 'ts-actions-row', style: { justifyContent: 'center', marginTop: '20px' } },
				h( Button, { variant: 'primary', onClick: () => goHash( '#/dashboard' ) }, __( 'Go to Dashboard →', 'loyal-security' ) ),
				h( Button, { variant: 'default', onClick: () => goHash( '#/firewall' ) }, __( 'View Firewall →', 'loyal-security' ) )
			),
			h(
				'button',
				{ type: 'button', className: 'ts-onboard-dismiss', onClick: dismissForever },
				__( 'Don\'t show this again', 'loyal-security' )
			)
		)
	);
}
