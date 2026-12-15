/**
 * Dashboard panel — fetches the aggregated security status and renders the score, module
 * health, headline counters, recommendations, and recent critical activity.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Spinner, Badge, Button, EmptyState, ScrollPanel } from './ui.js';
import { ActivityItem } from './ActivityItem.js';
import { useStore } from '../store.js';
import { useIsPro } from './ProGate.js';
import { DomainAliasSuggestion } from './DomainAliasSuggestion.js';
import { __, sprintf, interpolate } from '../i18n.js';
import { tileHref, tileAriaLabel } from '../dashboard-tiles.js';

export function Dashboard() {
	const store = useStore();
	const [ status, setStatus ]   = useState( null );
	const [ error, setError ]     = useState( null );
	const [ loading, setLoading ] = useState( true );
	const [ tiTier, setTiTier ]   = useState( null );
	// Server-verified tier (not the stale window hint) so the upgrade prompts disappear/appear
	// with the real license state within a session. Must be called unconditionally, before the
	// loading/error early returns below, so hook order never changes between renders.
	const isPro = useIsPro();

	const load = async () => {
		setLoading( true );
		try {
			const data = await api.get( '/status' );
			setStatus( data );
			setError( null );
		} catch ( e ) {
			setError( e.message );
		} finally {
			setLoading( false );
		}
	};

	useEffect( () => {
		load();
		api.get( '/threatintel/status' )
			.then( ( d ) => setTiTier( d.tier || 'free' ) )
			.catch( () => {} );
	}, [] );

	if ( loading && ! status ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ), h( 'span', null, __( 'Loading security status…', 'loyal-security' ) ) );
	}

	if ( error ) {
		return h(
			Card,
			{ title: __( 'Unable to load status', 'loyal-security' ) },
			h( 'p', { className: 'ts-error' }, error ),
			h( Button, { onClick: load, variant: 'primary' }, __( 'Retry', 'loyal-security' ) )
		);
	}

	const s = status || {};
	const counters = s.counters || {};
	const gradeTone = s.score >= 80 ? 'success' : s.score >= 65 ? 'warning' : 'danger';
	const tier = isPro ? 'pro' : 'free';
	const upgradeUrl = ( window.LoyalSecurity && window.LoyalSecurity.upgrade_url ) || '';

	return h(
		Fragment,
		null,

		/* ---- Plan banner ------------------------------------------------- */
		h( 'div', { className: 'ts-plan-banner ts-plan-banner--' + tier },
			h( 'div', { className: 'ts-plan-banner__left' },
				h( 'span', { className: 'ts-plan-badge' }, isPro ? __( '⭐ Pro', 'loyal-security' ) : __( '🆓 Free Plan', 'loyal-security' ) ),
				isPro
					? h( 'span', { className: 'ts-plan-banner__text' }, __( 'Loyal Security Pro is active. Thank you for your support!', 'loyal-security' ) )
					: h( 'span', { className: 'ts-plan-banner__text' }, __( 'Everything that protects this site is included. The separate Loyal Security Pro plugin adds automation, hourly threat-intelligence updates and agency tools.', 'loyal-security' ) )
			),
			! isPro && h( 'a', { href: upgradeUrl, className: 'ts-plan-banner__cta' }, __( 'About Pro →', 'loyal-security' ) )
		),

		/* ---- A domain that real visitors arrive under, offered as a domain alias ---- */
		h( DomainAliasSuggestion, { store } ),

		/* ---- Pro teaser --------------------------------------------------- */
		! isPro && h(
			Card,
			{
				title: __( 'What Pro adds', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', onClick: () => { window.location.hash = '#/upgrade'; } }, __( 'See Pro', 'loyal-security' ) ),
			},
			h( 'ul', { className: 'ts-reclist' },
				h( 'li', { className: 'ts-reclist__item' }, interpolate( __( '<strong>Under Attack Mode</strong> - one-click emergency lockdown when you are actively being targeted', 'loyal-security' ), { strong: h( 'strong' ) } ) ),
				h( 'li', { className: 'ts-reclist__item' }, interpolate( __( '<strong>Sentinel AI</strong> - correlates attack signals into one verdict instead of a hundred raw log lines', 'loyal-security' ), { strong: h( 'strong' ) } ) ),
				h( 'li', { className: 'ts-reclist__item' }, interpolate( __( '<strong>Daily scans & auto-quarantine</strong> - infected files isolated the moment they are found, not on your next login', 'loyal-security' ), { strong: h( 'strong' ) } ) ),
				h( 'li', { className: 'ts-reclist__item' }, interpolate( __( '<strong>Agency tooling</strong> - white-label branding, staff roles, and a hub dashboard for managing client sites', 'loyal-security' ), { strong: h( 'strong' ) } ) )
			)
		),

		/* ---- Setup Wizard quick-switch -------------------------------------
		 * Re-running the wizard used to mean either hunting for a hidden sidebar link (hidden
		 * entirely on Pro) or reinstalling the plugin. These jump straight to the Level step for
		 * a given site type — one click fewer than the full wizard for anyone just switching
		 * presets, not doing first-run setup. */
		h(
			Card,
			{
				title: __( '🚀 Setup Wizard', 'loyal-security' ),
				actions: h( Button, { variant: 'ghost', onClick: () => { window.location.hash = '#/onboarding'; } }, __( 'Open full wizard →', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0 } },
				__( 'Switch presets any time — this only changes what gets pre-checked next, nothing is applied until you confirm.', 'loyal-security' )
			),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, { variant: 'default', onClick: () => { window.location.hash = '#/onboarding?type=blog'; } }, __( 'Blog / content site', 'loyal-security' ) ),
				h( Button, { variant: 'default', onClick: () => { window.location.hash = '#/onboarding?type=store'; } }, __( 'Store / eCommerce', 'loyal-security' ) ),
				h( Button, { variant: 'default', onClick: () => { window.location.hash = '#/onboarding?type=agency'; } }, __( 'Agency-managed site', 'loyal-security' ) )
			)
		),

		h(
			'div',
			{ className: 'ts-grid ts-grid--top' },
			// Score hero.
			h(
				'div',
				{ className: 'ts-score ts-score--' + gradeTone },
				h( 'div', { className: 'ts-score__num' }, s.score ?? '—' ),
				h( 'div', { className: 'ts-score__meta' },
					h( 'div', { className: 'ts-score__grade' }, sprintf( /* translators: %s: letter grade of the security score, A to F. */ __( 'Grade %s', 'loyal-security' ), s.grade || '?' ) ),
					h( 'div', { className: 'ts-score__sub' }, __( 'Security score', 'loyal-security' ) ),
					null != s.score_trend && h( 'div', {
						className: 'ts-score__trend' + ( s.score_trend > 0 ? ' is-up' : s.score_trend < 0 ? ' is-down' : ' is-flat' ),
						title: __( 'Compared to 7 days ago', 'loyal-security' ),
					}, s.score_trend > 0 ? ( '▲ +' + s.score_trend ) : ( s.score_trend < 0 ? ( '▼ ' + s.score_trend ) : __( '– steady', 'loyal-security' ) ) )
				)
			),
			// Counter tiles.
			h(
				'div',
				{ className: 'ts-tiles' },
				// Each counter is a link to the screen that lists what it counts (dashboard-tiles.js).
				tile( '', counters.waf_blocks_24h ?? 0, __( 'WAF blocks (24h)', 'loyal-security' ), 'waf_blocks_24h' ),
				tile( '', counters.active_bans ?? 0, __( 'Active bans', 'loyal-security' ), 'active_bans' ),
				tile( '', counters.open_findings ?? 0, __( 'Open findings', 'loyal-security' ), 'open_findings' ),
				tile( '', counters.quarantined ?? 0, __( 'Quarantined', 'loyal-security' ), 'quarantined' ),
				tile( '', counters.failed_logins_24h ?? 0, __( 'Failed logins (24h)', 'loyal-security' ), 'failed_logins_24h' ),
				// Only surfaced when at least one installed plugin is in a patch gap, so the row
				// stays quiet otherwise. Clickable through to Threat Intelligence for detail.
				( counters.patch_gap ?? 0 ) > 0 && tile( '🛡️', counters.patch_gap, __( 'Patch-gap shielded', 'loyal-security' ), 'threatintel' )
			)
		),
		h(
			'div',
			{ className: 'ts-grid ts-grid--cols' },
			h(
				Card,
				{ title: __( 'Recommendations', 'loyal-security' ) },
				( s.recommendations && s.recommendations.length )
					? h( 'ul', { className: 'ts-reclist' }, s.recommendations.map( ( r, i ) => {
							// Recommendations may be plain strings (legacy) or { text, action, route, highlight }.
							const text = typeof r === 'string' ? r : r.text;
							const route = ( r && typeof r === 'object' ) ? r.route : '';
							const action = ( r && typeof r === 'object' ) ? r.action : '';
							const highlight = ( r && typeof r === 'object' ) ? r.highlight : '';
							return h( 'li', { key: i, className: 'ts-reclist__item', style: { display: 'flex', alignItems: 'center', gap: '8px', justifyContent: 'space-between' } },
								h( 'span', null, text ),
								route && h( Button, { variant: 'primary', onClick: () => {
									window.location.hash = '#/' + route + ( highlight ? '?highlight=' + encodeURIComponent( highlight ) : '' );
								} }, action || __( 'Fix', 'loyal-security' ) )
							);
						} ) )
					: h( EmptyState, { icon: '✅', title: __( 'All clear', 'loyal-security' ), hint: __( 'No outstanding recommendations.', 'loyal-security' ) } )
			),
			h(
				Card,
				{ title: __( 'Module health', 'loyal-security' ) },
				h(
					ScrollPanel,
					null,
					h(
						'ul',
						{ className: 'ts-modlist' },
						( s.modules || [] ).map( ( m ) =>
							h(
								'li',
								{ key: m.id, className: 'ts-modlist__item' },
								h( 'span', null, m.title ),
								h( Badge, { tone: m.enabled ? 'success' : 'neutral' }, m.enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Off', 'loyal-security' ) )
							)
						)
					)
				)
			)
		),
		tiTier === 'free' && h(
			Card,
			{
				title: __( '🌐 Hourly threat-intelligence updates', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', onClick: () => { window.location.hash = '#/threatintel'; } }, __( 'Learn more', 'loyal-security' ) ),
			},
			h( 'p', { style: { margin: 0 } },
				interpolate(
					__( 'This site receives firewall, malware and vulnerability updates twice a day. A <strong>Pro</strong> subscription to the feed service delivers them every hour.', 'loyal-security' ),
					{ strong: h( 'strong' ) }
				)
			)
		),
		h(
			'div',
			{ className: 'ts-grid ts-grid--cols' },
			h(
				Card,
				{ title: __( 'Recent critical activity', 'loyal-security' ), actions: h( 'a', { href: '#/logs', className: 'ts-card__link' }, __( 'View all →', 'loyal-security' ) ) },
				( s.recent_events && s.recent_events.length )
					? h(
							ScrollPanel,
							null,
							h(
								'ul',
								{ className: 'ts-feed' },
								s.recent_events.map( ( ev ) => h( ActivityItem, { key: ev.id, event: ev } ) )
							)
					  )
					: h( EmptyState, { icon: '🌿', title: __( 'All quiet', 'loyal-security' ), hint: __( 'No attacks or critical events recorded yet — that’s a good sign.', 'loyal-security' ) } )
			),
			h( LoginTimeline, null )
		)
	);
}

function tile( icon, value, label, route ) {
	const inner = [
		h( 'div', { className: 'ts-tile__icon' }, icon ),
		h( 'div', { className: 'ts-tile__value' }, value ),
		h( 'div', { className: 'ts-tile__label' }, label ),
	];
	if ( route ) {
		// A real link (hash route): Enter works, it can be opened in a new tab, and the name reads the number with the label.
		return h(
			'a',
			{
				className: 'ts-tile ts-tile--link',
				href: tileHref( route ),
				title: __( 'View details', 'loyal-security' ),
				'aria-label': tileAriaLabel( value, label ),
			},
			...inner
		);
	}
	return h( 'div', { className: 'ts-tile' }, ...inner );
}

/**
 * Compact feed of the most recent login outcomes (successes, failures, blocks).
 * Reads from the dedicated /logs/login-activity endpoint so the dashboard surfaces
 * who has been getting into (or trying to get into) the site at a glance.
 */
function LoginTimeline() {
	const [ items, setItems ]     = useState( null );
	const [ error, setError ]     = useState( null );

	useEffect( () => {
		let alive = true;
		api.get( '/logs/login-activity' )
			.then( ( d ) => { if ( alive ) setItems( ( d && d.items ) || [] ); } )
			.catch( ( e ) => { if ( alive ) setError( e.message ); } );
		return () => { alive = false; };
	}, [] );

	let body;
	if ( error ) {
		body = h( 'p', { className: 'ts-error' }, error );
	} else if ( items === null ) {
		body = h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	} else if ( ! items.length ) {
		body = h( EmptyState, { icon: '🔐', title: __( 'No login activity', 'loyal-security' ), hint: __( 'No recent sign-in attempts recorded yet.', 'loyal-security' ) } );
	} else {
		body = h( ScrollPanel, null, h( 'ul', { className: 'ts-feed' },
			items.slice( 0, 10 ).map( ( ev, i ) => {
				const ok = ev.type === 'auth.login.success';
				return h( 'li', { key: i, className: 'ts-login-row', style: { display: 'flex', alignItems: 'center', gap: '8px' } },
					h( 'span', {
						className: 'ts-login-dot',
						title: ok ? __( 'Successful login', 'loyal-security' ) : __( 'Failed / blocked', 'loyal-security' ),
						role: 'img',
						// Not color-only: give assistive tech (and color-blind users, via the
						// title tooltip) an explicit label for the success/failure state.
						'aria-label': ok ? __( 'Successful login', 'loyal-security' ) : __( 'Failed or blocked login', 'loyal-security' ),
						style: {
							flex: '0 0 auto',
							width: '9px',
							height: '9px',
							borderRadius: '50%',
							background: ok ? '#46b450' : '#d63638',
						},
					} ),
					h( 'span', { style: { fontWeight: '600' } }, ev.username || '—' ),
					h( 'span', { className: 'ts-muted', style: { fontSize: '12px' } }, ev.ip || '—' ),
					h( 'span', { className: 'ts-muted', style: { marginLeft: 'auto', fontSize: '12px' } }, timeAgo( ev.created_at ) )
				);
			} )
		) );
	}

	return h( Card, { title: __( 'Recent Login Activity', 'loyal-security' ), className: 'ts-login-timeline' }, body );
}

/** Render an ISO/SQL timestamp as a compact relative "time ago" string. */
function timeAgo( ts ) {
	if ( ! ts ) return '—';
	// Stored as UTC ("Y-m-d H:i:s"); without the Z the browser read it as local time and the
	// list was off by the viewer's UTC offset ("3h ago" for a sign-in a minute old).
	const then = new Date( ( ( s ) => ( /T[\d:.]+$/.test( s ) ? s + 'Z' : s ) )( ( '' + ts ).replace( ' ', 'T' ) ) ).getTime();
	if ( isNaN( then ) ) return ts;
	const secs = Math.max( 0, Math.floor( ( Date.now() - then ) / 1000 ) );
	if ( secs < 60 ) return sprintf( /* translators: %s: number of seconds (compact form). */ __( '%ss ago', 'loyal-security' ), secs );
	const mins = Math.floor( secs / 60 );
	if ( mins < 60 ) return sprintf( /* translators: %s: number of minutes (compact form). */ __( '%sm ago', 'loyal-security' ), mins );
	const hrs = Math.floor( mins / 60 );
	if ( hrs < 24 ) return sprintf( /* translators: %s: number of hours (compact form). */ __( '%sh ago', 'loyal-security' ), hrs );
	const days = Math.floor( hrs / 24 );
	return sprintf( /* translators: %s: number of days (compact form). */ __( '%sd ago', 'loyal-security' ), days );
}
