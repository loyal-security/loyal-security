/**
 * Live Traffic.
 *
 * Two-tab panel:
 *   1. Security Events — WAF/auth events only. Polls /logs/live every 5s, capped at 50 rows.
 *   2. All Traffic     — every HTTP request (not just blocked ones), from the Live Traffic
 *                        buffer (its size and whether it records at all are settings —
 *                        Settings → Live Traffic). The newest requests are shown live.
 *
 * Shared features on both tabs: color-coded rows, expandable row detail, block-IP, pause/resume.
 */
import { h, useState, useEffect, useRef, useCallback, Fragment } from '../el.js';
import { api, everyWhileVisible } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, confirmAction } from './ui.js';
import { useStore } from '../store.js';
import { severityLabel, eventTypeMeta, isKnownEventType, attackCategoryLabel, requestUrlText } from '../events.js';
import { __, sprintf } from '../i18n.js';

const POLL_MS  = 5000;
const MAX_ROWS = 50;
const MAX_ROWS_ALL = 100;

/* ─── helpers ──────────────────────────────────────────────────────────── */

export function trafficTone( severity ) {
	const s = Number( severity ) || 0;
	if ( s >= 40 ) return 'danger';
	if ( s >= 30 ) return 'warning';
	return 'info';
}

/** 'waf.block' → 'WAF › Block' */
/** Translated name of a client type from UserAgentParser (human, crawler, bot, scanner, unknown). */
function uaLabel( type ) {
	switch ( type ) {
		case 'human': return __( 'Human', 'loyal-security' );
		case 'crawler': return __( 'Crawler', 'loyal-security' );
		case 'bot': return __( 'Bot', 'loyal-security' );
		case 'scanner': return __( 'Scanner', 'loyal-security' );
		case 'unknown': case '': case undefined: case null: return __( 'Unknown', 'loyal-security' );
		default: return type;
	}
}

/** Browser/client family from UserAgentParser; only the catch-all "Other" is a translatable word (the rest are product names). */
function uaFamilyLabel( family ) {
	return 'Other' === family ? __( 'Other', 'loyal-security' ) : family;
}

export function formatEventType( type ) {
	if ( ! type ) return '—';
	// Known types have a translated name; anything else (e.g. a Pro-only type) keeps the
	// "Waf › Block" form built from the type itself.
	if ( isKnownEventType( type ) ) return eventTypeMeta( type ).label;
	return String( type )
		.split( '.' )
		.map( ( p ) => p.charAt( 0 ).toUpperCase() + p.slice( 1 ).replace( /_/g, ' ' ) )
		.join( ' › ' );
}

/** Extract country from an enriched event (may be a top-level field already). */
export function eventCountry( ev ) {
	if ( ev && ev.country ) return ev.country;
	let ctx = ev && ev.context;
	if ( typeof ctx === 'string' ) {
		try { ctx = JSON.parse( ctx ); } catch ( _ ) { ctx = null; }
	}
	if ( ctx && typeof ctx === 'object' ) {
		return ctx.country || ctx.country_code || ctx.geo || '';
	}
	return '';
}

/** UA type → badge tone. */
function uaTone( type ) {
	if ( type === 'scanner' ) return 'danger';
	if ( type === 'bot' )     return 'warning';
	if ( type === 'crawler' ) return 'info';
	if ( type === 'human' )   return 'success';
	return 'neutral';
}

/** Method badge colour. */
function methodTone( method ) {
	const m = ( method || '' ).toUpperCase();
	if ( m === 'POST' || m === 'PUT' || m === 'PATCH' ) return 'warning';
	if ( m === 'DELETE' ) return 'danger';
	return 'neutral';
}

function statusTone( code ) {
	const c = Number( code ) || 200;
	if ( c >= 500 ) return 'danger';
	if ( c >= 400 ) return 'warning';
	if ( c >= 300 ) return 'info';
	return 'success';
}

/* ─── Sub-components ─────────────────────────────────────────────────── */

function StatBar( { total, blocked, perMin, loading, totalLabel } ) {
	return h( 'div', { className: 'ts-traffic-statbar' },
		h( 'div', { className: 'ts-traffic-stat' },
			h( 'span', { className: 'ts-traffic-stat__value' }, loading ? '…' : total ),
			h( 'span', { className: 'ts-traffic-stat__label' }, totalLabel || __( 'Events (view)', 'loyal-security' ) )
		),
		h( 'div', { className: 'ts-traffic-stat ts-traffic-stat--danger' },
			h( 'span', { className: 'ts-traffic-stat__value' }, loading ? '…' : blocked ),
			h( 'span', { className: 'ts-traffic-stat__label' }, __( 'Blocked', 'loyal-security' ) )
		),
		h( 'div', { className: 'ts-traffic-stat ts-traffic-stat--info' },
			h( 'span', { className: 'ts-traffic-stat__value' }, loading ? '…' : perMin ),
			h( 'span', { className: 'ts-traffic-stat__label' }, __( 'Events/min', 'loyal-security' ) )
		)
	);
}

function FilterBar( { filters, onFilters, types } ) {
	const [ local, setLocal ] = useState( filters );

	const apply = () => onFilters( local );

	const set = ( key ) => ( e ) => setLocal( ( f ) => ( { ...f, [ key ]: e.target.value } ) );

	const onKey = ( e ) => {
		if ( e.key === 'Enter' ) apply();
	};

	return h( 'div', { className: 'ts-filters ts-traffic-filters' },
		h( 'input', {
			id: 'ts-traffic-filter-ip',
			name: 'traffic_filter_ip',
			type: 'text',
			placeholder: __( 'Filter by IP…', 'loyal-security' ),
			value: local.ip,
			onChange: set( 'ip' ),
			onKeyDown: onKey,
			className: 'ts-input ts-input--sm',
		} ),
		h( 'input', {
			id: 'ts-traffic-filter-search',
			name: 'traffic_filter_search',
			type: 'text',
			placeholder: __( 'Search URI / UA…', 'loyal-security' ),
			value: local.search,
			onChange: set( 'search' ),
			onKeyDown: onKey,
			className: 'ts-input ts-input--sm ts-input--wide',
		} ),
		types && h( 'select', {
			id: 'ts-traffic-filter-type',
			name: 'traffic_filter_type',
			value: local.type,
			onChange: ( e ) => { setLocal( ( f ) => ( { ...f, type: e.target.value } ) ); onFilters( { ...local, type: e.target.value } ); },
			className: 'ts-select ts-select--sm',
		},
			h( 'option', { value: '' }, __( 'All types', 'loyal-security' ) ),
			types.map( ( t ) => h( 'option', { key: t, value: t }, formatEventType( t ) ) )
		),
		h( Button, { variant: 'primary', onClick: apply }, __( 'Apply', 'loyal-security' ) ),
		h( Button, { variant: 'ghost', onClick: () => { const r = { ip: '', search: '', type: '' }; setLocal( r ); onFilters( r ); } }, __( 'Clear', 'loyal-security' ) )
	);
}

/** Expanded row: context details + block-IP + view-in-log actions (security events tab). */
function RowDetail( { ev, onBlock, blocking } ) {
	const ctx = typeof ev.context === 'object' ? ev.context : null;
	const country = eventCountry( ev );

	const logLink = '#/logs?ip=' + encodeURIComponent( ev.ip || '' );

	return h( 'div', { className: 'ts-incident' },
		h( 'dl', { className: 'ts-incident__grid' },
			ev.method && h( Fragment, null,
				h( 'div', { className: 'ts-incident__pair' },
					h( 'dt', null, __( 'Method', 'loyal-security' ) ),
					h( 'dd', null, h( Badge, { tone: methodTone( ev.method ) }, ev.method ) )
				)
			),
			country && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Country', 'loyal-security' ) ),
				h( 'dd', null, country )
			),
			ev.ua_type && ev.ua_type !== 'unknown' && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'UA Type', 'loyal-security' ) ),
				h( 'dd', null, h( Badge, { tone: uaTone( ev.ua_type ) }, uaLabel( ev.ua_type ) ) )
			),
			ev.ua_family && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Browser/Client', 'loyal-security' ) ),
				h( 'dd', null, uaFamilyLabel( ev.ua_family ) )
			),
			ev.user_agent && h( 'div', { className: 'ts-incident__pair ts-incident__pair--full' },
				h( 'dt', null, __( 'User Agent', 'loyal-security' ) ),
				h( 'dd', { className: 'ts-muted', style: { fontSize: '12px', wordBreak: 'break-all' } }, ev.user_agent )
			),
			ctx && ctx.rule_id && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Rule', 'loyal-security' ) ),
				h( 'dd', null, h( 'code', null, ctx.rule_id ) )
			),
			ctx && ctx.score && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Score', 'loyal-security' ) ),
				h( 'dd', null, String( ctx.score ) )
			)
		),
		ctx && ctx.decoded_payload && h( 'div', { className: 'ts-incident__raw' },
			h( 'h4', null, __( 'Decoded attack payload', 'loyal-security' ) ),
			h( 'pre', null, typeof ctx.decoded_payload === 'string' ? ctx.decoded_payload : JSON.stringify( ctx.decoded_payload, null, 2 ) )
		),
		h( 'div', { className: 'ts-incident__actions' },
			ev.ip && h( Button, {
				variant: 'danger',
				disabled: blocking === ev.ip,
				onClick: () => onBlock( ev.ip ),
			}, blocking === ev.ip ? __( 'Blocking…', 'loyal-security' ) : __( '⛔ Block IP', 'loyal-security' ) ),
			ev.ip && h( 'a', {
				className: 'ts-btn ts-btn--ghost',
				href: logLink,
			}, __( '🔍 View in Audit Log', 'loyal-security' ) )
		)
	);
}

/** Expanded row: all-traffic tab. */
function AllTrafficRowDetail( { ev, onBlock, blocking } ) {
	const logLink = '#/logs?ip=' + encodeURIComponent( ev.ip || '' );

	return h( 'div', { className: 'ts-incident' },
		h( 'dl', { className: 'ts-incident__grid' },
			h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Method', 'loyal-security' ) ),
				h( 'dd', null, h( Badge, { tone: methodTone( ev.method ) }, ev.method || '—' ) )
			),
			h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'HTTP Status', 'loyal-security' ) ),
				h( 'dd', null, h( Badge, { tone: statusTone( ev.status ) }, String( ev.status || '—' ) ) )
			),
			ev.country && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Country', 'loyal-security' ) ),
				h( 'dd', null, ev.country )
			),
			h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Client type', 'loyal-security' ) ),
				h( 'dd', null, h( Badge, { tone: uaTone( ev.ua_type ) }, uaLabel( ev.ua_type ) ) )
			),
			ev.ua_family && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Browser/Client', 'loyal-security' ) ),
				h( 'dd', null, uaFamilyLabel( ev.ua_family ) )
			),
			ev.referer && h( 'div', { className: 'ts-incident__pair ts-incident__pair--full' },
				h( 'dt', null, __( 'Referer', 'loyal-security' ) ),
				h( 'dd', { className: 'ts-muted', style: { fontSize: '12px', wordBreak: 'break-all' } }, ev.referer )
			),
			ev.rule_id && h( 'div', { className: 'ts-incident__pair' },
				h( 'dt', null, __( 'Matched rule', 'loyal-security' ) ),
				h( 'dd', null, h( 'code', null, ev.rule_id ), ev.rule_category ? ' (' + attackCategoryLabel( ev.rule_category ) + ')' : '' )
			),
			ev.decoded_payload && h( 'div', { className: 'ts-incident__pair ts-incident__pair--full' },
				h( 'dt', null, __( 'Payload', 'loyal-security' ) ),
				h( 'dd', null, h( 'code', { style: { fontSize: '12px', wordBreak: 'break-all' } }, typeof ev.decoded_payload === 'string' ? ev.decoded_payload : JSON.stringify( ev.decoded_payload ) ) )
			)
		),
		h( 'div', { className: 'ts-incident__actions' },
			ev.ip && h( Button, {
				variant: 'danger',
				disabled: blocking === ev.ip,
				onClick: () => onBlock( ev.ip ),
			}, blocking === ev.ip ? __( 'Blocking…', 'loyal-security' ) : __( '⛔ Block IP', 'loyal-security' ) ),
			ev.ip && h( 'a', { className: 'ts-btn ts-btn--ghost', href: logLink }, __( '🔍 View in Audit Log', 'loyal-security' ) )
		)
	);
}

/* ─── Security Events tab ─────────────────────────────────────────────── */

function SecurityEventsTab( { store } ) {
	const [ rows, setRows ]           = useState( [] );
	const [ loading, setLoading ]     = useState( true );
	const [ error, setError ]         = useState( null );
	const [ paused, setPaused ]       = useState( false );
	const [ expanded, setExpanded ]   = useState( null );
	const [ blocking, setBlocking ]   = useState( '' );
	const [ updatedAt, setUpdatedAt ] = useState( null );
	const [ summary, setSummary ]     = useState( null );
	const [ filters, setFilters ]     = useState( { ip: '', search: '', type: '' } );
	const [ types, setTypes ]         = useState( [] );

	const sinceRef    = useRef( 0 );
	const pausedRef   = useRef( false );
	const filtersRef  = useRef( filters );

	useEffect( () => { pausedRef.current = paused; }, [ paused ] );
	useEffect( () => { filtersRef.current = filters; }, [ filters ] );

	useEffect( () => {
		api.get( '/logs/types' ).then( setTypes ).catch( () => {} );
	}, [] );

	const refreshSummary = useCallback( () => {
		api.get( '/logs/summary', { window: 3600 } ).then( setSummary ).catch( () => {} );
	}, [] );

	useEffect( () => {
		refreshSummary();
		return everyWhileVisible( refreshSummary, 30000 );
	}, [ refreshSummary ] );

	const poll = useCallback( async () => {
		if ( pausedRef.current ) return;
		const f = filtersRef.current;
		try {
			const params = { since: sinceRef.current, limit: MAX_ROWS };
			if ( f.ip )     params.ip     = f.ip;
			if ( f.search ) params.search = f.search;
			const data = await api.get( '/logs/live', params );
			const items = ( data && data.items ) || [];

			if ( items.length ) {
				setRows( ( prev ) => {
					const seen  = new Set( prev.map( ( r ) => r.id ) );
					const fresh = items.filter( ( r ) => ! seen.has( r.id ) && ( ! f.type || r.event_type === f.type ) );
					return [ ...fresh, ...prev ].slice( 0, MAX_ROWS );
				} );
				const maxId = items.reduce( ( m, r ) => Math.max( m, Number( r.id ) || 0 ), sinceRef.current );
				sinceRef.current = maxId;
			}
			setUpdatedAt( new Date() );
			setError( null );
		} catch ( e ) {
			setError( e.message );
		} finally {
			setLoading( false );
		}
	}, [] );

	useEffect( () => {
		poll();
		return everyWhileVisible( poll, POLL_MS );
	}, [ poll ] );

	const toggle = () => {
		const next = ! paused;
		setPaused( next );
		if ( ! next ) poll();
	};

	const applyFilters = ( f ) => {
		setFilters( f );
		setRows( [] );
		sinceRef.current = 0;
		setLoading( true );
	};

	const blockIp = async ( ip ) => {
		if ( ! ip ) return;
		if ( ! await confirmAction( sprintf( /* translators: %s: IP address. */ __( 'Permanently block %s at the firewall?', 'loyal-security' ), ip ) ) ) return;
		setBlocking( ip );
		try {
			await api.post( '/traffic/block', { ip } );
			store.toast( sprintf( /* translators: %s: IP address. */ __( 'Blocked %s', 'loyal-security' ), ip ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBlocking( '' );
		}
	};

	const visibleRows = filters.type
		? rows.filter( ( r ) => r.event_type === filters.type )
		: rows;

	const blocked  = summary ? summary.blocked  : visibleRows.filter( ( r ) => ( r.severity || 0 ) >= 30 ).length;
	const perMin   = summary ? String( summary.req_per_min ) : '—';

	const actions = h( 'div', { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
		h( 'span', { className: 'ts-muted', style: { fontSize: '12px' } },
			paused ? __( 'Paused', 'loyal-security' ) : __( '● Live', 'loyal-security' ),
			updatedAt && ! paused ? '  ' + updatedAt.toLocaleTimeString() : ''
		),
		h( Button, { variant: paused ? 'primary' : 'ghost', onClick: toggle },
			paused ? __( '▶ Resume', 'loyal-security' ) : __( '⏸ Pause', 'loyal-security' )
		)
	);

	return h( Fragment, null,
		h( 'div', { className: 'ts-traffic-tabbar-actions' }, actions ),

		h( StatBar, {
			total:   visibleRows.length,
			blocked,
			perMin,
			loading: loading && ! rows.length,
		} ),

		h( FilterBar, { filters, onFilters: applyFilters, types } ),

		error && h( 'p', { className: 'ts-notice ts-notice--danger' }, sprintf( /* translators: %s: error message. */ __( 'Poll error: %s', 'loyal-security' ), error ) ),

		loading && ! rows.length
			? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
			: ! visibleRows.length
				? h( EmptyState, {
					icon: '📡',
					title: __( 'No security events in the last 24 hours', 'loyal-security' ),
					hint: __( 'This tab shows WAF blocks, brute-force attempts, geo-blocks, and login failures. Switch to All Traffic to see every visit, blocked or not.', 'loyal-security' ),
				} )
				: h( 'div', { className: 'ts-table-wrap' },
					h( 'table', { className: 'ts-table ts-table--traffic' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Time', 'loyal-security' ) ),
							h( 'th', null, __( 'Event', 'loyal-security' ) ),
							h( 'th', null, __( 'Sev', 'loyal-security' ) ),
							h( 'th', null, __( 'Method', 'loyal-security' ) ),
							h( 'th', null, __( 'IP', 'loyal-security' ) ),
							h( 'th', null, __( 'Country', 'loyal-security' ) ),
							h( 'th', { className: 'ts-col--uri' }, __( 'URI', 'loyal-security' ) ),
							h( 'th', null, '' )
						) ),
						h( 'tbody', null, visibleRows.map( ( ev ) => {
							const open  = expanded === ev.id;
							const tone  = trafficTone( ev.severity );
							const country = eventCountry( ev );
							const toggleRow = () => setExpanded( open ? null : ev.id );
							return h( Fragment, { key: ev.id },
								h( 'tr', {
									className: 'ts-row--clickable ts-row--' + tone,
									onClick: toggleRow,
									role: 'button',
									tabIndex: 0,
									'aria-expanded': open,
									onKeyDown: ( e ) => {
										if ( e.key === 'Enter' || e.key === ' ' ) {
											e.preventDefault();
											toggleRow();
										}
									},
								},
									h( 'td', { className: 'ts-muted ts-col--time' }, ev.created_at || '—' ),
									h( 'td', null, h( Badge, { tone }, formatEventType( ev.event_type ) ) ),
									h( 'td', null, h( Badge, { tone }, severityLabel( ev.severity ) ) ),
									h( 'td', null, ev.method
										? h( Badge, { tone: methodTone( ev.method ) }, ev.method )
										: '—'
									),
									h( 'td', { className: 'ts-col--ip' }, ev.ip || '—' ),
									h( 'td', null, country || '—' ),
									h( 'td', { className: 'ts-uri', title: requestUrlText( ev ) },
										ev.request_label
											? h( Fragment, null, ev.request_label, h( 'small', { className: 'ts-uri__path', style: { display: 'block' } }, ev.request_uri ) )
											: ( ev.request_uri || '—' )
									),
									h( 'td', { className: 'ts-col--toggle', 'aria-hidden': 'true' }, open ? '−' : '+' )
								),
								open && h( 'tr', { className: 'ts-detail' },
									h( 'td', { colSpan: 8 },
										h( RowDetail, { ev, onBlock: blockIp, blocking } )
									)
								)
							);
						} ) )
					)
				)
	);
}

/* ─── All Traffic tab (free: capped, read-only depth) ─────────────────── */

function AllTrafficTab( { store } ) {
	const [ rows, setRows ]           = useState( [] );
	const [ loading, setLoading ]     = useState( true );
	const [ error, setError ]         = useState( null );
	const [ paused, setPaused ]       = useState( false );
	const [ expanded, setExpanded ]   = useState( null );
	const [ blocking, setBlocking ]   = useState( '' );
	const [ updatedAt, setUpdatedAt ] = useState( null );
	const [ summary, setSummary ]     = useState( null );
	const [ filters, setFilters ]     = useState( { ip: '', search: '' } );
	const [ captureOff, setCaptureOff ] = useState( false );

	const sinceRef   = useRef( 0 );
	const pausedRef  = useRef( false );
	const filtersRef = useRef( filters );

	useEffect( () => { pausedRef.current = paused; }, [ paused ] );
	useEffect( () => { filtersRef.current = filters; }, [ filters ] );

	useEffect( () => {
		const loadSummary = () => api.get( '/traffic/summary', { window: 3600 } ).then( setSummary ).catch( () => {} );
		loadSummary();
		return everyWhileVisible( loadSummary, 30000 );
	}, [] );

	const poll = useCallback( async () => {
		if ( pausedRef.current ) return;
		const f = filtersRef.current;
		try {
			const data = await api.get( '/traffic/stream', {
				since:  sinceRef.current,
				limit:  MAX_ROWS_ALL,
				ip:     f.ip     || undefined,
				search: f.search || undefined,
			} );
			const items = ( data && data.items ) || [];
			setCaptureOff( !! ( data && data.capture_off ) );

			if ( items.length ) {
				setRows( ( prev ) => {
					const seen  = new Set( prev.map( ( r ) => r.id ) );
					const fresh = items.filter( ( r ) => ! seen.has( r.id ) );
					return [ ...fresh, ...prev ].slice( 0, MAX_ROWS_ALL );
				} );
				const maxTs = items.reduce( ( m, r ) => Math.max( m, Number( r.ts ) || 0 ), sinceRef.current );
				sinceRef.current = maxTs;
			}
			setUpdatedAt( new Date() );
			setError( null );
		} catch ( e ) {
			setError( e.message );
		} finally {
			setLoading( false );
		}
	}, [] );

	useEffect( () => {
		poll();
		return everyWhileVisible( poll, POLL_MS );
	}, [ poll ] );

	const toggle = () => {
		const next = ! paused;
		setPaused( next );
		if ( ! next ) poll();
	};

	const applyFilters = ( f ) => {
		setFilters( f );
		setRows( [] );
		sinceRef.current = 0;
		setLoading( true );
	};

	const blockIp = async ( ip ) => {
		if ( ! ip ) return;
		if ( ! await confirmAction( sprintf( /* translators: %s: IP address. */ __( 'Permanently block %s at the firewall?', 'loyal-security' ), ip ) ) ) return;
		setBlocking( ip );
		try {
			await api.post( '/traffic/block', { ip } );
			store.toast( sprintf( /* translators: %s: IP address. */ __( 'Blocked %s', 'loyal-security' ), ip ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBlocking( '' );
		}
	};

	const blocked = summary ? summary.blocked : 0;
	const perMin  = summary ? String( summary.req_per_min ) : '—';

	const actions = h( 'div', { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
		h( 'span', { className: 'ts-muted', style: { fontSize: '12px' } },
			paused ? __( 'Paused', 'loyal-security' ) : __( '● Live', 'loyal-security' ),
			updatedAt && ! paused ? '  ' + updatedAt.toLocaleTimeString() : ''
		),
		h( Button, { variant: paused ? 'primary' : 'ghost', onClick: toggle },
			paused ? __( '▶ Resume', 'loyal-security' ) : __( '⏸ Pause', 'loyal-security' )
		)
	);

	return h( Fragment, null,
		h( 'div', { className: 'ts-traffic-tabbar-actions' }, actions ),

		h( StatBar, {
			total: rows.length,
			blocked,
			perMin,
			loading: loading && ! rows.length,
			totalLabel: sprintf( /* translators: %s: number of requests. */ __( 'Requests (last %s)', 'loyal-security' ), MAX_ROWS_ALL ),
		} ),

		h( FilterBar, { filters, onFilters: applyFilters, types: null } ),

		error && h( 'p', { className: 'ts-notice ts-notice--danger' }, sprintf( /* translators: %s: error message. */ __( 'Poll error: %s', 'loyal-security' ), error ) ),

		loading && ! rows.length
			? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
			: ! rows.length
				? h( EmptyState, {
					icon: '📡',
					title: captureOff ? __( 'Recording all traffic is off', 'loyal-security' ) : __( 'No traffic yet', 'loyal-security' ),
					hint: captureOff
						? __( 'Turn on “Capture All” under Settings → Live Traffic to record every request here.', 'loyal-security' )
						: __( 'Every visit — human or bot, allowed or blocked — will appear here as it arrives.', 'loyal-security' ),
				} )
				: h( 'div', null,
					h( 'div', { className: 'ts-table-wrap' },
						h( 'table', { className: 'ts-table ts-table--traffic' },
							h( 'thead', null, h( 'tr', null,
								h( 'th', null, __( 'Time', 'loyal-security' ) ),
								h( 'th', null, __( 'Method', 'loyal-security' ) ),
								h( 'th', null, __( 'Status', 'loyal-security' ) ),
								h( 'th', null, __( 'IP', 'loyal-security' ) ),
								h( 'th', null, __( 'Country', 'loyal-security' ) ),
								h( 'th', null, __( 'Client', 'loyal-security' ) ),
								h( 'th', null, __( 'Event', 'loyal-security' ) ),
								h( 'th', { className: 'ts-col--uri' }, __( 'URI', 'loyal-security' ) ),
								h( 'th', null, '' )
							) ),
							h( 'tbody', null, rows.map( ( ev ) => {
								const key  = ev.id || ( ev.ts + ev.ip + ev.uri );
								const open = expanded === key;
								const tone = ev.severity >= 40 ? 'danger' : ev.severity >= 30 ? 'warning' : 'neutral';
								const isBlocked = ev.event_type && ev.event_type !== 'request.normal';
								const toggleRow = () => setExpanded( open ? null : key );
								return h( Fragment, { key },
									h( 'tr', {
										className: 'ts-row--clickable' + ( isBlocked ? ' ts-row--' + tone : '' ),
										onClick: toggleRow,
										role: 'button',
										tabIndex: 0,
										'aria-expanded': open,
										onKeyDown: ( e ) => {
											if ( e.key === 'Enter' || e.key === ' ' ) {
												e.preventDefault();
												toggleRow();
											}
										},
									},
										h( 'td', { className: 'ts-muted ts-col--time' }, ev.ts ? new Date( ev.ts * 1000 ).toLocaleTimeString() : '—' ),
										h( 'td', null, ev.method ? h( Badge, { tone: methodTone( ev.method ) }, ev.method ) : '—' ),
										h( 'td', null, ev.status ? h( Badge, { tone: statusTone( ev.status ) }, String( ev.status ) ) : '—' ),
										h( 'td', { className: 'ts-col--ip' }, ev.ip || '—' ),
										h( 'td', null, ev.country || '—' ),
										h( 'td', null, ev.ua_type && ev.ua_type !== 'unknown'
											? h( Badge, { tone: uaTone( ev.ua_type ) }, uaLabel( ev.ua_type ) )
											: ( uaFamilyLabel( ev.ua_family ) || '—' )
										),
										h( 'td', null, isBlocked
											? h( Badge, { tone }, formatEventType( ev.event_type ) )
											: h( 'span', { className: 'ts-muted' }, __( 'Normal', 'loyal-security' ) )
										),
										h( 'td', { className: 'ts-uri', title: ev.uri || '' }, ev.uri || '—' ),
										h( 'td', { className: 'ts-col--toggle' }, open ? '−' : '+' )
									),
									open && h( 'tr', { className: 'ts-detail' },
										h( 'td', { colSpan: 9 },
											h( AllTrafficRowDetail, { ev, onBlock: blockIp, blocking } )
										)
									)
								);
							} ) )
						)
					),
					h( 'p', { className: 'ts-muted', style: { fontSize: '11px', marginTop: '8px', padding: '0 4px' } },
						sprintf( /* translators: %s: number of requests. */ __( 'Showing the newest %s requests, live. How many requests are kept is set by “Buffer Size” under Settings → Live Traffic.', 'loyal-security' ), MAX_ROWS_ALL )
					)
				)
	);
}

/* ─── Main component ─────────────────────────────────────────────────── */

export function LiveTraffic() {
	const store = useStore();
	const [ tab, setTab ] = useState( 'security' );

	const TABS = [
		{ key: 'security', label: __( '🛡 Security Events', 'loyal-security' ) },
		{ key: 'all',      label: __( '📡 All Traffic', 'loyal-security' ) },
	];

	return h( Card, {
		title: __( 'Live Traffic', 'loyal-security' ),
		actions: h( 'div', { className: 'ts-tabs' },
			TABS.map( ( t ) => h( 'button', {
				key: t.key,
				type: 'button',
				className: 'ts-tab' + ( tab === t.key ? ' is-active' : '' ),
				onClick: () => setTab( t.key ),
			}, t.label ) )
		),
	},
		tab === 'security'
			? h( SecurityEventsTab, { store } )
			: h( AllTrafficTab, { store } )
	);
}
