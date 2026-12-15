/**
 * Audit log panel — filterable, paginated event table with CSV export.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api, saveFile } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, severityTone, ScrollPanel, ConfirmDialog, confirmAction } from './ui.js';
import { describeEvent, incidentDetails, attackMatches, severityLabel, eventTypeMeta, requestUrlText } from '../events.js';
import { useStore } from '../store.js';
import { __, _n, sprintf } from '../i18n.js';
import { effectiveRetention } from '../audit-retention.js';
import { parseSinceHours, windowText } from '../log-window.js';

/** Read a filter param from the URL hash (e.g. #/logs?ip=1.2.3.4 or
 *  #/logs?search=cleanup_abc123&type=incident.quarantine.add) so deep links from other panels —
 *  Live Traffic's "View in Audit Log", the cleanup-run tiles — can pre-filter this panel. */
function paramFromHash( name ) {
	try {
		const hash  = window.location.hash || '';
		const query = hash.split( '?' )[ 1 ] || '';
		return new URLSearchParams( query ).get( name ) || '';
	} catch ( _ ) {
		return '';
	}
}
const ipFromHash     = () => paramFromHash( 'ip' );
const typeFromHash   = () => paramFromHash( 'type' );
const searchFromHash = () => paramFromHash( 'search' );
const sinceFromHash  = () => parseSinceHours( paramFromHash( 'since_hours' ) );

export function LogTable() {
	const store = useStore();
	const [ data, setData ] = useState( null );
	const [ types, setTypes ] = useState( [] );
	const [ loading, setLoading ] = useState( true );
	const [ error, setError ] = useState( null );
	const [ expanded, setExpanded ] = useState( null );
	const [ logins, setLogins ] = useState( [] );
	const [ banning, setBanning ] = useState( '' );
	const [ filters, setFilters ] = useState( () => ( {
		search: searchFromHash(), type: typeFromHash(), ip: ipFromHash(), country: '', min_severity: 0, since_hours: sinceFromHash(), page: 1, per_page: 50,
	} ) );

	// On failure this MUST NOT leave `data` untouched and fall through to the "No events" empty
	// state below — on a security audit log, a failed request silently rendering as "nothing to
	// see here" is a false all-clear, not a harmless empty list.
	const load = async ( f ) => {
		setLoading( true );
		try {
			const params = { ...f };
			Object.keys( params ).forEach( ( k ) => {
				if ( params[ k ] === '' || params[ k ] === 0 ) delete params[ k ];
			} );
			setData( await api.get( '/logs', params ) );
			setError( null );
		} catch ( e ) {
			setError( e.message || __( 'Failed to load the audit log.', 'loyal-security' ) );
		} finally {
			setLoading( false );
		}
	};

	// While already on this panel, pick up new ?ip=/?type=/?search= params from another deep
	// link (Live Traffic's "View in Audit Log", the cleanup-run tiles) without a full remount.
	useEffect( () => {
		const onHash = () => {
			const ip     = ipFromHash();
			const type   = typeFromHash();
			const search = searchFromHash();
			const since  = sinceFromHash();
			if ( ip || type || search ) {
				setFilters( ( f ) => ( { ...f, ip: ip || f.ip, type: type || f.type, search: search || f.search, since_hours: since, page: 1 } ) );
			}
		};
		window.addEventListener( 'hashchange', onHash );
		return () => window.removeEventListener( 'hashchange', onHash );
	}, [] );

	useEffect( () => {
		api.get( '/logs/types' ).then( setTypes ).catch( () => {} );
		api.get( '/logs/login-activity' ).then( ( d ) => setLogins( d.items || [] ) ).catch( () => {} );
	}, [] );

	useEffect( () => {
		load( filters );
	}, [ filters.type, filters.min_severity, filters.ip, filters.since_hours, filters.page, filters.per_page ] );

	// Force an immediate reload with the current filters (not just a state update): the
	// auto-reload effect below only fires when type/min_severity/ip/page/per_page change, so
	// relying on setFilters() alone silently does nothing when "Search" is clicked while already
	// on page 1 (the common case) — the search box's text would never actually be queried.
	const apply = () => {
		const next = { ...filters, page: 1 };
		setFilters( next );
		load( next );
	};

	// Same reasoning as apply(): filters not in the auto-reload effect's dependency list
	// (search, country) would silently keep showing the old results if Clear only called
	// setFilters() — the effect wouldn't re-fire when the *other* filters were already empty.
	const clear = () => {
		const next = { search: '', type: '', ip: '', country: '', min_severity: 0, since_hours: 0, page: 1, per_page: 50 };
		setFilters( next );
		load( next );
	};

	const banIp = async ( ip ) => {
		if ( ! ip || ! await confirmAction( sprintf( /* translators: %s: IP address. */ __( 'Permanently block %s?', 'loyal-security' ), ip ) ) ) return;
		setBanning( ip );
		try {
			await api.post( '/traffic/block', { ip } );
			store.toast( sprintf( /* translators: %s: IP address. */ __( 'Blocked %s', 'loyal-security' ), ip ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBanning( '' );
		}
	};

	const [ exporting, setExporting ] = useState( false );
	// Every matching event, fetched 5,000 at a time (pages pinned to the first page's newest id).
	const exportCsv = async ( all = false ) => {
		setExporting( true );
		try {
			const base = all === true ? {} : {
				search:       filters.search       || '',
				type:         filters.type         || '',
				ip:           filters.ip           || '',
				country:      filters.country      || '',
				min_severity: filters.min_severity || 0,
				since_hours:  filters.since_hours  || 0,
			};
			const first = await api.get( '/logs/export', { ...base, page: 1 } );
			const parts = [ first.content ];
			for ( let p = 2; p <= ( first.pages || 1 ); p++ ) {
				const next = await api.get( '/logs/export', { ...base, page: p, max_id: first.max_id } );
				parts.push( next.content );
			}
			saveFile( first.filename, parts.join( '' ), first.mime || 'text/csv' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setExporting( false );
		}
	};

	const totalPages = data ? Math.max( 1, Math.ceil( data.total / data.per_page ) ) : 1;

	return h(
		Fragment,
		null,
		h( LoginActivity, { items: logins } ),
		h(
		Card,
		{
			title: __( 'Audit Log', 'loyal-security' ),
			actions: h( 'button', { type: 'button', className: 'ts-btn', onClick: exportCsv, disabled: exporting }, exporting ? __( 'Exporting…', 'loyal-security' ) : __( 'Export CSV', 'loyal-security' ) ),
		},
		h(
			'div',
			{ className: 'ts-filters' },
			h( 'input', {
				id: 'ts-log-search', name: 'log_search',
				type: 'text', placeholder: __( 'Search URI, UA, context…', 'loyal-security' ), value: filters.search,
				onChange: ( e ) => setFilters( { ...filters, search: e.target.value } ),
				onKeyDown: ( e ) => e.key === 'Enter' && apply(),
			} ),
			h( 'input', {
				id: 'ts-log-ip', name: 'log_ip',
				type: 'text', placeholder: __( 'Filter by IP…', 'loyal-security' ), value: filters.ip || '',
				style: { width: '140px' },
				onChange: ( e ) => setFilters( { ...filters, ip: e.target.value, page: 1 } ),
				onKeyDown: ( e ) => e.key === 'Enter' && apply(),
			} ),
			h( 'input', {
				id: 'ts-log-country', name: 'log_country',
				type: 'text', placeholder: __( 'Country (US, DE…)', 'loyal-security' ), value: filters.country || '',
				style: { width: '140px' },
				onChange: ( e ) => setFilters( { ...filters, country: e.target.value.toUpperCase() } ),
				onKeyDown: ( e ) => e.key === 'Enter' && apply(),
			} ),
			h( 'select', { id: 'ts-log-type', name: 'log_type', value: filters.type, onChange: ( e ) => setFilters( { ...filters, type: e.target.value, page: 1 } ) },
				h( 'option', { value: '' }, __( 'All types', 'loyal-security' ) ),
				// A deep link (e.g. the cleanup-run tiles) can preselect several comma-joined
				// types at once — inject a matching option so the dropdown shows that it's
				// filtered instead of silently falling back to "All types".
				filters.type && filters.type.includes( ',' ) && h(
					'option',
					{ value: filters.type },
					sprintf( /* translators: %s: number of event types. */ _n( 'Filtered (%s type)', 'Filtered (%s types)', filters.type.split( ',' ).length, 'loyal-security' ), filters.type.split( ',' ).length )
				),
				types.map( ( t ) => h( 'option', { key: t, value: t }, eventTypeMeta( t ).label ) )
			),
			h( 'select', { id: 'ts-log-severity', name: 'log_min_severity', value: filters.min_severity, onChange: ( e ) => setFilters( { ...filters, min_severity: Number( e.target.value ), page: 1 } ) },
				h( 'option', { value: 0 }, __( 'Any severity', 'loyal-security' ) ),
				h( 'option', { value: 20 }, __( 'Notice+', 'loyal-security' ) ),
				h( 'option', { value: 30 }, __( 'Warning+', 'loyal-security' ) ),
				h( 'option', { value: 40 }, __( 'Critical', 'loyal-security' ) )
			),
			h( Button, { variant: 'primary', onClick: apply }, __( 'Search', 'loyal-security' ) ),
			// The time window a Dashboard tile opened this list with: shown as a chip that can be taken off on its own.
			filters.since_hours > 0 && h( 'span', { className: 'ts-log-window' },
				windowText( filters.since_hours ),
				h( 'button', {
					type: 'button', className: 'ts-log-window__x',
					'aria-label': __( 'Show all time instead', 'loyal-security' ), title: __( 'Show all time instead', 'loyal-security' ),
					onClick: () => setFilters( { ...filters, since_hours: 0, page: 1 } ),
				}, '×' )
			),
			( filters.ip || filters.search || filters.type || filters.country || filters.min_severity || filters.since_hours ) && h( Button, {
				variant: 'ghost',
				onClick: clear,
			}, __( 'Clear', 'loyal-security' ) )
		),

		loading && ! data ? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
			: error ? h( 'div', { className: 'ts-notice ts-notice--danger', style: { display: 'flex', alignItems: 'center', gap: '8px', justifyContent: 'space-between' } },
				h( 'span', null, sprintf( /* translators: %s: error message. */ __( '⚠️ Could not load the audit log: %s', 'loyal-security' ), error ) ),
				h( Button, { variant: 'ghost', onClick: () => load( filters ) }, __( 'Retry', 'loyal-security' ) )
			)
			: ! data || ! data.items.length ? h( EmptyState, { icon: '📜', title: __( 'No events', 'loyal-security' ), hint: __( 'Nothing matches these filters yet.', 'loyal-security' ) } )
			: h( Fragment, null,
				h( ScrollPanel, { maxHeight: '520px' },
				h( 'table', { className: 'ts-table' },
					h( 'thead', null, h( 'tr', null,
						h( 'th', null, __( 'Time', 'loyal-security' ) ), h( 'th', null, __( 'Type', 'loyal-security' ) ), h( 'th', null, __( 'Sev', 'loyal-security' ) ),
						h( 'th', null, __( 'User', 'loyal-security' ) ), h( 'th', null, __( 'IP', 'loyal-security' ) ), h( 'th', null, __( 'Country', 'loyal-security' ) ), h( 'th', null, __( 'URI', 'loyal-security' ) ), h( 'th', null, '' )
					) ),
					h( 'tbody', null, data.items.map( ( ev ) => {
						const d = describeEvent( ev );
						return h( Fragment, { key: ev.id },
							h( 'tr', null,
								h( 'td', null, ev.created_at ),
								h( 'td', null,
									h( 'div', { className: 'ts-evt' },
										h( 'span', { className: 'ts-evt__icon', 'aria-hidden': 'true' }, d.icon ),
										h( 'span', { className: 'ts-evt__text' },
											h( 'span', { className: 'ts-evt__title' }, d.title ),
											h( 'code', { className: 'ts-evt__code' }, ev.event_type )
										)
									)
								),
								h( 'td', null, h( Badge, { tone: severityTone( ev.severity ) }, severityLabel( ev.severity ) ) ),
								h( 'td', null, ev.user_id || '—' ),
								h( 'td', null, ev.ip || '—' ),
								h( 'td', null, ev.country || '—' ),
								h( 'td', { className: 'ts-uri', title: requestUrlText( ev ) },
									ev.request_label
										? h( Fragment, null, ev.request_label, h( 'small', { className: 'ts-uri__path', style: { display: 'block' } }, ev.request_uri ) )
										: ( ev.request_uri || '—' )
								),
								h( 'td', { style: { display: 'flex', gap: '4px' } },
									ev.ip && h( Button, {
										variant: 'ghost', title: __( 'Ban this IP', 'loyal-security' ),
										disabled: banning === ev.ip,
										onClick: () => banIp( ev.ip ),
									}, banning === ev.ip ? '…' : '⛔' ),
									h( Button, { variant: 'ghost', onClick: () => setExpanded( expanded === ev.id ? null : ev.id ) }, expanded === ev.id ? '−' : '+' )
								)
							),
							expanded === ev.id && h( 'tr', { className: 'ts-detail' },
								h( 'td', { colSpan: 8 }, h( IncidentDetail, { event: ev, summary: d.summary } ) )
							)
						);
					} ) )
				)
				),
				h( 'div', { className: 'ts-pager' },
					h( Button, { disabled: data.page <= 1, onClick: () => setFilters( { ...filters, page: data.page - 1 } ) }, __( '‹ Prev', 'loyal-security' ) ),
					h( 'span', null,
						sprintf( /* translators: 1: current page, 2: number of pages. */ __( 'Page %1$s / %2$s', 'loyal-security' ), data.page, totalPages ),
						' · ',
						sprintf( /* translators: %s: number of events. */ _n( '%s event', '%s events', data.total, 'loyal-security' ), data.total )
					),
					h( Button, { disabled: data.page >= totalPages, onClick: () => setFilters( { ...filters, page: data.page + 1 } ) }, __( 'Next ›', 'loyal-security' ) )
				)
			)
		),
		h( LogStorage, { onExport: () => exportCsv( true ), exporting, onCleared: () => load( { ...filters, page: 1 } ) } )
	);
}

/** A number in the admin's language (the <html lang> WordPress sets), e.g. 23,307 / 23.307. */
function fmtNum( n, digits = 0 ) {
	try {
		return new Intl.NumberFormat( document.documentElement.lang || undefined, { minimumFractionDigits: digits, maximumFractionDigits: digits } ).format( Number( n ) || 0 );
	} catch ( e ) {
		return String( n );
	}
}

/** Bytes as a short, translated size (KB / MB / GB). */
function formatBytes( n ) {
	if ( n < 1048576 ) return sprintf( /* translators: %s: size in kilobytes. */ __( '%s KB', 'loyal-security' ), fmtNum( n / 1024, 1 ) );
	if ( n < 1073741824 ) return sprintf( /* translators: %s: size in megabytes. */ __( '%s MB', 'loyal-security' ), fmtNum( n / 1048576, 1 ) );
	return sprintf( /* translators: %s: size in gigabytes. */ __( '%s GB', 'loyal-security' ), fmtNum( n / 1073741824, 2 ) );
}

/**
 * How big the audit log is, its limits (set in Settings › Audit Log), and a "Clear audit log"
 * action behind a confirmation that offers an export first.
 */
function LogStorage( { onExport, exporting, onCleared } ) {
	const store = useStore();
	const [ stats, setStats ] = useState( null );
	const [ confirming, setConfirming ] = useState( false );
	const [ busy, setBusy ] = useState( false );

	const loadStats = () => api.get( '/logs/stats' ).then( setStats ).catch( () => {} );
	useEffect( () => {
		loadStats();
	}, [] );

	if ( ! stats ) {
		return null;
	}

	const clear = async () => {
		setBusy( true );
		try {
			const res = await api.post( '/logs/clear', { confirm: true } );
			store.toast(
				res && res.pending
					? __( 'Clearing the audit log. A large log finishes in the background within a few minutes.', 'loyal-security' )
					: sprintf( /* translators: %s: number of events. */ _n( 'Deleted %s event from the audit log.', 'Deleted %s events from the audit log.', res ? res.deleted : 0, 'loyal-security' ), fmtNum( res ? res.deleted : 0 ) ),
				'success'
			);
			setConfirming( false );
			loadStats();
			onCleared();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const limits = stats.max_rows > 0
		? sprintf( /* translators: 1: number of days, 2: number of events. */ __( 'Kept for %1$s days, at most %2$s events.', 'loyal-security' ), fmtNum( stats.retention_days ), fmtNum( stats.max_rows ) )
		: sprintf( /* translators: %s: number of days. */ __( 'Kept for %s days, no event limit.', 'loyal-security' ), stats.retention_days );

	const reach = effectiveRetention( stats, Date.now() );

	return h(
		Card,
		{
			title: __( 'Log storage', 'loyal-security' ),
			actions: h( Button, { variant: 'danger', disabled: busy || ! stats.rows, onClick: () => setConfirming( true ) }, __( 'Clear audit log', 'loyal-security' ) ),
		},
		h( 'p', null,
			sprintf( /* translators: %s: number of events. */ _n( '%s event stored', '%s events stored', stats.rows, 'loyal-security' ), fmtNum( stats.rows ) ),
			null !== stats.bytes ? ' · ' + sprintf( /* translators: %s: size, e.g. 9.9 MB. */ __( 'about %s on disk', 'loyal-security' ), formatBytes( stats.bytes ) ) : '',
			stats.oldest ? ' · ' + sprintf( /* translators: %s: date and time (UTC). */ __( 'oldest from %s UTC', 'loyal-security' ), stats.oldest ) : ''
		),
		h( 'p', { className: 'ts-hint' },
			limits, ' ',
			reach && sprintf( /* translators: 1: number of days the stored events cover, 2: the audit log's retention limit in days. */ _n( 'At the current rate the log covers about %1$s day (the event cap is reached before the %2$s-day limit).', 'At the current rate the log covers about %1$s days (the event cap is reached before the %2$s-day limit).', reach.days, 'loyal-security' ), fmtNum( reach.days ), fmtNum( stats.retention_days ) ) + ' ',
			h( 'a', { href: '#/settings?highlight=audit.log_max_rows' }, __( 'Change in Settings › Audit Log', 'loyal-security' ) )
		),
		Array.isArray( stats.top_types ) && stats.top_types.length > 0 && h( 'div', { className: 'ts-log-fills' },
			h( 'p', { className: 'ts-hint', style: { marginBottom: '4px' } }, h( 'strong', null, __( 'What fills the log', 'loyal-security' ) ) ),
			h( 'ul', { style: { margin: '0 0 0 18px', listStyle: 'disc' } }, stats.top_types.map( ( t ) =>
				h( 'li', { key: t.type },
					eventTypeMeta( t.type ).label,
					' ', h( 'code', null, t.type ),
					' · ', sprintf( /* translators: 1: share of the stored events in percent, 2: number of events. */ __( '%1$s%% (%2$s events)', 'loyal-security' ), fmtNum( t.percent ), fmtNum( t.rows ) )
				)
			) )
		),
		stats.clearing && h( 'p', { className: 'ts-hint' }, __( 'A clear is still finishing in the background.', 'loyal-security' ) ),
		h( ConfirmDialog, {
			open: confirming,
			title: __( 'Clear the audit log?', 'loyal-security' ),
			message: sprintf( /* translators: %s: number of events. */ _n( 'This permanently deletes %s event. It cannot be undone.', 'This permanently deletes all %s events. It cannot be undone.', stats.rows, 'loyal-security' ), fmtNum( stats.rows ) ),
			consequence: h( Fragment, null,
				h( 'span', null, __( 'To keep a copy, download the whole log first (every event, ignoring the filters above). A new entry records that you cleared the log.', 'loyal-security' ) ),
				' ',
				h( Button, { variant: 'ghost', disabled: exporting || busy, onClick: onExport }, exporting ? __( 'Exporting…', 'loyal-security' ) : __( 'Download the whole log (CSV)', 'loyal-security' ) )
			),
			confirmLabel: __( 'Delete all events', 'loyal-security' ),
			busy,
			onConfirm: clear,
			onCancel: () => setConfirming( false ),
		} )
	);
}

/**
 * Compact timeline of the most recent login events (success / failure / blocked) with a
 * coloured status dot. Free feature surfaced at the top of the Logs panel.
 */
function LoginActivity( { items } ) {
	if ( ! items || ! items.length ) {
		return null;
	}

	const isSuccess = ( type ) => type === 'auth.login.success';
	const label = ( type ) => isSuccess( type ) ? __( 'Success', 'loyal-security' ) : ( type === 'auth.login.blocked' ? __( 'Blocked', 'loyal-security' ) : __( 'Failed', 'loyal-security' ) );

	return h(
		Card,
		{ title: __( 'Login Activity', 'loyal-security' ) },
		h( 'ul', { className: 'ts-timeline' },
			items.map( ( ev, i ) => h( 'li', { key: i, className: 'ts-timeline__item' },
				h( 'span', {
					className: 'ts-dot ' + ( isSuccess( ev.type ) ? 'ts-dot--ok' : 'ts-dot--bad' ),
					'aria-hidden': 'true',
				} ),
				h( 'span', { className: 'ts-timeline__user' }, ev.username || '—' ),
				h( 'span', { className: 'ts-muted' }, ' @ ' ),
				h( 'span', { className: 'ts-timeline__ip' }, ev.ip || '—' ),
				h( Badge, { tone: isSuccess( ev.type ) ? 'success' : 'danger' }, label( ev.type ) ),
				h( 'span', { className: 'ts-muted ts-timeline__time' }, ev.created_at || '' )
			) )
		)
	);
}

/**
 * Expanded incident report for one audit-log row: a plain-language summary, structured
 * details, the signature matches behind a WAF block, and the raw payload for power users.
 */
function IncidentDetail( { event: ev, summary } ) {
	const details = incidentDetails( ev );
	const matches = attackMatches( ev );
	const ruleId  = ev.context && ( ev.context.rule_id || ev.context.rule );

	return h(
		'div',
		{ className: 'ts-incident' },
		summary && h( 'p', { className: 'ts-incident__summary' }, summary ),
		ruleId && h( 'p', null,
			h( 'a', { href: '#/firewall' }, sprintf( /* translators: %s: firewall rule ID. */ __( '🛡️ View suggested virtual patches for rule %s →', 'loyal-security' ), ruleId ) )
		),
		details.length
			? h(
					'dl',
					{ className: 'ts-incident__grid' },
					details.map( ( row, i ) =>
						h( 'div', { key: i, className: 'ts-incident__pair' },
							h( 'dt', null, row.label ),
							h( 'dd', null, row.value )
						)
					)
			  )
			: null,
		matches.length
			? h(
					'div',
					{ className: 'ts-incident__matches' },
					h( 'h4', null, __( 'Why it was flagged', 'loyal-security' ) ),
					h( 'table', { className: 'ts-table' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Rule', 'loyal-security' ) ),
							h( 'th', null, __( 'Type', 'loyal-security' ) ),
							h( 'th', null, __( 'Found in', 'loyal-security' ) ),
							h( 'th', null, __( 'Score', 'loyal-security' ) ),
							h( 'th', null, __( 'Detail', 'loyal-security' ) )
						) ),
						h( 'tbody', null, matches.map( ( m, i ) =>
							h( 'tr', { key: i },
								h( 'td', null, h( 'code', null, m.rule ) ),
								h( 'td', null, m.category ),
								h( 'td', null, m.where ),
								h( 'td', null, String( m.score ) ),
								h( 'td', null, m.desc )
							)
						) )
					)
			  )
			: null,
		h( 'details', { className: 'ts-incident__raw' },
			h( 'summary', null, __( 'Raw event data', 'loyal-security' ) ),
			h( 'pre', null, JSON.stringify( { ua: ev.user_agent, method: ev.method, context: ev.context, proxy: ev.proxy_headers }, null, 2 ) )
		)
	);
}
