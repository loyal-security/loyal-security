/**
 * Filter campaigns (KAN-206): the busiest filtered pages of the last 15 minutes, the client
 * fingerprints that asked for them, and the campaign rules that give the visitors of one page who
 * are not signed in one shared budget, whatever addresses they use.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, LoadError, confirmAction } from './ui.js';
import { __, sprintf } from '../i18n.js';

/** Suggested budget per minute for a rule on a fingerprint: twice its normal rate, at least 10. */
const suggestBudget = ( baselinePer15 ) => Math.max( 10, Math.ceil( ( 2 * Number( baselinePer15 || 0 ) ) / 15 ) );

const fpLabel = ( fp ) => {
	if ( '' === fp ) {
		return __( 'every visitor who is not signed in', 'loyal-security' );
	}
	if ( 'inconsistent' === fp ) {
		return __( 'requests whose headers contradict their browser', 'loyal-security' );
	}
	if ( '*' === fp ) {
		return __( 'many small clients', 'loyal-security' );
	}
	return fp;
};

const ends = ( until ) => {
	const mins = Math.round( ( Number( until ) * 1000 - Date.now() ) / 60000 );
	if ( mins <= 0 ) {
		return __( 'ended', 'loyal-security' );
	}
	return mins >= 90
		? sprintf( /* translators: %s: hours. */ __( 'ends in %s h', 'loyal-security' ), Math.round( mins / 60 ) )
		: sprintf( /* translators: %s: minutes. */ __( 'ends in %s min', 'loyal-security' ), mins );
};

export function CampaignsCard( { watchEnabled, onToggleWatch } ) {
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( null );
	const [ busy, setBusy ] = useState( false );

	const load = () => api.get( '/firewall/campaigns' ).then( ( d ) => { setData( d ); setError( null ); } )
		.catch( ( e ) => setError( e.message || __( 'Failed to load filter campaigns.', 'loyal-security' ) ) );

	useEffect( () => { load(); }, [] );

	const act = async ( fn ) => {
		setBusy( true );
		try {
			await fn();
			await load();
		} catch ( e ) {
			setError( e.message || __( 'The change was not saved.', 'loyal-security' ) );
		} finally {
			setBusy( false );
		}
	};

	const addRule = async ( family, fp, budget ) => {
		if ( '' === fp && ! await confirmAction( __( 'A rule for the whole page counts every visitor who is not signed in, real shoppers included. It starts in shadow mode, so nothing is limited until you switch it on. Continue?', 'loyal-security' ) ) ) {
			return;
		}
		act( () => api.post( '/firewall/campaign-rules', { family, fp, budget, hours: 6, mode: 'shadow' } ) );
	};

	const enforce = async ( rule ) => {
		const p = Number( rule.stats && rule.stats.users ) || 0;
		const msg = p > 0
			? sprintf( /* translators: %s: number of signed-in customers. */ __( 'This rule matched %s different signed-in customers in the last 15 minutes. Signed-in visitors are never limited by it, but this can mean the rule also matches real shoppers who are not signed in. Switch it on anyway?', 'loyal-security' ), p )
			: __( 'Switch this rule on? Visitors of this page who are not signed in and match it will share its budget; over the budget they are asked to try again in a minute.', 'loyal-security' );
		if ( await confirmAction( msg ) ) {
			act( () => api.post( '/firewall/campaign-rules/update', { id: rule.id, mode: 'enforce' } ) );
		}
	};

	const body = () => {
		if ( error && ! data ) {
			return h( LoadError, { message: error, onRetry: load } );
		}
		if ( ! data ) {
			return h( Spinner, null );
		}
		const families = data.families || [];
		const rules = data.rules || [];
		return h( Fragment, null,
			error && h( 'p', { className: 'ts-hint', role: 'alert' }, error ),
			data.learning && h( 'p', { className: 'ts-hint' },
				__( 'Still learning what is normal for this site (the first day). Until then a busy page can be marked as suspected when it is only busy.', 'loyal-security' )
			),
			rules.length > 0 && h( Fragment, null,
				h( 'h4', { style: { margin: '8px 0 4px' } }, __( 'Campaign rules', 'loyal-security' ) ),
				h( 'table', { className: 'ts-table' },
					h( 'thead', null, h( 'tr', null,
						h( 'th', null, __( 'Page', 'loyal-security' ) ),
						h( 'th', null, __( 'Who', 'loyal-security' ) ),
						h( 'th', null, __( 'Budget', 'loyal-security' ) ),
						h( 'th', null, __( 'Last 15 min', 'loyal-security' ) ),
						h( 'th', null, __( 'State', 'loyal-security' ) ),
						h( 'th', null, '' )
					) ),
					h( 'tbody', null, rules.map( ( r ) => h( 'tr', { key: r.id },
						h( 'td', null, h( 'code', null, r.family ) ),
						h( 'td', null, '' === r.fp || 'inconsistent' === r.fp ? fpLabel( r.fp ) : h( 'code', null, r.fp ), 'sentinel' === r.source && h( Fragment, null, ' ', h( Badge, { tone: 'info' }, 'Sentinel' ) ) ),
						h( 'td', null, sprintf( /* translators: %s: page views per minute. */ __( '%s / min', 'loyal-security' ), r.budget ) ),
						h( 'td', null, sprintf(
							'shadow' === r.mode
								? /* translators: 1: page views matched, 2: page views it would limit, 3: page views from signed-in visitors. */ __( '%1$s matched, %2$s would be limited, %3$s signed in', 'loyal-security' )
								: /* translators: 1: page views matched, 2: page views it limited, 3: page views from signed-in visitors. */ __( '%1$s matched, %2$s limited, %3$s signed in', 'loyal-security' ),
							r.stats.m, 'shadow' === r.mode ? r.stats.w : r.stats.l, r.stats.p
						) ),
						h( 'td', null,
							h( Badge, { tone: r.ended ? 'neutral' : ( 'enforce' === r.mode ? 'warning' : ( 'proposed' === r.mode ? 'info' : 'neutral' ) ) },
								r.ended ? __( 'Ended', 'loyal-security' )
									: { proposed: __( 'Proposed', 'loyal-security' ), shadow: __( 'Shadow', 'loyal-security' ), enforce: __( 'On', 'loyal-security' ), paused: __( 'Paused', 'loyal-security' ) }[ r.mode ] || r.mode
							),
							' ', h( 'small', null, ends( r.until ) )
						),
						h( 'td', { style: { whiteSpace: 'nowrap' } },
							! r.ended && ( 'shadow' === r.mode || 'proposed' === r.mode || 'paused' === r.mode ) && h( Button, { variant: 'primary', disabled: busy, onClick: () => enforce( r ) }, __( 'Switch on', 'loyal-security' ) ),
							! r.ended && 'proposed' === r.mode && h( Button, { disabled: busy, onClick: () => act( () => api.post( '/firewall/campaign-rules/update', { id: r.id, mode: 'shadow' } ) ) }, __( 'Shadow', 'loyal-security' ) ),
							! r.ended && 'enforce' === r.mode && h( Button, { disabled: busy, onClick: () => act( () => api.post( '/firewall/campaign-rules/update', { id: r.id, mode: 'shadow' } ) ) }, __( 'Back to shadow', 'loyal-security' ) ),
							h( Button, { disabled: busy, onClick: () => act( () => api.post( '/firewall/campaign-rules/update', { id: r.id, hours: 6 } ) ) }, __( 'Renew 6 h', 'loyal-security' ) ),
							h( Button, { variant: 'danger', disabled: busy, onClick: () => act( () => api.post( '/firewall/campaign-rules/delete', { id: r.id } ) ) }, __( 'Remove', 'loyal-security' ) )
						)
					) ) )
				)
			),
			h( 'h4', { style: { margin: '12px 0 4px' } }, sprintf( /* translators: %s: minutes. */ __( 'Busiest filtered pages, last %s minutes', 'loyal-security' ), data.minutes ) ),
			! families.length
				? h( 'p', { className: 'ts-hint' }, watchEnabled
					? __( 'No filtered page views in this window.', 'loyal-security' )
					: __( 'Campaign watch is off, so nothing is counted.', 'loyal-security' ) )
				: families.map( ( f ) => h( 'div', { key: f.family, style: { marginBottom: 12 } },
					h( 'p', { style: { margin: '6px 0 2px' } },
						h( 'code', null, f.family ), ' ',
						sprintf(
							/* translators: 1: page views, 2: at least this many addresses, 3: percent not signed in. */
							__( '%1$s page views from at least %2$s addresses, %3$s%% not signed in', 'loyal-security' ),
							f.hits, f.ips, f.hits ? Math.round( ( 100 * f.unproven ) / f.hits ) : 0
						),
						f.suspected && h( Fragment, null, ' ', h( Badge, { tone: 'warning' }, __( 'Looks like a distributed bot', 'loyal-security' ) ) )
					),
					h( 'table', { className: 'ts-table' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Client fingerprint', 'loyal-security' ) ),
							h( 'th', null, __( 'Page views', 'loyal-security' ) ),
							h( 'th', null, __( 'Addresses (at least)', 'loyal-security' ) ),
							h( 'th', null, __( 'Signed in', 'loyal-security' ) ),
							h( 'th', null, __( 'Usual', 'loyal-security' ) ),
							h( 'th', null, '' )
						) ),
						h( 'tbody', null, f.fingerprints.map( ( p ) => h( 'tr', { key: p.fp },
							h( 'td', null, '*' === p.fp ? fpLabel( p.fp ) : h( 'code', null, p.fp ), p.suspected && h( Fragment, null, ' ', h( Badge, { tone: 'warning' }, __( 'Suspected', 'loyal-security' ) ) ),
								p.inconsistent > 0 && h( 'small', { style: { display: 'block' } }, sprintf( /* translators: %s: page views. */ __( '%s with headers that contradict the browser', 'loyal-security' ), p.inconsistent ) )
							),
							h( 'td', null, String( p.hits ) ),
							h( 'td', null, String( p.ips ) ),
							h( 'td', null, Math.round( 100 * p.proven_share ) + '%' ),
							h( 'td', null, String( p.baseline ) ),
							h( 'td', null, '*' !== p.fp && h( Button, { disabled: busy, onClick: () => addRule( f.family, p.fp, suggestBudget( p.baseline ) ) }, __( 'Watch with a rule', 'loyal-security' ) ) )
						) ) )
					),
					h( 'p', { style: { margin: '4px 0 0' } },
						f.inconsistent > 0 && h( Button, { disabled: busy, onClick: () => addRule( f.family, 'inconsistent', 30 ) }, __( 'Rule for contradicting headers', 'loyal-security' ) ),
						' ',
						h( Button, { disabled: busy, onClick: () => addRule( f.family, '', 60 ) }, __( 'Rule for the whole page', 'loyal-security' ) )
					)
				) )
		);
	};

	return h( Card, {
		id: 'ts-bot-sec-campaigns',
		title: __( '🕸️ Filter campaigns', 'loyal-security' ),
		actions: h( Button, { disabled: busy, onClick: load }, __( 'Refresh', 'loyal-security' ) ),
	},
		h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
			__( 'A bot can walk your shop filters from thousands of addresses, each one slow enough to look human. Here the firewall groups filtered page views by page and by client fingerprint (what the visitor’s software sends, not its address or browser name), so such a walk shows up as one line. A campaign rule gives the matching visitors who are not signed in ONE shared budget per minute, however many addresses they use. Rules start in shadow mode: they only count what they would limit until you switch them on, and every rule ends by itself.', 'loyal-security' )
		),
		h( 'label', { style: { display: 'flex', gap: 8, alignItems: 'center', margin: '4px 0 8px' } },
			h( 'input', { type: 'checkbox', checked: watchEnabled, onChange: ( e ) => onToggleWatch( e.target.checked ) } ),
			__( 'Watch filtered page views (counting only)', 'loyal-security' )
		),
		body()
	);
}
