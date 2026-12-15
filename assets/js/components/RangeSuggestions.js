/**
 * "Suggested range bans": a card above the Add IP ban form on the Firewall screen.
 *
 * When many different addresses of one network keep being refused for walking the shop filters, PHP (RangeSuggester) offers the
 * range with what banning it would affect. Nothing is banned unless the person picks a length, clicks the button and confirms.
 * A range where a sign-in, a customer or a good bot was seen gets a warning and no button. Addresses are text, never markup.
 */
import { h, useState, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, confirmAction } from './ui.js';
import { __, _n, sprintf } from '../i18n.js';
import { TTL_CHOICES, pickTtl, canBan, banBody, visibleItems, rangeSize, defaultTtl } from '../range-suggest.js';

const days = ( seconds ) => Math.round( seconds / 86400 );
const daysLabel = ( seconds ) => sprintf( /* translators: %s: number of days. */ _n( '%s day', '%s days', days( seconds ), 'loyal-security' ), days( seconds ) );

export function RangeSuggestions( { data, store, onBanned } ) {
	const [ handled, setHandled ] = useState( () => new Set() );
	const [ ttls, setTtls ] = useState( {} );
	const [ busy, setBusy ] = useState( '' );
	const items = visibleItems( data, handled );
	if ( ! items.length ) return null;
	const cfg = data.range_suggestions;

	const ban = async ( item ) => {
		const ttl = pickTtl( ttls[ item.range ] || defaultTtl( item ) );
		const size = rangeSize( item );
		const ok = await confirmAction(
			size
				? sprintf(
					/* translators: 1: the network range, 2: how long the ban lasts, 3: how many addresses the range holds. */
					__( 'Ban %1$s for %2$s? It covers up to %3$s addresses.', 'loyal-security' ), item.range, daysLabel( ttl ), size.toLocaleString( 'en-US' )
				)
				: sprintf(
					/* translators: 1: the network range, 2: how long the ban lasts. */
					__( 'Ban %1$s for %2$s? It covers a very large block of addresses.', 'loyal-security' ), item.range, daysLabel( ttl )
				),
			{
				title: __( 'Ban this range', 'loyal-security' ),
				consequence: __( 'Every visitor on this range is blocked until the ban ends. You can lift it from the ban list at any time.', 'loyal-security' ),
				confirmLabel: sprintf( /* translators: %s: how long, for example "7 days". */ __( 'Ban for %s', 'loyal-security' ), daysLabel( ttl ) ),
			}
		);
		if ( ! ok ) return;
		setBusy( item.range );
		try {
			await api.post( '/firewall/bans', banBody( item, ttl, cfg.reason ) );
			store.toast( __( 'Ban added.', 'loyal-security' ), 'success' );
			setHandled( ( prev ) => new Set( prev ).add( item.range ) );
			if ( onBanned ) onBanned();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const warning = ( it ) => {
		const parts = [];
		if ( it.sign_ins > 0 ) {
			parts.push( sprintf( /* translators: %s: number of successful sign-ins. */ _n( '%s successful sign-in came from this range', '%s successful sign-ins came from this range', it.sign_ins, 'loyal-security' ), it.sign_ins ) );
		}
		if ( it.customer ) {
			parts.push( __( 'a signed-in visitor or a paying customer was seen behind one of its addresses', 'loyal-security' ) );
		}
		if ( it.bot ) {
			parts.push( __( 'one of its addresses is a verified search engine or other good bot', 'loyal-security' ) );
		}
		if ( false === it.checked ) {
			parts.push( __( 'its sign-ins could not be checked', 'loyal-security' ) );
		}
		return parts.join( '; ' );
	};

	return h( Card, { id: 'ts-range-suggestions', title: __( '🕸️ Suggested range bans', 'loyal-security' ) },
		h( 'p', { className: 'ts-hint', style: { margin: '0 0 6px' } },
			sprintf(
				/* translators: %s: number of hours. */
				__( 'Many different addresses of these ranges were refused for asking for too many filters in the last %s hours. Nothing is banned unless you choose to; check what a ban would affect first.', 'loyal-security' ),
				Number( cfg.hours ) || 24
			)
		),
		items.map( ( it ) => h( 'div', { key: it.range, className: 'ts-range-suggest', style: { margin: '0 0 10px' } },
			h( 'p', { style: { margin: '0 0 2px' } },
				h( 'code', null, it.range ), ' ',
				sprintf(
					/* translators: 1: number of different addresses, 2: number of refused requests. */
					__( '%1$s addresses, %2$s requests refused', 'loyal-security' ), it.addresses, it.refused
				),
				Array.isArray( it.samples ) && it.samples.length > 0 && h( 'small', { style: { display: 'block' } },
					__( 'For example:', 'loyal-security' ), ' ', it.samples.map( ( s, i ) => h( Fragment, { key: s }, i > 0 ? ', ' : '', h( 'code', null, s ) ) )
				)
			),
			false !== it.checked && h( 'p', { className: 'ts-hint', style: { margin: '0 0 4px' } },
				sprintf(
					/* translators: %s: number of successful sign-ins in the last 7 days. */
					_n( 'Impact: %s successful sign-in from this range in the last 7 days.', 'Impact: %s successful sign-ins from this range in the last 7 days.', Number( it.sign_ins ) || 0, 'loyal-security' ),
					Number( it.sign_ins ) || 0
				)
			),
			canBan( it )
				? h( 'p', { style: { margin: 0, display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' } },
					h( 'label', null,
						h( 'span', { className: 'screen-reader-text' }, sprintf( /* translators: %s: the network range. */ __( 'Ban length for %s', 'loyal-security' ), it.range ) ),
						h( 'select', {
							value: String( pickTtl( ttls[ it.range ] || defaultTtl( it ) ) ),
							onChange: ( e ) => { const v = pickTtl( e.target.value ); setTtls( ( prev ) => ( { ...prev, [ it.range ]: v } ) ); },
						}, TTL_CHOICES.map( ( s ) => h( 'option', { key: s, value: String( s ) }, daysLabel( s ) ) ) )
					),
					h( Button, { variant: 'danger', disabled: '' !== busy, onClick: () => ban( it ) },
						sprintf( /* translators: %s: how long, for example "7 days". */ __( 'Ban for %s', 'loyal-security' ), daysLabel( pickTtl( ttls[ it.range ] || defaultTtl( it ) ) ) )
					)
				)
				: h( 'p', { className: 'ts-notice ts-notice--warn', role: 'note', style: { margin: 0 } },
					h( Badge, { tone: 'warning' }, __( 'Not offered', 'loyal-security' ) ), ' ',
					sprintf(
						/* translators: %s: what was found, for example "one successful sign-in came from this range". */
						__( 'Real visitors may use this range: %s. Review it in the ban list before banning it yourself.', 'loyal-security' ),
						warning( it )
					)
				)
		) )
	);
}
