/**
 * Bot Management as tiles: each tile is a button that opens a small read-only popup with that area's summary. The changes
 * themselves still happen on the existing cards ("Open full settings" opens the Bot Management popup at the right card), so there is
 * no new way to write anything here. The figures come from data the Firewall screen already loaded; the Filter campaigns popup also
 * reads the existing GET /firewall/campaigns once, when it is opened.
 */
import { h, useState, useEffect } from '../el.js';
import { api } from '../api.js';
import { Modal, Button, Spinner, LoadError } from './ui.js';
import { shapeTiles, shapePopup, tileAriaLabel, campaignSummary, SECTIONS } from '../bot-tiles.js';
import { __ } from '../i18n.js';

function CampaignLive() {
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( null );
	const [ retry, setRetry ] = useState( 0 );
	useEffect( () => {
		let alive = true;
		setError( null );
		api.get( '/firewall/campaigns' ).then( ( d ) => { if ( alive ) setData( d ); } ).catch( ( e ) => { if ( alive ) setError( e.message || __( 'Failed to load filter campaigns.', 'loyal-security' ) ); } );
		return () => { alive = false; };
	}, [ retry ] );
	if ( error ) return h( LoadError, { message: error, onRetry: () => setRetry( ( n ) => n + 1 ) } );
	if ( null === data ) return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	const c = campaignSummary( data );
	return h( 'dl', { className: 'ts-bot-popup__rows' },
		h( 'dt', null, __( 'Busiest filtered pages now', 'loyal-security' ) ), h( 'dd', null, String( c.pages ) ),
		h( 'dt', null, __( 'Campaign rules in force', 'loyal-security' ) ), h( 'dd', null, String( c.inForce ) ),
		h( 'dt', null, __( 'Testing only (shadow mode)', 'loyal-security' ) ), h( 'dd', null, String( c.shadow ) ),
		h( 'dt', null, __( 'Proposed, waiting for you', 'loyal-security' ) ), h( 'dd', null, String( c.proposed ) ),
		h( 'dt', null, __( 'Paused', 'loyal-security' ) ), h( 'dd', null, String( c.paused ) )
	);
}

function BotPopup( { kind, ctx, onClose, onOpenFull } ) {
	const p = shapePopup( kind, ctx );
	return h( Modal, { open: true, onClose, title: p.title, icon: ( shapeTiles( ctx ).find( ( t ) => t.key === kind ) || {} ).icon, size: 'md' },
		h( 'dl', { className: 'ts-bot-popup__rows' },
			p.rows.map( ( [ label, value ], i ) => [ h( 'dt', { key: 'k' + i }, label ), h( 'dd', { key: 'v' + i }, value ) ] )
		),
		'campaigns' === kind && h( CampaignLive, null ),
		p.names.length > 0 && h( 'ul', { className: 'ts-bot-popup__names', 'aria-label': p.title },
			p.names.map( ( n ) => h( 'li', { key: n }, h( 'code', null, n ) ) ),
			p.more && h( 'li', { className: 'ts-hint' }, p.more )
		),
		p.note && h( 'p', { className: 'ts-hint' }, p.note ),
		h( 'div', { className: 'ts-bot-popup__foot' },
			h( Button, { variant: 'primary', onClick: () => onOpenFull( kind ) }, p.link ),
			h( Button, { onClick: onClose }, __( 'Close', 'loyal-security' ) )
		)
	);
}

/**
 * @param {Object}   props
 * @param {?Array}   props.rules      The bot rules (null while loading).
 * @param {?Object}  props.settings   The firewall settings (null while loading).
 * @param {?Object}  props.stats      GET /firewall/stats (null while loading).
 * @param {Function} props.onOpenFull Called with a section ({id, inModal}) after the popup closed.
 */
export function BotTiles( { rules, settings, stats, onOpenFull } ) {
	const [ open, setOpen ] = useState( null );
	const ctx = { rules, settings, stats };
	const tiles = shapeTiles( ctx );
	const close = () => setOpen( null );
	return h( 'div', null,
		h( 'div', { className: 'ts-bot-tiles' },
			tiles.map( ( t ) => h( 'button', {
				key: t.key, type: 'button',
				className: 'ts-tile ts-tile--link ts-bot-tile ts-bot-tile--' + t.state,
				'aria-label': tileAriaLabel( t ),
				'aria-haspopup': 'dialog',
				onClick: ( e ) => { setOpen( { key: t.key, from: e.currentTarget } ); },
			},
				h( 'div', { className: 'ts-tile__icon', 'aria-hidden': 'true' }, t.icon ),
				h( 'div', { className: 'ts-tile__value' }, t.value ),
				h( 'div', { className: 'ts-tile__label' }, t.label )
			) )
		),
		open && h( BotPopup, {
			kind: open.key, ctx,
			onClose: () => { const from = open.from; close(); if ( from && from.focus ) setTimeout( () => from.focus(), 0 ); },
			onOpenFull: ( key ) => { close(); onOpenFull( SECTIONS[ key ] || null ); },
		} )
	);
}
