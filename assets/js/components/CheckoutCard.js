/**
 * Firewall > Checkout protection (KAN-290), shown only when WooCommerce is active: the mode (off / watch only / on), what
 * the last 7 days would have done or did, the shop-wide brake with "End now", whether WooCommerce's own checkout rate limit
 * is on, and a popup with the limits. The mode and the limits are saved with the other firewall settings; the rest comes
 * from GET /firewall/checkout.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, LoadError, Modal, confirmAction } from './ui.js';
import { SelectRow, NumberRow } from './rows.js';
import { useStore } from '../store.js';
import { __, _n, sprintf } from '../i18n.js';

const MODES = [ 'off', 'shadow', 'on' ];

const modeNames = () => ( {
	off: __( 'Off', 'loyal-security' ),
	shadow: __( 'Watch only', 'loyal-security' ),
	on: __( 'On', 'loyal-security' ),
} );

const modeHints = () => ( {
	off: __( 'Nothing is counted and no checkout is refused.', 'loyal-security' ),
	shadow: __( 'Card payments are counted and the security log shows what would have been paused. No shopper is affected. Start here, and switch to On after you have looked at the counts below.', 'loyal-security' ),
	on: __( 'An address that looks like it is testing cards has card checkout paused for a while, and during a shop-wide run guests and customers who have not paid before pass a short browser check before they pay.', 'loyal-security' ),
} );

/** The limits, in the order the popup shows them: key, default, name, hint, unit. */
const limitFields = () => [
	[ 'checkout_identity_failures', 6, __( 'Failed payments from one address, with several emails', 'loyal-security' ), __( 'Failed card payments in an hour that pause an address when they also use the number of different billing emails below. Between 5 and 200.', 'loyal-security' ), __( 'failures', 'loyal-security' ) ],
	[ 'checkout_identities', 4, __( 'Different billing emails', 'loyal-security' ), __( 'How many different emails those failures must use. Between 3 and 50.', 'loyal-security' ), __( 'emails', 'loyal-security' ) ],
	[ 'checkout_failures', 10, __( 'Failed payments from one address, whatever the email', 'loyal-security' ), __( 'Failed card payments in an hour that pause an address. Between 10 and 200.', 'loyal-security' ), __( 'failures', 'loyal-security' ) ],
	[ 'checkout_attempts', 20, __( 'Unpaid attempts from one address', 'loyal-security' ), __( 'Card payments started but not paid within 30 minutes that pause an address. Between 10 and 500.', 'loyal-security' ), __( 'attempts', 'loyal-security' ) ],
	[ 'checkout_pause_minutes', 15, __( 'How long a pause lasts', 'loyal-security' ), __( 'Between 5 and 120 minutes.', 'loyal-security' ), __( 'minutes', 'loyal-security' ) ],
	[ 'checkout_brake_floor', 10, __( 'Fewest unpaid attempts that can start the brake', 'loyal-security' ), __( 'Across the whole shop in 30 minutes. Between 10 and 5000.', 'loyal-security' ), __( 'attempts', 'loyal-security' ) ],
	[ 'checkout_brake_multiplier', 4, __( 'Times more than usual that starts the brake', 'loyal-security' ), __( 'Compared with the usual number of unpaid attempts at this hour. Between 2 and 20.', 'loyal-security' ), __( 'times', 'loyal-security' ) ],
	[ 'checkout_brake_ratio', 50, __( 'Share of attempts that are unpaid', 'loyal-security' ), __( 'The brake starts only when at least this share of all attempts was not paid. Between 50 and 100.', 'loyal-security' ), '%' ],
	[ 'checkout_brake_minutes', 60, __( 'How long the brake lasts', 'loyal-security' ), __( 'Between 15 and 240 minutes.', 'loyal-security' ), __( 'minutes', 'loyal-security' ) ],
];

const clock = ( ts ) => new Date( ts * 1000 ).toLocaleTimeString( [], { hour: '2-digit', minute: '2-digit' } );

const proxyWarning = () => __( 'Checkout protection does not pause or check visitors who come through a proxy that is not trusted. If these are your proxies, add them under Trusted proxies first.', 'loyal-security' );

/**
 * @param {Object}      props
 * @param {Object|null} props.settings     The firewall settings as saved (null while loading).
 * @param {Function}    props.saveSettings ( patch ) => Promise<boolean>: saves the merged firewall settings, toasting its own error.
 */
export function CheckoutCard( { settings, saveSettings } ) {
	const store = useStore();
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( null );
	const [ busy, setBusy ] = useState( false );
	const [ limitsOpen, setLimitsOpen ] = useState( false );

	const load = () => api.get( '/firewall/checkout' ).then( ( d ) => { setData( d ); setError( null ); } )
		.catch( ( e ) => setError( e.message || __( 'Failed to load checkout protection.', 'loyal-security' ) ) );

	useEffect( () => { load(); }, [] );

	const mode = settings && MODES.includes( settings.checkout_guard_mode ) ? settings.checkout_guard_mode : 'shadow';
	const firewallOff = !! settings && false === settings.enabled;
	const counts = ( data && data.counts ) || { would_pause: 0, paused: 0, would_brake: 0, brake_on: 0 };
	const peers = ( data && data.proxy_peers ) || [];
	const brake = ( data && data.brake ) || {};
	const auditOnly = !! settings && !! settings.detection_only;
	const shown = firewallOff ? 'off' : ( 'on' === mode && auditOnly ? 'shadow' : mode );
	const running = 'on' === shown && brake.ends_at * 1000 > Date.now();
	const held = ! running && brake.held_until * 1000 > Date.now();

	const changeMode = async ( next ) => {
		if ( next === mode ) return;
		if ( 'on' === next ) {
			const seen = sprintf(
				/* translators: 1: number of pauses, 2: number of brakes. */
				__( 'In the last 7 days, watch only recorded pauses that would have started: %1$d. Brakes that would have started: %2$d. With checkout protection on, card payments can be refused for a while, and guests and customers who have not paid before may be asked to pass a browser check.', 'loyal-security' ),
				counts.would_pause,
				counts.would_brake
			);
			const ok = await confirmAction( seen, {
				title: __( 'Switch checkout protection on?', 'loyal-security' ),
				confirmLabel: __( 'Switch on', 'loyal-security' ),
				consequence: peers.length ? proxyWarning() : undefined,
				danger: peers.length > 0,
			} );
			if ( ! ok ) return;
		}
		setBusy( true );
		const saved = await saveSettings( { checkout_guard_mode: next } );
		if ( saved ) {
			store.toast( sprintf( /* translators: %s: Off, Watch only or On. */ __( 'Checkout protection: %s.', 'loyal-security' ), modeNames()[ next ] ), 'success' );
			await load();
		}
		setBusy( false );
	};

	const endBrake = async () => {
		if ( ! await confirmAction( __( 'End the brake now? Guests and customers who have not paid before are no longer asked to pass the browser check, and the brake will not start again for one brake length.', 'loyal-security' ), { title: __( 'End the brake', 'loyal-security' ), confirmLabel: __( 'End now', 'loyal-security' ) } ) ) {
			return;
		}
		setBusy( true );
		try {
			const res = await api.post( '/firewall/checkout/end-brake', {} );
			store.toast( res.ended ? __( 'The checkout brake was ended.', 'loyal-security' ) : __( 'The brake had already ended.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
		await load();
		setBusy( false );
	};

	const tile = ( value, label ) => h( 'div', { className: 'ts-tile' },
		h( 'div', { className: 'ts-tile__value' }, String( value ) ),
		h( 'div', { className: 'ts-tile__label' }, label )
	);

	const rateLimit = () => {
		const state = data && data.wc_rate_limit;
		return h( 'p', { className: 'ts-hint ts-checkout__ratelimit' },
			h( 'strong', null, __( 'WooCommerce checkout rate limit:', 'loyal-security' ) + ' ' ),
			h( Badge, { tone: 'on' === state ? 'success' : 'neutral' }, 'on' === state ? __( 'On', 'loyal-security' ) : ( 'off' === state ? __( 'Off', 'loyal-security' ) : __( 'Unknown', 'loyal-security' ) ) ),
			' ',
			'off' === state && __( 'WooCommerce can also limit how often one visitor places an order. You can turn it on under WooCommerce, Settings, Advanced, Features.', 'loyal-security' )
		);
	};

	const body = () => {
		if ( error && ! data ) {
			return h( LoadError, { message: error, onRetry: load } );
		}
		if ( ! data || ! settings ) {
			return h( Spinner, null );
		}
		return h( Fragment, null,
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Card testing is a bot trying stolen cards at your checkout. This watches the outcome of card payments. Its browser check stops generic card-testing bots, not every attack, so keep your payment provider’s fraud tools on.', 'loyal-security' )
			),
			firewallOff && h( 'p', { className: 'ts-notice ts-notice--warning' }, __( 'The firewall is switched off, so checkout protection is not running.', 'loyal-security' ) ),
			running && h( 'div', { className: 'ts-notice ts-notice--warning ts-checkout__brake', role: 'status' },
				h( 'div', null,
					h( 'strong', null, __( 'The shop-wide brake is running.', 'loyal-security' ) ),
					h( 'div', null, sprintf(
						/* translators: 1: time the brake ends, 2: minutes left. */
						_n( 'It ends at %1$s (in %2$d minute). Until then guests and customers who have not paid before pass a short browser check when they pay by card.', 'It ends at %1$s (in %2$d minutes). Until then guests and customers who have not paid before pass a short browser check when they pay by card.', Math.max( 1, Math.ceil( ( brake.ends_at - Date.now() / 1000 ) / 60 ) ), 'loyal-security' ),
						clock( brake.ends_at ),
						Math.max( 1, Math.ceil( ( brake.ends_at - Date.now() / 1000 ) / 60 ) )
					) )
				),
				h( Button, { variant: 'danger', disabled: busy, onClick: endBrake }, __( 'End now', 'loyal-security' ) )
			),
			held && h( 'p', { className: 'ts-notice ts-notice--info', role: 'status' }, sprintf(
				/* translators: %s: time of day. */
				__( 'You ended the brake. A new one will not start before %s.', 'loyal-security' ),
				clock( brake.held_until )
			) ),
			auditOnly && ! firewallOff && 'on' === mode && h( 'p', { className: 'ts-notice ts-notice--warning', role: 'status' }, __( 'The firewall is in Audit mode, so checkout protection only watches.', 'loyal-security' ) ),
			h( SelectRow, {
				id: 'firewall.checkout_guard_mode',
				label: __( 'Mode', 'loyal-security' ),
				hint: modeHints()[ mode ],
				value: mode,
				options: MODES.map( ( m ) => [ m, modeNames()[ m ] ] ),
				onCommit: changeMode,
			} ),
			peers.length > 0 && h( 'div', { className: 'ts-notice ts-notice--warning ts-checkout__proxies', role: 'alert' },
				h( 'strong', null, __( 'Visitors reach this site through proxies that are not trusted:', 'loyal-security' ) + ' ' ),
				h( 'code', null, peers.join( ', ' ) ),
				h( 'div', null, proxyWarning() ),
				h( 'a', { href: '#/settings?highlight=firewall.trusted_proxies' }, __( 'Open Trusted proxies', 'loyal-security' ) )
			),
			h( 'h4', { className: 'ts-checkout__heading' }, __( 'Last 7 days', 'loyal-security' ) ),
			h( 'div', { className: 'ts-tiles ts-tiles--four' },
				tile( counts.would_pause, __( 'Would have paused', 'loyal-security' ) ),
				tile( counts.paused, __( 'Paused', 'loyal-security' ) ),
				tile( counts.would_brake, __( 'Brake would have started', 'loyal-security' ) ),
				tile( counts.brake_on, __( 'Brake started', 'loyal-security' ) )
			),
			h( 'p', { className: 'ts-hint' },
				__( 'A pause is counted once per address, a brake once each time it starts. The details are in the security log.', 'loyal-security' ) + ' ',
				h( 'a', { href: '#/logs' }, __( 'Open the security log', 'loyal-security' ) )
			),
			rateLimit()
		);
	};

	return h( Fragment, null,
		h( Card, {
			id: 'ts-checkout-protection',
			className: 'ts-checkout',
			title: __( '🛒 Checkout protection', 'loyal-security' ),
			actions: data && settings && h( Fragment, null,
				h( Badge, { tone: 'off' === shown ? 'neutral' : ( 'on' === shown ? 'success' : 'info' ) }, modeNames()[ shown ] ),
				h( Button, { variant: 'secondary', onClick: () => setLimitsOpen( true ) }, __( 'Limits', 'loyal-security' ) )
			),
		}, body() ),
		limitsOpen && settings && h( Modal, { open: true, onClose: () => setLimitsOpen( false ), title: __( 'Checkout protection limits', 'loyal-security' ), icon: '🛒', size: 'lg' },
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'The limits are doubled for an address real customers are behind and for a signed-in customer who has bought before. Nothing here bans anyone: a pause only affects card checkout and ends by itself. A value outside its range is brought back inside it.', 'loyal-security' )
			),
			limitFields().map( ( [ key, fallback, label, hint, suffix ] ) => h( NumberRow, {
				key,
				id: 'firewall.' + key,
				label,
				hint,
				suffix,
				value: settings[ key ] ?? fallback,
				onCommit: ( v ) => saveSettings( { [ key ]: v } ),
			} ) )
		)
	);
}
