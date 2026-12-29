/**
 * Firewall > Password guessing across many addresses (credential stuffing): the mode (off / watch only / on), what the
 * last 7 days would have done or did, and a popup with the limits. The mode and the limits are saved with the other
 * firewall settings; the rest comes from GET /firewall/login-stuffing.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, LoadError, Modal, confirmAction } from './ui.js';
import { SelectRow, NumberRow } from './rows.js';
import { useStore } from '../store.js';
import { __, sprintf } from '../i18n.js';

const MODES = [ 'off', 'shadow', 'on' ];

const modeNames = () => ( {
	off: __( 'Off', 'loyal-security' ),
	shadow: __( 'Watch only', 'loyal-security' ),
	on: __( 'On', 'loyal-security' ),
} );

const modeHints = () => ( {
	off: __( 'Nothing is counted and nobody is asked anything.', 'loyal-security' ),
	shadow: __( 'Failed sign-ins are counted and the security log shows when verification would have started. Nobody is affected.', 'loyal-security' ),
	on: __( 'When one account or the whole site is being guessed at, sign-ins pass a quick check for a while. No account is locked.', 'loyal-security' ),
} );

/** The limits, in the order the popup shows them: key, default, name, hint, unit. */
const limitFields = () => [
	[ 'login_stuffing_account_failures', 10, __( 'Failed sign-ins on one account in an hour', 'loyal-security' ), __( 'From at least 3 different addresses. Between 10 and 200.', 'loyal-security' ), __( 'failures', 'loyal-security' ) ],
	[ 'login_stuffing_site_failures', 50, __( 'Failed sign-ins across the site in 10 minutes', 'loyal-security' ), __( 'From at least 5 different addresses. Between 20 and 5000.', 'loyal-security' ), __( 'failures', 'loyal-security' ) ],
	[ 'login_stuffing_minutes', 30, __( 'How long verification lasts', 'loyal-security' ), __( 'Between 5 and 240 minutes.', 'loyal-security' ), __( 'minutes', 'loyal-security' ) ],
];

/**
 * @param {Object}      props
 * @param {Object|null} props.settings     The firewall settings as saved (null while loading).
 * @param {Function}    props.saveSettings ( patch ) => Promise<boolean>: saves the merged firewall settings, toasting its own error.
 */
export function StuffingCard( { settings, saveSettings } ) {
	const store = useStore();
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( null );
	const [ limitsOpen, setLimitsOpen ] = useState( false );

	const load = () => api.get( '/firewall/login-stuffing' ).then( ( d ) => { setData( d ); setError( null ); } )
		.catch( ( e ) => setError( e.message || __( 'Failed to load sign-in protection.', 'loyal-security' ) ) );

	useEffect( () => { load(); }, [] );

	const mode = settings && MODES.includes( settings.login_stuffing_mode ) ? settings.login_stuffing_mode : 'shadow';
	const firewallOff = !! settings && false === settings.enabled;
	const auditOnly = !! settings && !! settings.detection_only;
	const shown = firewallOff ? 'off' : ( 'on' === mode && auditOnly ? 'shadow' : mode );
	const counts = ( data && data.counts ) || { would_verify: 0, verify_on: 0 };
	const running = 'on' === shown && !! data && data.ends_at * 1000 > Date.now();

	const changeMode = async ( next ) => {
		if ( next === mode ) return;
		if ( 'on' === next && ! await confirmAction(
			sprintf(
				/* translators: %d: number of times. */
				__( 'In the last 7 days, watch only recorded this many times when verification would have started: %d. With it on, sign-ins may be asked to pass a check for a while.', 'loyal-security' ),
				counts.would_verify
			),
			{ title: __( 'Switch sign-in verification on?', 'loyal-security' ), confirmLabel: __( 'Switch on', 'loyal-security' ) }
		) ) {
			return;
		}
		if ( await saveSettings( { login_stuffing_mode: next } ) ) {
			store.toast( sprintf( /* translators: %s: Off, Watch only or On. */ __( 'Password guessing protection: %s.', 'loyal-security' ), modeNames()[ next ] ), 'success' );
			await load();
		}
	};

	const tile = ( value, label ) => h( 'div', { className: 'ts-tile' },
		h( 'div', { className: 'ts-tile__value' }, String( value ) ),
		h( 'div', { className: 'ts-tile__label' }, label )
	);

	const body = () => {
		if ( error && ! data ) {
			return h( LoadError, { message: error, onRetry: load } );
		}
		if ( ! data || ! settings ) {
			return h( Spinner, null );
		}
		return h( Fragment, null,
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'Attackers try leaked passwords from many addresses at once, so that no single address reaches the lockout. This watches failed sign-ins on the WordPress and WooCommerce My Account forms. Two-factor sign-in remains the strongest protection for an account.', 'loyal-security' )
			),
			firewallOff && h( 'p', { className: 'ts-notice ts-notice--warning' }, __( 'The firewall is switched off, so this is not running.', 'loyal-security' ) ),
			auditOnly && ! firewallOff && 'on' === mode && h( 'p', { className: 'ts-notice ts-notice--warning', role: 'status' }, __( 'The firewall is in Audit mode, so this only watches.', 'loyal-security' ) ),
			running && h( 'p', { className: 'ts-notice ts-notice--warning', role: 'status' }, sprintf(
				/* translators: %s: time of day. */
				__( 'Sign-ins across the site need verification until %s.', 'loyal-security' ),
				new Date( data.ends_at * 1000 ).toLocaleTimeString( [], { hour: '2-digit', minute: '2-digit' } )
			) ),
			h( SelectRow, {
				id: 'firewall.login_stuffing_mode',
				label: __( 'Mode', 'loyal-security' ),
				hint: modeHints()[ mode ],
				value: mode,
				options: MODES.map( ( m ) => [ m, modeNames()[ m ] ] ),
				onCommit: changeMode,
			} ),
			h( 'p', { className: 'ts-hint' }, data.captcha
				? __( 'Your sign-in forms already carry the CAPTCHA, which is the verification used.', 'loyal-security' )
				: __( 'The verification used is a short automatic browser check. It stops generic bots, not every attack.', 'loyal-security' )
			),
			h( 'h4', { className: 'ts-checkout__heading' }, __( 'Last 7 days', 'loyal-security' ) ),
			h( 'div', { className: 'ts-tiles' },
				tile( counts.would_verify, __( 'Would have started', 'loyal-security' ) ),
				tile( counts.verify_on, __( 'Verification started', 'loyal-security' ) )
			),
			h( 'p', { className: 'ts-hint' }, h( 'a', { href: '#/logs' }, __( 'Open the security log', 'loyal-security' ) ) )
		);
	};

	return h( Fragment, null,
		h( Card, {
			id: 'ts-login-stuffing',
			className: 'ts-checkout',
			title: __( '🔑 Password guessing across many addresses', 'loyal-security' ),
			actions: data && settings && h( Fragment, null,
				h( Badge, { tone: 'off' === shown ? 'neutral' : ( 'on' === shown ? 'success' : 'info' ) }, modeNames()[ shown ] ),
				h( Button, { variant: 'secondary', onClick: () => setLimitsOpen( true ) }, __( 'Limits', 'loyal-security' ) )
			),
		}, body() ),
		limitsOpen && settings && h( Modal, { open: true, onClose: () => setLimitsOpen( false ), title: __( 'Password guessing limits', 'loyal-security' ), icon: '🔑', size: 'lg' },
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				__( 'A person who mistypes a password a few times stays far below these. A browser that has signed in to an account before is never asked. A value outside its range is brought back inside it.', 'loyal-security' )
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
