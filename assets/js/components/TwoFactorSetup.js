/**
 * Two-factor setup + session management panel.
 */
import { h, useState, useEffect, useRef, Fragment } from '../el.js';
import { api, saveFile } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, LoadError, Toggle, Modal, confirmAction } from './ui.js';
import { useStore } from '../store.js';
import { __, _n, sprintf, interpolate } from '../i18n.js';

/** A role's translated display name (WordPress's own, passed in by Core\\Assets); the slug otherwise. */
function roleName( slug ) {
	const names = ( window.LoyalSecurity && window.LoyalSecurity.roles ) || {};
	return names[ slug ] || String( slug ).charAt( 0 ).toUpperCase() + String( slug ).slice( 1 );
}

/**
 * Renders a QR code SVG into a container div using the globally loaded qrcode-generator.
 * Falls back to nothing if the library didn't load.
 */
function QrCode( { uri } ) {
	const ref = useRef( null );
	useEffect( () => {
		if ( ! ref.current || ! window.qrcode ) return;
		try {
			const qr = window.qrcode( 0, 'M' ); // type=0 auto-size, error level M
			qr.addData( uri );
			qr.make();
			ref.current.innerHTML = qr.createSvgTag( 5, 8 );
		} catch ( e ) {
			// silent — manual key is still shown
		}
	}, [ uri ] );
	return h( 'div', { ref, className: 'ts-qrcode', 'aria-label': __( 'QR code for authenticator app setup', 'loyal-security' ) } );
}

/**
 * Lists the devices the user has chosen to trust for 30 days after a successful 2FA
 * verification, with per-device and bulk revocation. Revoking drops the trust token so the
 * next sign-in from that device requires 2FA again.
 */
function TrustedDevices() {
	const store = useStore();
	const [ devices, setDevices ] = useState( null );
	const [ busy, setBusy ]       = useState( '' );

	const load = () => api.get( '/auth/trusted-devices' )
		.then( ( d ) => setDevices( ( d && d.devices ) || [] ) )
		.catch( ( e ) => { setDevices( [] ); store.toast( e.message, 'error' ); } );

	useEffect( () => { load(); }, [] );

	const revoke = async ( hash ) => {
		setBusy( hash );
		try {
			await api.del( '/auth/trusted-devices/' + encodeURIComponent( hash ) );
			store.toast( __( 'Device revoked.', 'loyal-security' ), 'success' );
			await load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const revokeAll = async () => {
		if ( ! devices || ! devices.length ) return;
		if ( ! await confirmAction( __( 'Revoke trust for every device? Each will require 2FA again on the next sign-in.', 'loyal-security' ) ) ) return;
		setBusy( 'all' );
		try {
			// Revoke one-by-one (no bulk endpoint).
			for ( const d of devices ) {
				await api.del( '/auth/trusted-devices/' + encodeURIComponent( d.token_hash ) );
			}
			store.toast( __( 'All devices revoked.', 'loyal-security' ), 'success' );
			await load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
			load();
		} finally {
			setBusy( '' );
		}
	};

	return h( Card, {
		title: __( 'Trusted Devices', 'loyal-security' ),
		actions: devices && devices.length
			? h( Button, { variant: 'danger', disabled: !! busy, onClick: revokeAll }, busy === 'all' ? __( 'Revoking…', 'loyal-security' ) : __( 'Revoke all', 'loyal-security' ) )
			: null,
	},
		devices === null
			? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
			: devices.length === 0
				? h( EmptyState, { icon: '📵', title: __( 'No trusted devices', 'loyal-security' ), hint: __( 'Devices you choose to trust after 2FA verification will appear here.', 'loyal-security' ) } )
				: h( 'table', { className: 'ts-table' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Device', 'loyal-security' ) ), h( 'th', null, __( 'Trusted', 'loyal-security' ) ), h( 'th', null, __( 'Expires', 'loyal-security' ) ), h( 'th', null, '' )
						) ),
						h( 'tbody', null, devices.map( ( d ) =>
							h( 'tr', { key: d.token_hash },
								h( 'td', { className: 'ts-uri', title: d.user_agent }, d.user_agent || __( 'Unknown device', 'loyal-security' ) ),
								h( 'td', null, fmtDate( d.issued_at ) ),
								h( 'td', null, fmtDate( d.expires_at ) ),
								h( 'td', null, h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => revoke( d.token_hash ) }, busy === d.token_hash ? __( 'Revoking…', 'loyal-security' ) : __( 'Revoke', 'loyal-security' ) ) )
							)
						) )
				  )
	);
}

/**
 * Admin-wide view across every user's trusted devices — distinct from TrustedDevices above,
 * which is scoped to the current user's own for self-service. Every viewer of this page already
 * has manage_loyal_security (the page itself is gated on it), so no extra client-side
 * capability check is needed here; the REST endpoints enforce it server-side regardless.
 * Exists so a compromised device can be revoked immediately by whoever finds it, without first
 * tracking down which specific user account trusted it.
 */
function AllTrustedDevicesCard() {
	const store = useStore();
	const [ devices, setDevices ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ query, setQuery ] = useState( '' );
	const [ roleFilter, setRoleFilter ] = useState( '' );

	const load = () => api.get( '/auth/trusted-devices-admin' )
		.then( ( d ) => setDevices( ( d && d.devices ) || [] ) )
		.catch( ( e ) => { setDevices( [] ); store.toast( e.message, 'error' ); } );
	useEffect( () => { load(); }, [] );

	const revoke = async ( userId, hash ) => {
		const key = userId + ':' + hash;
		setBusy( key );
		try {
			await api.del( '/auth/trusted-devices-admin/' + userId + '/' + encodeURIComponent( hash ) );
			store.toast( __( 'Device revoked.', 'loyal-security' ), 'success' );
			await load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const allRoles = devices
		? Array.from( new Set( devices.flatMap( ( d ) => d.roles ) ) ).sort()
		: [];

	const q = query.trim().toLowerCase();
	const filtered = ( devices || [] ).filter( ( d ) => {
		if ( roleFilter && ! d.roles.includes( roleFilter ) ) return false;
		if ( ! q ) return true;
		return d.login.toLowerCase().includes( q ) || d.display_name.toLowerCase().includes( q );
	} );

	return h( Card, { title: __( 'All Trusted Devices', 'loyal-security' ), actions: h( Badge, { tone: 'neutral' }, sprintf( /* translators: %s: number of devices. */ __( '%s total', 'loyal-security' ), ( devices || [] ).length ) ) },
		h( 'p', { className: 'ts-muted' }, __( 'Every device any user on this site has chosen to trust after 2FA verification. Revoke one immediately if it\'s lost, stolen, or otherwise compromised.', 'loyal-security' ) ),
		devices === null
			? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
			: h( Fragment, null,
				h( 'div', { className: 'ts-actions-row', style: { marginBottom: '10px', gap: '8px' } },
					h( 'input', {
						type: 'text', placeholder: __( 'Search username or name…', 'loyal-security' ),
						value: query, onChange: ( e ) => setQuery( e.target.value ),
						style: { flex: '1 1 200px' },
					} ),
					allRoles.length > 1 && h( 'select', {
						value: roleFilter, onChange: ( e ) => setRoleFilter( e.target.value ),
					},
						h( 'option', { value: '' }, __( 'All roles', 'loyal-security' ) ),
						allRoles.map( ( r ) => h( 'option', { key: r, value: r }, roleName( r ) ) )
					)
				),
				filtered.length === 0
					? h( EmptyState, { icon: '📵', title: __( 'No matching devices', 'loyal-security' ), hint: devices.length ? __( 'Try a different search or role filter.', 'loyal-security' ) : __( 'No user on this site has a trusted device yet.', 'loyal-security' ) } )
					: h( 'table', { className: 'ts-table', style: { width: '100%' } },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'User', 'loyal-security' ) ), h( 'th', null, __( 'Roles', 'loyal-security' ) ), h( 'th', null, __( 'Device', 'loyal-security' ) ), h( 'th', null, __( 'Trusted', 'loyal-security' ) ), h( 'th', null, __( 'Expires', 'loyal-security' ) ), h( 'th', null, '' )
						) ),
						h( 'tbody', null, filtered.map( ( d ) => h( 'tr', { key: d.user_id + ':' + d.token_hash },
							h( 'td', null, d.display_name, h( 'br', null ), h( 'span', { className: 'ts-muted' }, '@' + d.login ) ),
							h( 'td', null, d.roles.map( roleName ).join( ', ' ) ),
							h( 'td', { className: 'ts-uri', title: d.user_agent }, d.user_agent || __( 'Unknown device', 'loyal-security' ) ),
							h( 'td', null, fmtDate( d.issued_at ) ),
							h( 'td', null, fmtDate( d.expires_at ) ),
							h( 'td', null, h( Button, {
								variant: 'danger', disabled: busy === ( d.user_id + ':' + d.token_hash ),
								onClick: () => revoke( d.user_id, d.token_hash ),
							}, busy === ( d.user_id + ':' + d.token_hash ) ? __( 'Revoking…', 'loyal-security' ) : __( 'Revoke', 'loyal-security' ) ) )
						) ) )
					)
			)
	);
}

const RESERVED_SLUGS = [
	'', 'wp-admin', 'wp-login', 'wp-login.php', 'wp-content', 'wp-includes', 'wp-json',
	'xmlrpc.php', 'feed', 'comments', 'embed', 'admin', 'login', 'favicon.ico', 'robots.txt',
	'sitemap.xml', 'wp-cron.php',
];

/** Standard WP roles offered for enforcement — matches the default force_2fa_roles set. */
const FORCE_2FA_ROLE_OPTIONS = [ 'administrator', 'editor', 'author', 'contributor', 'subscriber' ];

/**
 * Site-wide policy: require 2FA enrollment for the selected roles, not just whoever has
 * opted in personally. Surfaced here (not only in the generic Settings page) because this is
 * exactly what the dashboard's "Enforce two-factor authentication" health-score item checks —
 * a visitor who already enrolled themselves and lands on this page from that recommendation
 * should find the actual control right here, not just the tooling for their own account. The
 * same setting (auth.force_2fa / auth.force_2fa_roles) still appears in Settings too, for
 * anyone who prefers managing every module from one place.
 */
function ForceTwoFactorCard( { onSaved } ) {
	const store = useStore();
	const [ loaded, setLoaded ] = useState( false );
	const [ enabled, setEnabled ] = useState( false );
	const [ roles, setRoles ] = useState( [] );
	const [ graceDays, setGraceDays ] = useState( 7 );
	const [ busy, setBusy ] = useState( false );

	const load = () => api.get( '/settings' )
		.then( ( all ) => {
			const auth = ( all && all.auth ) || {};
			setEnabled( !! auth.force_2fa );
			setRoles( Array.isArray( auth.force_2fa_roles ) ? auth.force_2fa_roles : [] );
			setGraceDays( Number.isFinite( auth.force_2fa_grace_days ) ? auth.force_2fa_grace_days : 7 );
		} )
		.catch( ( e ) => store.toast( e.message, 'error' ) )
		.finally( () => setLoaded( true ) );
	useEffect( () => { load(); }, [] );

	const save = async ( next ) => {
		setBusy( true );
		try {
			await api.post( '/settings/auth', next );
			store.toast( __( 'Saved.', 'loyal-security' ), 'success' );
			if ( onSaved ) {
				onSaved();
			}
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const toggle = ( checked ) => {
		setEnabled( checked );
		save( { force_2fa: checked } );
	};

	const toggleRole = ( role, checked ) => {
		const next = checked ? [ ...roles, role ] : roles.filter( ( r ) => r !== role );
		setRoles( next );
		save( { force_2fa_roles: next } );
	};

	const saveGraceDays = () => {
		const days = Math.max( 0, parseInt( graceDays, 10 ) || 0 );
		setGraceDays( days );
		save( { force_2fa_grace_days: days } );
	};

	if ( ! loaded ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	return h( Card, {
		title: __( 'Enforce Two-Factor Authentication', 'loyal-security' ),
		actions: h( Badge, { tone: enabled ? 'success' : 'neutral' }, enabled ? __( 'Enforced', 'loyal-security' ) : __( 'Not enforced', 'loyal-security' ) ),
	},
		h( 'p', null, __( 'Requires the selected roles to enroll 2FA before they can do anything else — the single most effective login defence. This is separate from your own enrollment above: it applies to every account with a matching role, not just yours.', 'loyal-security' ) ),
		h( Toggle, {
			checked: enabled,
			disabled: busy,
			onChange: toggle,
			label: enabled ? __( 'Enforced for the roles below', 'loyal-security' ) : __( 'Not enforced', 'loyal-security' ),
		} ),
		enabled && h( 'div', { className: 'ts-actions-row', style: { flexWrap: 'wrap', marginTop: '10px' } },
			FORCE_2FA_ROLE_OPTIONS.map( ( role ) => h( 'label', { key: role, style: { display: 'flex', alignItems: 'center', gap: '6px', marginRight: '14px' } },
				h( 'input', {
					type: 'checkbox',
					checked: roles.includes( role ),
					disabled: busy,
					onChange: ( e ) => toggleRole( role, e.target.checked ),
				} ),
				roleName( role )
			) )
		),
		enabled && h( 'div', { style: { marginTop: '16px', paddingTop: '14px', borderTop: '1px solid var(--ts-border)' } },
			h( 'label', { htmlFor: 'ts-2fa-grace-days', style: { display: 'block', fontWeight: 600, marginBottom: '4px' } }, __( 'Grace period', 'loyal-security' ) ),
			h( 'p', { className: 'ts-muted', style: { marginTop: 0, marginBottom: '8px' } },
				__( 'A newly-enforced user gets this many days, with dismissible reminders, before being redirected and blocked. Doesn’t affect deadlines already given out — see the roll-out list below to extend anyone individually.', 'loyal-security' ) ),
			h( 'div', { style: { display: 'flex', alignItems: 'center', gap: '8px' } },
				h( 'input', {
					id: 'ts-2fa-grace-days', type: 'number', min: 0, max: 90, style: { width: '80px' },
					value: graceDays, disabled: busy,
					onChange: ( e ) => setGraceDays( e.target.value ),
				} ),
				h( 'span', null, __( 'days', 'loyal-security' ) ),
				h( Button, { variant: 'ghost', disabled: busy, onClick: saveGraceDays }, __( 'Save', 'loyal-security' ) )
			)
		)
	);
}

/**
 * Roll-out status for every user currently subject to force_2fa but not yet enrolled — how
 * many days they have left (or that they're already past their deadline), with a per-user
 * "extend" action for an admin to grant more time without changing the site-wide default.
 *
 * The list is also empty when nobody has to use 2FA, so the policy is read too: an empty list alone says nothing
 * about who has it. `version` changes when the policy is saved on this page.
 */
export function GracePeriodRolloutCard( { version = 0 } ) {
	const store = useStore();
	const [ loaded, setLoaded ] = useState( false );
	const [ required, setRequired ] = useState( false );
	const [ loadError, setLoadError ] = useState( '' );
	const [ rows, setRows ] = useState( [] );
	const [ busyId, setBusyId ] = useState( 0 );

	const lastLoad = useRef( 0 );
	const load = () => {
		// Several policy changes in a row: only the newest answer counts.
		const mine = ++lastLoad.current;
		return Promise.all( [ api.get( '/settings' ), api.get( '/auth/2fa-grace' ) ] ).then( ( [ all, r ] ) => {
			if ( mine !== lastLoad.current ) {
				return;
			}
			const auth = ( all && all.auth ) || {};
			setRequired( false !== auth.enabled && !! auth.force_2fa && Array.isArray( auth.force_2fa_roles ) && auth.force_2fa_roles.length > 0 );
			setRows( Array.isArray( r ) ? r : [] );
			setLoadError( '' );
			setLoaded( true );
		} ).catch( ( e ) => {
			if ( mine === lastLoad.current ) {
				setLoadError( ( e && e.message ) || __( 'Something went wrong loading this data.', 'loyal-security' ) );
				setLoaded( true );
			}
		} );
	};
	useEffect( () => { load(); }, [ version ] );

	const extend = async ( userId ) => {
		setBusyId( userId );
		try {
			await api.post( '/auth/2fa-grace/extend', { user_id: userId, days: 7 } );
			store.toast( __( 'Extended by 7 days.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusyId( 0 );
		}
	};

	const enforceNow = async ( userId, name ) => {
		if ( ! await confirmAction( sprintf( /* translators: %s: user's display name. */ __( 'End %s’s grace period now? Their next admin page load will redirect them to enroll.', 'loyal-security' ), name ) ) ) return;
		setBusyId( userId );
		try {
			await api.post( '/auth/2fa-grace/enforce', { user_id: userId } );
			store.toast( __( 'Enforced immediately.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusyId( 0 );
		}
	};

	if ( ! loaded ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	if ( loadError ) {
		return h( Card, { title: __( 'Roll-out status', 'loyal-security' ) }, h( LoadError, { message: loadError, onRetry: load } ) );
	}
	if ( ! required ) {
		return h( Card, { title: __( 'Roll-out status', 'loyal-security' ), actions: h( Badge, { tone: 'neutral' }, __( 'Not enforced', 'loyal-security' ) ) },
			h( EmptyState, { icon: '🔓', title: __( 'Two-factor is optional on this site', 'loyal-security' ), hint: __( 'Nobody is required to set it up. When you require it for a role, the users who still have to do it are listed here.', 'loyal-security' ) } )
		);
	}

	return h( Card, { title: __( 'Roll-out status', 'loyal-security' ), actions: h( Badge, { tone: rows.length ? 'warning' : 'success' }, sprintf( /* translators: %s: number of users. */ __( '%s pending', 'loyal-security' ), rows.length ) ) },
		rows.length === 0
			? h( EmptyState, { icon: '✅', title: __( 'Nobody is waiting', 'loyal-security' ), hint: __( 'Every user in a role that requires two-factor has set it up.', 'loyal-security' ) } )
			: h( 'table', { className: 'ts-table', style: { width: '100%' } },
				h( 'thead', null, h( 'tr', null,
					h( 'th', null, __( 'User', 'loyal-security' ) ), h( 'th', null, __( 'Roles', 'loyal-security' ) ), h( 'th', null, __( 'Status', 'loyal-security' ) ), h( 'th', { colSpan: 2 }, __( 'Actions', 'loyal-security' ) )
				) ),
				h( 'tbody', null, rows.map( ( r ) => h( 'tr', { key: r.id },
					h( 'td', null, r.name, h( 'br', null ), h( 'span', { className: 'ts-muted' }, '@' + r.login ) ),
					h( 'td', null, r.roles.map( roleName ).join( ', ' ) ),
					h( 'td', null, r.enforced
						? h( Badge, { tone: 'danger' }, __( 'Enforced now', 'loyal-security' ) )
						: h( Badge, { tone: 'warning' }, sprintf( /* translators: %s: number of days. */ _n( '%s day left', '%s days left', r.remaining_days, 'loyal-security' ), r.remaining_days ) )
					),
					h( 'td', null, h( Button, {
						variant: 'default', disabled: busyId === r.id,
						onClick: () => extend( r.id ),
					}, busyId === r.id ? __( 'Extending…', 'loyal-security' ) : __( '+7 days', 'loyal-security' ) ) ),
					h( 'td', null, r.enforced
						? null
						: h( Button, {
							variant: 'danger', disabled: busyId === r.id,
							onClick: () => enforceNow( r.id, r.name ),
						}, busyId === r.id ? __( 'Enforcing…', 'loyal-security' ) : __( 'Enforce now', 'loyal-security' ) )
					)
				) ) )
			)
	);
}

/**
 * Hides wp-login.php behind a custom slug. Opt-in and deployed with a self-test +
 * auto-rollback on the server side (LoginUrlInstaller), so a save that fails verification
 * never leaves the site unable to log in — see the "how recovery works" hint below the form.
 */
function LoginUrlCard() {
	const store = useStore();
	const [ status, setStatus ] = useState( null );
	const [ slug, setSlug ] = useState( '' );
	const [ busy, setBusy ] = useState( '' );
	const [ error, setError ] = useState( '' );
	const [ result, setResult ] = useState( null );
	// Nginx pre-save step: the generated rules for `rulesFor`, which variant is shown, and
	// whether the admin has copied or downloaded that exact text (Save stays off until then).
	const [ rules, setRules ] = useState( null );
	const [ rulesFor, setRulesFor ] = useState( '' );
	const [ variant, setVariant ] = useState( '' );
	const [ exported, setExported ] = useState( false );
	const [ failedNginx, setFailedNginx ] = useState( false );

	const load = () => api.get( '/auth/login-url' ).then( ( d ) => {
		setStatus( d );
		setSlug( d.slug || '' );
		setVariant( ( v ) => v || d.nginx_variant || 'proxy' );
	} ).catch( ( e ) => store.toast( e.message, 'error' ) );
	useEffect( () => { load(); }, [] );

	const isNginx = !! status && 'nginx' === status.server;
	const rulesText = rules && rules[ variant ] ? rules[ variant ] : '';
	const fileName = ( status && status.nginx_filename ) || 'loyal-security-login-nginx.conf';
	const recoveryLine = ( status && status.recovery ) || "define( 'LOYALSEC_DISABLE_LOGIN_URL', true );";

	const resetRules = () => { setRules( null ); setRulesFor( '' ); setExported( false ); };

	const showRules = async () => {
		const value = slug.trim().toLowerCase();
		const problem = validate( value );
		if ( problem ) { setError( problem ); return; }
		setError( '' );
		setBusy( 'rules' );
		try {
			const d = await api.get( '/auth/login-url', { slug: value } );
			setRules( d.nginx_rules || null );
			setRulesFor( d.proposed || value );
			setExported( false );
		} catch ( e ) {
			setError( e.message );
		} finally {
			setBusy( '' );
		}
	};

	const copyRules = async () => {
		let ok = false;
		try {
			if ( navigator.clipboard && window.isSecureContext ) {
				await navigator.clipboard.writeText( rulesText );
				ok = true;
			}
		} catch ( e ) {
			ok = false;
		}
		if ( ! ok ) {
			// Plain-http admin or a blocked Clipboard API: select-and-copy fallback.
			const ta = document.createElement( 'textarea' );
			ta.value = rulesText;
			ta.setAttribute( 'readonly', '' );
			ta.style.position = 'fixed';
			ta.style.opacity = '0';
			document.body.appendChild( ta );
			ta.select();
			try { ok = document.execCommand( 'copy' ); } catch ( e ) { ok = false; }
			ta.remove();
		}
		if ( ok ) {
			setExported( true );
			store.toast( __( 'Copied.', 'loyal-security' ), 'success' );
		} else {
			store.toast( __( 'Could not copy automatically. Use Download instead.', 'loyal-security' ), 'error' );
		}
	};

	const downloadRules = () => {
		saveFile( fileName, rulesText, 'text/plain' );
		setExported( true );
	};

	const validate = ( value ) => {
		if ( value.length < 3 || value.length > 64 || ! /^[a-z0-9-]+$/.test( value ) ) {
			return __( 'Use 3–64 letters, numbers, or hyphens.', 'loyal-security' );
		}
		if ( RESERVED_SLUGS.includes( value ) ) {
			return __( 'That slug is reserved — choose another.', 'loyal-security' );
		}
		return '';
	};

	const enable = async () => {
		const value = slug.trim().toLowerCase();
		const problem = validate( value );
		if ( problem ) { setError( problem ); return; }
		// Nginx: the rules for this exact slug must have been shown and copied/downloaded.
		if ( isNginx && ( rulesFor !== value || ! exported ) ) {
			setError( __( 'Copy or download the Nginx rules for this address first.', 'loyal-security' ) );
			return;
		}
		setError( '' );
		setFailedNginx( false );
		setBusy( 'enable' );
		try {
			const res = await api.post( '/auth/login-url', { enabled: true, slug: value, nginx_variant: isNginx ? variant : undefined } );
			setResult( res );
			resetRules();
			store.toast( __( 'Custom login URL verified and active.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			// A failed self-test (e.g. no mod_rewrite) still carries the manual Nginx snippet
			// in the error's data — show it instead of leaving the admin with only a bare
			// error. On Nginx the rules are already on screen, so say what state the site is in.
			setResult( ! isNginx && e.data && e.data.nginx_snippet ? { nginx_snippet: e.data.nginx_snippet } : null );
			setFailedNginx( isNginx );
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const disable = async () => {
		if ( ! await confirmAction( __( 'Disable the custom login URL and restore /wp-login.php?', 'loyal-security' ), { confirmLabel: __( 'Disable', 'loyal-security' ) } ) ) return;
		setBusy( 'disable' );
		try {
			await api.post( '/auth/login-url', { enabled: false } );
			setResult( null );
			store.toast( __( 'Custom login URL disabled.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	if ( ! status ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	return h( Card, {
		title: __( 'Custom Login URL', 'loyal-security' ),
		actions: h( Badge, { tone: status.enabled ? 'success' : 'neutral' }, status.enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ) ),
	},
		h( 'p', null, __( 'Moves the login form off the well-known /wp-login.php path so automated brute-force bots can\'t find it. Logout links and emailed password-reset links keep working on the original path.', 'loyal-security' ) ),

		status.enabled && h( 'p', null, __( 'Current login URL:', 'loyal-security' ), ' ', h( 'code', null, status.url ), ' ',
			h( Button, { variant: 'ghost', onClick: () => { navigator.clipboard && navigator.clipboard.writeText( status.url ); store.toast( __( 'Copied.', 'loyal-security' ), 'success' ); } }, __( 'Copy', 'loyal-security' ) )
		),

		! status.enabled && isNginx && h( 'p', { className: 'ts-notice ts-notice--warn' },
			__( 'This site runs on Nginx, which ignores .htaccess. The new address only works after you add a rule to the Nginx configuration and reload Nginx. Without that rule the new address returns 404 while /wp-login.php is blocked, which locks you out. So: show the rules, copy or download them, add them to the server and reload Nginx, then click Enable. Loyal Security tests the new address before switching on and changes nothing if the test fails.', 'loyal-security' )
		),

		! status.enabled && h( 'div', { className: 'ts-actions-row' },
			h( 'input', {
				id: 'ts-login-slug', name: 'login_slug',
				type: 'text', placeholder: __( 'e.g. my-secret-login', 'loyal-security' ), value: slug,
				'aria-label': __( 'Login URL slug', 'loyal-security' ),
				onChange: ( e ) => { setSlug( e.target.value ); setError( '' ); if ( rules ) resetRules(); },
			} ),
			isNginx && ! rules && h( Button, { variant: 'primary', disabled: busy === 'rules', onClick: showRules }, busy === 'rules' ? __( 'Loading…', 'loyal-security' ) : __( 'Show Nginx rules', 'loyal-security' ) ),
			( ! isNginx || rules ) && h( Button, { variant: 'primary', disabled: busy === 'enable' || ( isNginx && ! exported ), onClick: enable }, busy === 'enable' ? __( 'Verifying…', 'loyal-security' ) : __( 'Enable', 'loyal-security' ) )
		),
		error && h( 'p', { className: 'ts-notice ts-notice--danger', role: 'alert' }, error ),

		! status.enabled && isNginx && rules && h( 'div', { className: 'ts-login-nginx' },
			h( 'p', null, h( 'label', { htmlFor: 'ts-login-nginx-variant' }, __( 'How does this server run PHP?', 'loyal-security' ) ), ' ',
				h( 'select', {
					id: 'ts-login-nginx-variant', name: 'login_nginx_variant', value: variant,
					onChange: ( e ) => { setVariant( e.target.value ); setExported( false ); },
				},
					h( 'option', { value: 'proxy' }, __( 'Reverse proxy to an internal server (CloudPanel and similar)', 'loyal-security' ) ),
					h( 'option', { value: 'fastcgi' }, __( 'Directly to PHP-FPM (fastcgi_pass)', 'loyal-security' ) )
				)
			),
			'fastcgi' === variant && h( 'p', { className: 'ts-notice ts-notice--warn' },
				__( 'Replace YOUR_PHP_FPM_UPSTREAM with the fastcgi_pass value from your existing PHP location before reloading Nginx.', 'loyal-security' )
			),
			h( 'p', { className: 'ts-muted' },
				__( 'CloudPanel: paste the block into the site\'s Vhost in the panel. Edits to the file under /etc/nginx are overwritten the next time the panel saves the vhost.', 'loyal-security' )
			),
			h( 'pre', { tabIndex: 0, 'aria-label': __( 'Nginx rules', 'loyal-security' ) }, rulesText ),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, { onClick: copyRules }, __( 'Copy rules', 'loyal-security' ) ),
				h( Button, { onClick: downloadRules }, sprintf( /* translators: %s: file name */ __( 'Download %s', 'loyal-security' ), fileName ) )
			),
			h( 'p', { className: 'ts-muted', 'aria-live': 'polite' }, exported
				? __( 'Done. Add the rules to the server, reload Nginx, then click Enable.', 'loyal-security' )
				: __( 'Copy or download the rules to continue. Enable stays off until you do.', 'loyal-security' )
			)
		),

		failedNginx && ! status.enabled && h( 'p', { className: 'ts-notice ts-notice--danger', role: 'alert' },
			__( 'Not enabled: the new address did not pass the test, so nothing was changed, no email was sent and /wp-login.php still works. Check the rule is in place and Nginx was reloaded, then try again.', 'loyal-security' )
		),

		! isNginx && result && result.nginx_snippet && ! result.enabled && h( 'details', { className: 'ts-details', open: ! status.enabled },
			h( 'summary', null, __( 'Running Nginx? Add this manually', 'loyal-security' ) ),
			h( 'pre', null, result.nginx_snippet )
		),

		// Right after a successful save: the same guidance as the email (mail may not be set up).
		status.enabled && result && result.enabled && h( 'div', { className: 'ts-notice ts-notice--success', role: 'status' },
			h( 'p', null, h( 'strong', null, __( 'Open the new address in a private (incognito) window first.', 'loyal-security' ) ), ' ',
				__( 'A browser can keep following an old redirect or a saved bookmark to /wp-login.php.', 'loyal-security' )
			),
			h( 'p', null, result.mailed
				? __( 'A confirmation email with these instructions was sent to the site admin address.', 'loyal-security' )
				: __( 'The confirmation email could not be sent, so keep a note of the instructions on this screen.', 'loyal-security' )
			)
		),

		status.enabled && isNginx && h( 'p', { className: 'ts-muted' }, sprintf(
			/* translators: %s: the custom login path, e.g. /my-login */
			__( 'What can break it: the new address is served by a rule in the Nginx configuration. If that rule is lost (a control-panel save, a server move, a restored config), %s returns 404 while /wp-login.php stays blocked. On CloudPanel, keep the rule in the site\'s vhost in the panel; edits to the file under /etc/nginx are overwritten by the next panel save.', 'loyal-security' ),
			'/' + status.slug
		) ),
		status.enabled && isNginx && h( 'p', { className: 'ts-muted' }, sprintf(
			/* translators: 1: header name, 2: header name as PHP sees it */
			__( 'If the new address returns 404, check that: the rule is in the vhost; Nginx was reloaded (nginx -t && systemctl reload nginx, or save the vhost in the panel); the header is named %1$s (FastCGI: %2$s) exactly.', 'loyal-security' ),
			'X-LoyalSec-Original-Uri', 'HTTP_X_LOYALSEC_ORIGINAL_URI'
		) ),
		status.enabled && isNginx && status.nginx_rules && h( 'details', { className: 'ts-details' },
			h( 'summary', null, __( 'Nginx rules for this address', 'loyal-security' ) ),
			h( 'pre', { tabIndex: 0 }, status.nginx_rules[ ( result && result.nginx_variant ) || variant ] || status.nginx_rules.proxy )
		),

		status.enabled && h( Button, { variant: 'danger', disabled: !! busy, onClick: disable }, busy === 'disable' ? __( 'Disabling…', 'loyal-security' ) : __( 'Disable', 'loyal-security' ) ),

		h( 'p', { className: 'ts-muted' }, interpolate(
			/* translators: <code /> is a line of PHP to add to wp-config.php; <stop /> is the wp-config.php line it goes above. */
			__( 'Recovery: if you ever get locked out, add <code /> to wp-config.php, above the line <stop />, using SFTP, SSH or your host\'s file manager. /wp-login.php then works again at once, with no database access needed. Remove the line to turn the custom login URL back on.', 'loyal-security' ),
			{ code: h( 'code', null, recoveryLine ), stop: h( 'code', null, "/* That's all, stop editing! */" ) }
		) )
	);
}

/* ─── Passkey (WebAuthn) helpers ──────────────────────────────────────── */

function b64urlToBuffer( str ) {
	const pad = str.length % 4 === 0 ? '' : '===='.slice( str.length % 4 );
	const base64 = ( str + pad ).replace( /-/g, '+' ).replace( /_/g, '/' );
	const raw = window.atob( base64 );
	const buf = new Uint8Array( raw.length );
	for ( let i = 0; i < raw.length; i++ ) buf[ i ] = raw.charCodeAt( i );
	return buf.buffer;
}

function bufferToB64url( buf ) {
	const bytes = new Uint8Array( buf );
	let binary = '';
	for ( let i = 0; i < bytes.byteLength; i++ ) binary += String.fromCharCode( bytes[ i ] );
	return window.btoa( binary ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=+$/, '' );
}

/**
 * Decode the specific binary fields a PublicKeyCredentialCreationOptions actually has.
 * Deliberately NOT a generic "any key named id" walk — rp.id is a plain domain string (no
 * relation to the binary user.id/excludeCredentials[].id fields that share the name "id"),
 * and mis-decoding it as base64url throws in atob().
 */
function decodePasskeyOptions( options ) {
	if ( ! options || typeof options !== 'object' ) return;
	if ( typeof options.challenge === 'string' ) {
		options.challenge = b64urlToBuffer( options.challenge );
	}
	if ( options.user && typeof options.user.id === 'string' ) {
		options.user.id = b64urlToBuffer( options.user.id );
	}
	if ( Array.isArray( options.excludeCredentials ) ) {
		options.excludeCredentials.forEach( ( cred ) => {
			if ( cred && typeof cred.id === 'string' ) {
				cred.id = b64urlToBuffer( cred.id );
			}
		} );
	}
}

/**
 * Passkeys: a complete, passwordless sign-in method — not a second factor layered on top of
 * TOTP/password, which is why it's its own card rather than a sub-section of the TOTP one.
 */
function PasskeysCard() {
	const store = useStore();
	const [ passkeys, setPasskeys ] = useState( null );
	const [ busy, setBusy ] = useState( '' );

	const load = () => api.get( '/auth/passkey/list' )
		.then( ( d ) => setPasskeys( ( d && d.passkeys ) || [] ) )
		.catch( ( e ) => { setPasskeys( [] ); store.toast( e.message, 'error' ); } );
	useEffect( () => { load(); }, [] );

	const addPasskey = async () => {
		if ( ! window.PublicKeyCredential || ! navigator.credentials || ! navigator.credentials.create ) {
			store.toast( __( 'This browser does not support passkeys.', 'loyal-security' ), 'error' );
			return;
		}
		setBusy( 'add' );
		try {
			const optRes = await api.post( '/auth/passkey/register-options', {} );
			// optRes.options is already shaped as { publicKey: {...} } — the exact object
			// navigator.credentials.create() expects, not something to re-wrap.
			const options = optRes.options;
			decodePasskeyOptions( options.publicKey );

			const cred = await navigator.credentials.create( options );
			if ( ! cred ) throw new Error( __( 'No passkey was created.', 'loyal-security' ) );

			const label = window.prompt( __( 'Name this passkey (e.g. "Work laptop"):', 'loyal-security' ), '' ) || '';

			await api.post( '/auth/passkey/register', {
				clientDataJSON: bufferToB64url( cred.response.clientDataJSON ),
				attestationObject: bufferToB64url( cred.response.attestationObject ),
				label,
			} );
			store.toast( __( 'Passkey added.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			if ( e && 'NotAllowedError' === e.name ) {
				store.toast( __( 'Passkey setup was cancelled.', 'loyal-security' ), 'error' );
			} else {
				store.toast( e.message || __( 'Could not add passkey.', 'loyal-security' ), 'error' );
			}
		} finally {
			setBusy( '' );
		}
	};

	const remove = async ( id ) => {
		if ( ! await confirmAction( __( 'Remove this passkey? It will no longer be able to sign in.', 'loyal-security' ) ) ) return;
		setBusy( id );
		try {
			await api.del( '/auth/passkey/' + encodeURIComponent( id ) );
			store.toast( __( 'Passkey removed.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	return h( Card, {
		title: __( 'Passkeys', 'loyal-security' ),
		actions: h( Button, { variant: 'primary', disabled: !! busy, onClick: addPasskey }, busy === 'add' ? __( 'Waiting for device…', 'loyal-security' ) : __( '+ Add a passkey', 'loyal-security' ) ),
	},
		h( 'p', null, __( 'Sign in with your device’s fingerprint, face, screen lock, or a security key — no password, no code to type. A passkey is a complete sign-in method on its own, shown as a button on the login page.', 'loyal-security' ) ),
		passkeys === null
			? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
			: passkeys.length === 0
				? h( EmptyState, { icon: '🔑', title: __( 'No passkeys yet', 'loyal-security' ), hint: __( 'Add one from this device to enable passwordless sign-in.', 'loyal-security' ) } )
				: h( 'table', { className: 'ts-table' },
					h( 'thead', null, h( 'tr', null,
						h( 'th', null, __( 'Passkey', 'loyal-security' ) ), h( 'th', null, __( 'Added', 'loyal-security' ) ), h( 'th', null, __( 'Last used', 'loyal-security' ) ), h( 'th', null, '' )
					) ),
					h( 'tbody', null, passkeys.map( ( p ) =>
						h( 'tr', { key: p.id },
							h( 'td', null, p.label || __( 'Passkey', 'loyal-security' ) ),
							h( 'td', null, fmtDate( p.created_at ) ),
							h( 'td', null, p.last_used_at ? fmtDate( p.last_used_at ) : __( 'Never', 'loyal-security' ) ),
							h( 'td', null, h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => remove( p.id ) }, busy === p.id ? __( 'Removing…', 'loyal-security' ) : __( 'Remove', 'loyal-security' ) ) )
						)
					) )
				  )
	);
}

/** Format a timestamp (epoch seconds or date string) into a short local date. */
function fmtDate( ts ) {
	if ( ! ts ) return '—';
	let d;
	if ( typeof ts === 'number' || /^\d+$/.test( '' + ts ) ) {
		d = new Date( Number( ts ) * 1000 );
	} else {
		d = new Date( ( ( s ) => ( /T[\d:.]+$/.test( s ) ? s + 'Z' : s ) )( ( '' + ts ).replace( ' ', 'T' ) ) ); // stored as UTC
	}
	return isNaN( d.getTime() ) ? String( ts ) : d.toLocaleDateString();
}

export function TwoFactorSetup() {
	const store = useStore();
	const [ status, setStatus ] = useState( null );
	const [ enroll, setEnroll ] = useState( null );
	const [ code, setCode ] = useState( '' );
	const [ backup, setBackup ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ authPolicyModalOpen, setAuthPolicyModalOpen ] = useState( false );
	const [ policyVersion, setPolicyVersion ] = useState( 0 );

	const load = () => api.get( '/auth/2fa/status' ).then( setStatus ).catch( ( e ) => store.toast( e.message, 'error' ) );
	useEffect( () => { load(); }, [] );

	// Auto-resume a pending enrollment: fetch the existing QR data so the user can
	// complete the confirmation without generating a new (mismatching) secret.
	useEffect( () => {
		if ( status && status.pending && ! status.enabled && ! enroll && ! backup ) {
			begin();
		}
	}, [ status ] ); // eslint-disable-line react-hooks/exhaustive-deps

	const begin = async () => {
		setBusy( 'begin' );
		try {
			setEnroll( await api.post( '/auth/2fa/begin', {} ) );
			setBackup( null );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const confirm = async () => {
		setBusy( 'confirm' );
		try {
			const res = await api.post( '/auth/2fa/confirm', { code } );
			setBackup( res.backup_codes || [] );
			setEnroll( null );
			setCode( '' );
			store.toast( __( 'Two-factor enabled!', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const disable = async () => {
		if ( ! await confirmAction( __( 'Disable two-factor authentication for your account?', 'loyal-security' ) ) ) return;
		try {
			await api.post( '/auth/2fa/disable', {} );
			store.toast( __( 'Two-factor disabled.', 'loyal-security' ), 'success' );
			setBackup( null );
			setEnroll( null );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	// Reset a pending enrollment and generate a fresh secret (e.g. user switched apps).
	const resetEnroll = async () => {
		if ( ! await confirmAction( __( 'Generate a new setup key? Your authenticator will need to be re-scanned.', 'loyal-security' ), { danger: false } ) ) return;
		try {
			await api.post( '/auth/2fa/disable', {} );
			setEnroll( await api.post( '/auth/2fa/begin', {} ) );
			setCode( '' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const logoutOthers = async () => {
		try { await api.post( '/auth/sessions/destroy-mine', {} ); store.toast( __( 'Other sessions ended.', 'loyal-security' ), 'success' ); }
		catch ( e ) { store.toast( e.message, 'error' ); }
	};

	const logoutEveryone = async () => {
		if ( ! await confirmAction( __( 'Force-logout EVERY user on this site? They will need to log in again.', 'loyal-security' ) ) ) return;
		try { const r = await api.post( '/auth/sessions/destroy-all', {} ); store.toast( sprintf( /* translators: %s: number of users. */ _n( '%s user logged out.', '%s users logged out.', r.users_logged_out, 'loyal-security' ), r.users_logged_out ), 'success' ); }
		catch ( e ) { store.toast( e.message, 'error' ); }
	};

	if ( ! status ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	return h(
		Fragment,
		null,
		h(
			Card,
			{
				title: __( '🔐 Site-Wide 2FA & Login Policy', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', onClick: () => setAuthPolicyModalOpen( true ) }, __( 'Manage policy', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0, marginBottom: 0 } },
				__( 'Require 2FA enrollment for specific roles, set the grace period, and hide the login form behind a custom URL.', 'loyal-security' )
			)
		),

		h( GracePeriodRolloutCard, { version: policyVersion } ),

		h( Modal, {
			open: authPolicyModalOpen,
			onClose: () => setAuthPolicyModalOpen( false ),
			title: __( 'Site-Wide 2FA & Login Policy', 'loyal-security' ),
			icon: '🔐',
			size: 'lg',
		},
			h( ForceTwoFactorCard, { onSaved: () => setPolicyVersion( ( v ) => v + 1 ) } ),
			h( LoginUrlCard, null )
		),

		h(
			Card,
			{
				title: __( 'Two-Factor Authentication (TOTP)', 'loyal-security' ),
				actions: h( Badge, { tone: status.enabled ? 'success' : 'neutral' }, status.enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ) ),
			},
			status.enabled && ! backup && h( Fragment, null,
				h( 'p', null, sprintf( /* translators: %s: number of backup codes. */ _n( 'Two-factor is active. %s backup code remaining.', 'Two-factor is active. %s backup codes remaining.', status.backup_left, 'loyal-security' ), status.backup_left ) ),
				h( 'p', { className: 'ts-muted' }, __( 'You can opt to trust a device for 30 days after successful 2FA verification. Manage trusted devices below.', 'loyal-security' ) ),
				h( Button, { variant: 'danger', onClick: disable }, __( 'Disable 2FA', 'loyal-security' ) )
			),

			! status.enabled && ! enroll && ! backup && h( Fragment, null,
				h( 'p', null, __( 'Protect your account with a time-based one-time password from an authenticator app (Google Authenticator, Authy, 1Password, etc.).', 'loyal-security' ) ),
				h( 'p', { className: 'ts-muted' }, __( 'You can opt to trust a device for 30 days after successful 2FA verification. Manage trusted devices below.', 'loyal-security' ) ),
				h( Button, { variant: 'primary', disabled: busy === 'begin', onClick: begin }, busy === 'begin' ? __( 'Preparing…', 'loyal-security' ) : __( 'Set up 2FA', 'loyal-security' ) )
			),

			enroll && h( Fragment, null,
				h( 'ol', { className: 'ts-enroll' },
					h( 'li', null, __( 'In your authenticator app choose "Add account" then scan the QR code below, or choose "Enter a setup key" to type it manually.', 'loyal-security' ) ),
					h( 'li', null, __( 'Enter your account name and this key:', 'loyal-security' ),
						h( 'div', { className: 'ts-key' }, enroll.manual_key )
					),
					h( 'li', null, __( 'Scan this QR code with your authenticator app:', 'loyal-security' ),
						h( QrCode, { uri: enroll.otpauth } ),
						h( 'details', { className: 'ts-otpauth-details' },
							h( 'summary', null, __( 'Can\'t scan? Copy the URI instead', 'loyal-security' ) ),
							h( 'input', { id: 'ts-2fa-otpauth', name: 'otpauth_uri', type: 'text', readOnly: true, value: enroll.otpauth, onClick: ( e ) => e.target.select(), className: 'ts-otpauth' } )
						)
					),
					h( 'li', null, __( 'Enter the 6-digit code it generates to confirm:', 'loyal-security' ) )
				),
				h( 'div', { className: 'ts-actions-row' },
					h( 'input', { id: 'ts-2fa-code', name: 'totp_code', type: 'text', value: code, placeholder: '123456', inputmode: 'numeric', onChange: ( e ) => setCode( e.target.value ), className: 'ts-codeinput' } ),
					h( Button, { variant: 'primary', disabled: busy === 'confirm', onClick: confirm }, busy === 'confirm' ? __( 'Verifying…', 'loyal-security' ) : __( 'Confirm & enable', 'loyal-security' ) ),
					h( Button, { variant: 'secondary', onClick: resetEnroll }, __( 'Use a different app', 'loyal-security' ) )
				)
			),

			backup && h( Fragment, null,
				h( 'p', { className: 'ts-warn' }, __( '⚠️ Save these one-time backup codes now — they are shown only once. Each works once if you lose your authenticator.', 'loyal-security' ) ),
				h( 'div', { className: 'ts-backup' }, backup.map( ( c, i ) => h( 'code', { key: i }, c ) ) ),
				h( Button, { variant: 'primary', onClick: () => setBackup( null ) }, __( 'I have saved them', 'loyal-security' ) )
			)
		),

		h( PasskeysCard, null ),

		h( TrustedDevices, null ),
		h( AllTrustedDevicesCard, null ),

		h(
			Card,
			{ title: __( 'Session management', 'loyal-security' ) },
			h( 'p', null, __( 'End sessions if you suspect account compromise.', 'loyal-security' ) ),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, { onClick: logoutOthers }, __( 'Log out my other sessions', 'loyal-security' ) ),
				h( Button, { variant: 'danger', onClick: logoutEveryone }, __( 'Force-logout everyone', 'loyal-security' ) )
			)
		)
	);
}
