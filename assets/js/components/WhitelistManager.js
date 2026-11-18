/**
 * WhitelistManager — the firewall's allowed-IP list inside the Setup Wizard's "Whitelist your IP"
 * step: every entry with a Remove button, the visitor's own address marked, an empty state and the
 * error of a failed removal.
 *
 * It reads and writes the same `firewall.ip_whitelist` setting the Settings screen edits (through
 * the wizard REST routes), so the two screens always agree. The page that renders it owns the
 * data: `entries` comes from `/wizard/status` and `onChanged` reloads it.
 */
import { h, useState, useEffect } from '../el.js';
import { api } from '../api.js';
import { Button, Badge, confirmAction } from './ui.js';
import { __, sprintf } from '../i18n.js';
import { agoText } from '../bans-format.js';

/**
 * The words of the confirmation for removing one entry. Pure so a test can check them.
 *
 * @param {{value:string,kind:string,is_current:boolean}} entry The entry being removed.
 * @param {boolean} autoAdmins Whether admin addresses are also allowed automatically at login.
 * @return {{message:string,consequence:string,title:string,confirmLabel:string}}
 */
export function removalPrompt( entry, autoAdmins ) {
	const prompt = {
		title: __( 'Remove from the whitelist?', 'loyal-security' ),
		/* translators: %s is an IP address or range, e.g. 203.0.113.42. */
		message: sprintf( __( 'Remove %s from the whitelist? The firewall will inspect its requests like any other visitor’s.', 'loyal-security' ), entry.value ),
		consequence: '',
		confirmLabel: __( 'Remove', 'loyal-security' ),
	};
	if ( entry.covers_current && ! entry.is_current ) {
		// A range that holds the visitor's address exempts it just like the address itself (KAN-159).
		prompt.title = __( 'Remove the range that includes your IP address?', 'loyal-security' );
		/* translators: %s is an IP range, e.g. 203.0.113.0/24. */
		prompt.message = sprintf( __( '%s includes the address you are using right now. Removing it can lock you out if the firewall or the rate limiter flags your address.', 'loyal-security' ), entry.value );
		prompt.consequence = autoAdmins
			? __( 'While “Auto-whitelist admin IPs on login” is on, your address is also allowed again each time you log in.', 'loyal-security' )
			: __( 'You can add your address back at any time from this step or from Settings.', 'loyal-security' );
		prompt.confirmLabel = __( 'Remove the range', 'loyal-security' );
	}
	if ( entry.is_current ) {
		prompt.title = __( 'Remove your own IP address?', 'loyal-security' );
		/* translators: %s is the visitor's own IP address, e.g. 203.0.113.42. */
		prompt.message = sprintf( __( '%s is the address you are using right now. Removing it can lock you out if the firewall or the rate limiter flags it.', 'loyal-security' ), entry.value );
		prompt.consequence = autoAdmins
			? __( 'While “Auto-whitelist admin IPs on login” is on, your address is also allowed again each time you log in.', 'loyal-security' )
			: __( 'You can add your address back at any time from this step or from Settings.', 'loyal-security' );
		prompt.confirmLabel = __( 'Remove my IP', 'loyal-security' );
	}
	return prompt;
}

/**
 * Whether a failed removal is the server asking for confirmation to remove the visitor's own
 * address (it may know something the list did not mark).
 *
 * @param {Error & {status?:number, code?:string}} e The error from the request.
 * @return {boolean}
 */
export function isSelfConfirmError( e ) {
	return !! e && 'loyalsec_confirm_self_removal' === e.code;
}

/**
 * The words of the confirmation for removing an address that was allowed automatically at login (KAN-160).
 * Pure so a test can check them.
 *
 * @param {{value:string,is_current:boolean}} entry The automatic entry being removed.
 * @param {boolean} autoAdmins Whether the login switch that adds these is on.
 * @return {{message:string,consequence:string,title:string,confirmLabel:string}}
 */
export function autoRemovalPrompt( entry, autoAdmins ) {
	const again = autoAdmins
		? __( 'While “Auto-whitelist admin IPs on login” is on, it is added again the next time an administrator logs in from this address.', 'loyal-security' )
		: '';
	if ( entry.is_current ) {
		return {
			title: __( 'Remove your own IP address?', 'loyal-security' ),
			/* translators: %s is the visitor's own IP address, e.g. 203.0.113.42. */
			message: sprintf( __( '%s is the address you are using right now. Removing it can lock you out if the firewall or the rate limiter flags it.', 'loyal-security' ), entry.value ),
			consequence: again,
			confirmLabel: __( 'Remove my IP', 'loyal-security' ),
		};
	}
	return {
		title: __( 'Remove from the whitelist?', 'loyal-security' ),
		/* translators: %s is an IP address or range, e.g. 203.0.113.42. */
		message: sprintf( __( 'Remove %s from the whitelist? The firewall will inspect its requests like any other visitor’s.', 'loyal-security' ), entry.value ),
		consequence: again,
		confirmLabel: __( 'Remove', 'loyal-security' ),
	};
}

/**
 * Remove one entry through the wizard route: ask first, send, and when the server counts the entry as the
 * visitor's own address although the list did not mark it, ask the stronger question and retry after a yes.
 * Resolves with the response; null when the visitor said no to the first question (nothing was sent), false when
 * they said no to the stronger one (a request was already refused, so the list is reloaded). `auto` is the list of
 * addresses added at login.
 */
async function removeEntry( entry, autoAdmins, auto ) {
	const promptFor = auto ? autoRemovalPrompt : removalPrompt;
	const prompt = promptFor( entry, !! autoAdmins );
	if ( ! await confirmAction( prompt.message, { title: prompt.title, consequence: prompt.consequence, confirmLabel: prompt.confirmLabel } ) ) {
		return null;
	}
	const body = ( confirmSelf ) => Object.assign( { ip: entry.value, confirm_self: confirmSelf }, auto ? { auto: true } : {} );
	try {
		return await api.post( '/wizard/whitelist-ip/remove', body( !! ( entry.is_current || entry.covers_current ) ) );
	} catch ( e ) {
		if ( ! isSelfConfirmError( e ) ) throw e;
		// The server counts this as the visitor's own address although the list did not mark
		// it: ask the stronger question, and retry only after a yes.
		const strong = promptFor( Object.assign( {}, entry, entry.kind === 'range' ? { covers_current: true } : { is_current: true } ), !! autoAdmins );
		if ( ! await confirmAction( strong.message, { title: strong.title, consequence: strong.consequence, confirmLabel: strong.confirmLabel } ) ) {
			return false;
		}
		return api.post( '/wizard/whitelist-ip/remove', body( true ) );
	}
}

/**
 * The addresses the firewall allows because an administrator logged in from them (KAN-160): rows marked
 * "Added automatically when you logged in", the last time each was seen, and a Remove button. Nothing is drawn
 * when there are none. Used by the wizard's list below and by the Settings screen.
 */
export function AutoWhitelistEntries( { entries, autoAdmins, onChanged, store } ) {
	const [ removing, setRemoving ] = useState( '' );
	const [ error, setError ] = useState( '' );
	const list = Array.isArray( entries ) ? entries : [];
	if ( list.length === 0 ) return null;

	const remove = async ( entry ) => {
		setError( '' );
		setRemoving( entry.value );
		let reload = true;
		try {
			const res = await removeEntry( entry, autoAdmins, true );
			reload = null !== res;
			if ( res && store && store.toast ) {
				store.toast( res.removed === 0 ? __( 'That entry was already removed.', 'loyal-security' ) : __( 'Removed from the whitelist.', 'loyal-security' ), 'success' );
			}
		} catch ( e ) {
			setError( sprintf(
				/* translators: 1: IP address or range, 2: the reason the request failed. */
				__( 'Could not remove %1$s: %2$s', 'loyal-security' ),
				entry.value,
				e && e.message ? e.message : __( 'unknown error', 'loyal-security' )
			) );
		} finally {
			setRemoving( '' );
			if ( reload && onChanged ) await onChanged();
		}
	};

	return h( 'div', { className: 'ts-wl ts-wl--auto' },
		h( 'h4', { className: 'ts-wl__title' }, __( 'Added automatically', 'loyal-security' ) ),
		h( 'p', { className: 'ts-hint' }, autoAdmins
			? __( 'These addresses are allowed because an administrator logged in from them while “Auto-whitelist admin IPs on login” is on. An address is dropped after a while without a login from it, and it is added again at the next login.', 'loyal-security' )
			: __( 'These addresses were allowed because an administrator logged in from them. An address is dropped after a while without a login from it.', 'loyal-security' ) ),
		error && h( 'p', { className: 'ts-notice ts-notice--error ts-wl__error', role: 'alert' }, error ),
		h( 'ul', { className: 'ts-wl__list' }, list.map( ( entry ) =>
			h( 'li', { key: entry.value, className: 'ts-wl__item ts-wl__item--auto' + ( entry.is_current ? ' is-current' : '' ) },
				h( 'span', { className: 'ts-wl__value' },
					h( 'code', null, entry.value ),
					entry.is_current && h( Badge, { tone: 'success' }, __( 'Your current IP', 'loyal-security' ) ),
					h( 'span', { className: 'ts-hint ts-wl__note', style: { flexBasis: '100%' } },
						__( 'Added automatically when you logged in', 'loyal-security' ),
						entry.last_seen ? ' · ' + sprintf(
							/* translators: %s is how long ago, e.g. "3 days ago". */
							__( 'last seen %s', 'loyal-security' ),
							agoText( entry.last_seen, entry.last_seen + ( entry.age_seconds || 0 ) )
						) : ''
					)
				),
				h( Button, {
					variant: 'ghost',
					disabled: removing !== '',
					onClick: () => remove( entry ),
					title: sprintf(
						/* translators: %s is an IP address or range. */
						__( 'Remove %s from the whitelist', 'loyal-security' ),
						entry.value
					),
				},
					removing === entry.value ? __( 'Removing…', 'loyal-security' ) : __( 'Remove', 'loyal-security' ),
					h( 'span', { className: 'screen-reader-text' }, ' ' + entry.value )
				)
			)
		) )
	);
}

/**
 * The same automatic entries on the Settings screen, which does not have the wizard's status: it reads them
 * from `/wizard/auto-whitelist` and reloads them after a removal.
 */
export function AutoWhitelistSettings( { store } ) {
	const [ data, setData ] = useState( null );
	const load = async () => {
		try {
			setData( await api.get( '/wizard/auto-whitelist' ) );
		} catch ( e ) {
			setData( { auto_whitelist_entries: [], auto_whitelist_admins: false } );
		}
	};
	useEffect( () => { load(); }, [] );
	if ( ! data ) return null;
	return h( AutoWhitelistEntries, { entries: data.auto_whitelist_entries, autoAdmins: !! data.auto_whitelist_admins, onChanged: load, store } );
}

export function WhitelistManager( { entries, autoEntries, autoAdmins, onChanged, store } ) {
	const [ removing, setRemoving ] = useState( '' );
	const [ error, setError ] = useState( '' );
	const list = Array.isArray( entries ) ? entries : [];

	const remove = async ( entry ) => {
		setError( '' );
		setRemoving( entry.value );
		let reload = true;
		try {
			const res = await removeEntry( entry, autoAdmins, false );
			reload = null !== res;
			if ( res && store && store.toast ) {
				store.toast( res.removed === 0 ? __( 'That entry was already removed.', 'loyal-security' ) : __( 'Removed from the whitelist.', 'loyal-security' ), 'success' );
			}
		} catch ( e ) {
			setError( sprintf(
				/* translators: 1: IP address or range, 2: the reason the request failed. */
				__( 'Could not remove %1$s: %2$s', 'loyal-security' ),
				entry.value,
				e && e.message ? e.message : __( 'unknown error', 'loyal-security' )
			) );
		} finally {
			setRemoving( '' );
			// Reload after a request, failed or not: after a failure the list on screen may be stale.
			if ( reload ) await onChanged();
		}
	};

	return h( 'div', { className: 'ts-wl' },
		h( 'h4', { className: 'ts-wl__title' }, __( 'Allowed IP addresses', 'loyal-security' ) ),
		error && h( 'p', { className: 'ts-notice ts-notice--error ts-wl__error', role: 'alert' }, error ),
		list.length === 0
			? h( 'p', { className: 'ts-hint ts-wl__empty' }, __( 'No IP addresses are whitelisted yet. Add yours above so the firewall never blocks you.', 'loyal-security' ) )
			: h( 'ul', { className: 'ts-wl__list' }, list.map( ( entry ) =>
				h( 'li', { key: entry.value, className: 'ts-wl__item' + ( entry.is_current ? ' is-current' : '' ) },
					h( 'span', { className: 'ts-wl__value' },
						h( 'code', null, entry.value ),
						entry.is_current && h( Badge, { tone: 'success' }, __( 'Your current IP', 'loyal-security' ) ),
						entry.kind === 'range' && h( Badge, { tone: 'info' }, __( 'Range', 'loyal-security' ) ),
						entry.covers_current && ! entry.is_current && h( Badge, { tone: 'success' }, __( 'Covers your IP', 'loyal-security' ) ),
						entry.too_wide && h( Badge, { tone: 'warning' }, __( 'Too wide: not used', 'loyal-security' ) ),
						entry.too_wide && h( 'span', { className: 'ts-hint ts-wl__note', style: { flexBasis: '100%' } }, __( 'This range is wider than the firewall allows (IPv4 /16, IPv6 /32), so it is ignored and exempts nobody. Remove it and add a narrower one.', 'loyal-security' ) ),
						entry.ignored_proxy && h( Badge, { tone: 'warning' }, __( 'Ignored: overlaps a proxy or CDN', 'loyal-security' ) ),
						entry.ignored_proxy && h( 'span', { className: 'ts-hint ts-wl__note', style: { flexBasis: '100%' } }, __( 'Ignored: overlaps a proxy or CDN in front of your site, so the firewall does not use this entry. Allowing it would let every visitor routed through the proxy skip the firewall.', 'loyal-security' ) )
					),
					h( Button, {
						variant: 'ghost',
						disabled: removing !== '',
						onClick: () => remove( entry ),
						title: sprintf(
							/* translators: %s is an IP address or range. */
							__( 'Remove %s from the whitelist', 'loyal-security' ),
							entry.value
						),
					},
						removing === entry.value ? __( 'Removing…', 'loyal-security' ) : __( 'Remove', 'loyal-security' ),
						// Each button names its entry for a screen reader (a list of bare "Remove" is ambiguous).
						h( 'span', { className: 'screen-reader-text' }, ' ' + entry.value )
					)
				)
			) ),
		h( AutoWhitelistEntries, { entries: autoEntries, autoAdmins, onChanged, store } )
	);
}
