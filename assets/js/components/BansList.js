/**
 * One list of bans (KAN-155 / KAN-156): the Active bans card shows the bans this site made itself, the IP
 * reputation feed popup shows the feed's. Same screen for both: a search box, newest ban first (click "Ban date"
 * to turn that round), 50 per page, and a Remove button on every row so a wrongly banned visitor can be found
 * and let back in quickly. The server filters, sorts and pages (GET /firewall/bans), so a list of thousands never
 * reaches the browser at once.
 */
import { h, useState, useEffect, useRef } from '../el.js';
import { api } from '../api.js';
import { Button, Badge, Spinner, EmptyState, LoadError } from './ui.js';
import { useStore } from '../store.js';
import { BANS_PER_PAGE, bansQuery, offsetAfterAnswer, rangeText, sourceLabel, agoText, untilText, exactText, isPermanent } from '../bans-format.js';
import { __, _n, sprintf } from '../i18n.js';

/**
 * @param {Object}   props
 * @param {string}   props.group      'site' or 'feed'.
 * @param {number}   [props.reloadKey] Change it to load the list again (a ban was added somewhere else).
 * @param {Function} [props.onAnswer] Called with every answer (the card shows its counts).
 * @param {Function} [props.onChanged] Called after a ban was lifted, so the other counts can be refreshed.
 * @param {string}   [props.emptyTitle]
 * @param {string}   [props.emptyHint]
 */
export function BansList( { group, reloadKey = 0, onAnswer, onChanged, emptyTitle, emptyHint } ) {
	const store = useStore();
	const feed = 'feed' === group;
	const [ input, setInput ] = useState( '' );
	const [ search, setSearch ] = useState( '' );
	const [ offset, setOffset ] = useState( 0 );
	const [ order, setOrder ] = useState( 'desc' );
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( null );
	const [ loading, setLoading ] = useState( true );
	const [ retry, setRetry ] = useState( 0 );
	const [ busy, setBusy ] = useState( null );
	const [ allowError, setAllowError ] = useState( '' );
	const seq = useRef( 0 );

	// The search runs a moment after the last keystroke, from the first page.
	useEffect( () => {
		if ( input.trim() === search ) return undefined;
		const timer = setTimeout( () => {
			setSearch( input.trim() );
			setOffset( 0 );
		}, 300 );
		return () => clearTimeout( timer );
	}, [ input ] );

	// Ask the server; ignore a slow answer to an older question.
	useEffect( () => {
		const mine = ++seq.current;
		setLoading( true );
		api.get( '/firewall/bans', bansQuery( { group, search, order, offset } ) )
			.then( ( d ) => {
				if ( mine !== seq.current ) return;
				const back = offsetAfterAnswer( offset, d.total, ( d.items || [] ).length );
				if ( null !== back ) {
					setOffset( back );
					return;
				}
				setData( d );
				setError( null );
				setLoading( false );
				if ( onAnswer ) onAnswer( d );
			} )
			.catch( ( e ) => {
				if ( mine !== seq.current ) return;
				setError( e.message || __( 'Failed to load active bans.', 'loyal-security' ) );
				setLoading( false );
			} );
	}, [ group, search, order, offset, reloadKey, retry ] );

	const refresh = () => {
		setRetry( ( n ) => n + 1 );
		if ( onChanged ) onChanged();
	};

	// Lift a ban. The same request for both lists: the server removes it from the database, the firewall's file,
	// the web server's block and Cloudflare, exactly as before. It names the entry the row shows (the range for a
	// range), so a row that moved since the list was loaded still lifts that entry and nothing else.
	const remove = async ( ban ) => {
		setBusy( ban.id );
		try {
			await api.post( '/firewall/bans/delete', { ip: ban.cidr || ban.ip } );
			store.toast( feed
				? __( 'Ban removed. The next feed refresh will ban it again if it is still listed; use "Allow" to keep it off.', 'loyal-security' )
				: __( 'Ban removed.', 'loyal-security' ), 'success' );
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( null );
		}
	};

	// A feed ban only: lift it and keep that address or range out of the feed's bans for good.
	const allow = async ( ban ) => {
		setBusy( ban.id );
		setAllowError( '' );
		try {
			await api.post( '/firewall/bans/allow', { ip: ban.cidr || ban.ip } );
			store.toast( __( 'Allowed. The ban is removed and the feed will not ban it again.', 'loyal-security' ), 'success' );
			refresh();
		} catch ( e ) {
			// Shown in the popup itself (for example "The allowed list is full (500). Remove one first."), not only as a toast.
			setAllowError( e.message || '' );
			store.toast( e.message, 'error' );
		} finally {
			setBusy( null );
		}
	};

	const stopAllowing = async ( ip ) => {
		try {
			await api.post( '/firewall/bans/allow/delete', { ip } );
			store.toast( __( 'Removed from the allowed list. The next feed refresh bans it again if it is still listed.', 'loyal-security' ), 'success' );
			setAllowError( '' );
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const items = data ? ( data.items || [] ) : [];
	const total = data ? Number( data.total ) || 0 : 0;
	const now = data ? Number( data.now ) || 0 : 0;
	const exceptions = data && data.exceptions ? data.exceptions : [];
	const searchId = 'ts-bans-search-' + group;
	const sortLabel = 'asc' === order
		? __( 'Ban date, oldest first. Click to show the newest first.', 'loyal-security' )
		: __( 'Ban date, newest first. Click to show the oldest first.', 'loyal-security' );

	const head = ( label ) => h( 'th', { scope: 'col' }, label );
	const dateHead = h( 'th', { scope: 'col', 'aria-sort': 'asc' === order ? 'ascending' : 'descending' },
		h( 'button', { type: 'button', className: 'ts-bans__sort', title: sortLabel, 'aria-label': sortLabel, onClick: () => { setOrder( 'asc' === order ? 'desc' : 'asc' ); setOffset( 0 ); } },
			__( 'Ban date', 'loyal-security' ), h( 'span', { 'aria-hidden': 'true' }, 'asc' === order ? ' ↑' : ' ↓' ) )
	);

	const rowActions = ( b ) => h( 'div', { className: 'ts-bans__actions' },
		h( Button, { variant: 'ghost', disabled: busy === b.id, onClick: () => remove( b ), title: __( 'Lift this ban', 'loyal-security' ) },
			__( 'Remove', 'loyal-security' ), h( 'span', { className: 'screen-reader-text' }, ' ' + ( b.cidr || b.ip ) ) ),
		feed && h( Button, { variant: 'ghost', disabled: busy === b.id, onClick: () => allow( b ), title: __( 'Lift this ban and keep it off for good', 'loyal-security' ) },
			__( 'Allow', 'loyal-security' ), h( 'span', { className: 'screen-reader-text' }, ' ' + ( b.cidr || b.ip ) ) )
	);

	// Relative time, the exact time in the site's time zone as its tooltip; on a narrow screen (no hover) the exact
	// time is shown under it.
	const dateCell = ( b ) => h( 'td', { 'data-label': __( 'Ban date', 'loyal-security' ), className: 'ts-bans__nowrap' },
		h( 'div', null,
			h( 'span', { title: exactText( b.created_local ) }, b.created_ts ? agoText( b.created_ts, now ) : '—' ),
			b.created_local && h( 'span', { className: 'ts-bans__abs ts-muted' }, b.created_local )
		)
	);

	return h( 'div', { className: 'ts-bans' },
		h( 'div', { className: 'ts-bans__tools' },
			h( 'div', { className: 'ts-field ts-bans__search' },
				h( 'label', { htmlFor: searchId }, feed ? __( 'Search the feed bans', 'loyal-security' ) : __( 'Search bans', 'loyal-security' ) ),
				h( 'input', {
					id: searchId, name: searchId, type: 'search', value: input, autoComplete: 'off', spellCheck: false,
					'data-autofocus': feed ? true : undefined,
					placeholder: __( 'An IP address (or part of one), a reason or a source', 'loyal-security' ),
					onChange: ( e ) => setInput( e.target.value ),
				} )
			),
			h( 'p', { className: 'ts-muted ts-bans__status', role: 'status', 'aria-live': 'polite' },
				loading && data ? __( 'Searching…', 'loyal-security' )
					: ( data && search ? sprintf( /* translators: %s: number of bans. */ _n( '%s ban matches', '%s bans match', total, 'loyal-security' ), total.toLocaleString() ) : '' )
			)
		),
		allowError && h( 'div', { className: 'ts-notice ts-notice--danger', role: 'alert' }, '⚠️ ' + allowError ),
		error && h( LoadError, { message: error, onRetry: () => setRetry( ( n ) => n + 1 ) } ),
		! data && ! error && h( Spinner, null ),
		data && ( items.length
			? h( 'div', { className: 'ts-table-wrap' }, h( 'table', { className: 'ts-table ts-bans__table' + ( feed ? ' ts-bans__table--feed' : '' ) },
				h( 'thead', null, h( 'tr', null,
					head( __( 'IP / CIDR', 'loyal-security' ) ),
					head( __( 'Reason', 'loyal-security' ) ),
					! feed && head( __( 'Type', 'loyal-security' ) ),
					! feed && head( __( 'Source', 'loyal-security' ) ),
					dateHead,
					! feed && head( __( 'Expires', 'loyal-security' ) ),
					h( 'th', { scope: 'col' }, h( 'span', { className: 'screen-reader-text' }, __( 'Actions', 'loyal-security' ) ) )
				) ),
				h( 'tbody', null, items.map( ( b ) => h( 'tr', { key: b.id },
					h( 'td', { 'data-label': __( 'IP / CIDR', 'loyal-security' ) }, h( 'code', null, b.cidr || b.ip ) ),
					h( 'td', { 'data-label': __( 'Reason', 'loyal-security' ), className: 'ts-bans__reason' }, b.reason ),
					! feed && h( 'td', { 'data-label': __( 'Type', 'loyal-security' ) }, h( Badge, { tone: isPermanent( b ) ? 'danger' : 'warning' }, isPermanent( b ) ? __( 'Permanent', 'loyal-security' ) : __( 'Temporary', 'loyal-security' ) ) ),
					! feed && h( 'td', { 'data-label': __( 'Source', 'loyal-security' ) }, sourceLabel( b.source ) ),
					dateCell( b ),
					! feed && h( 'td', { 'data-label': __( 'Expires', 'loyal-security' ), className: 'ts-bans__nowrap' }, h( 'span', { title: b.expires_local ? exactText( b.expires_local ) : undefined }, untilText( b.expires_ts, now ) ) ),
					h( 'td', null, rowActions( b ) )
				) ) )
			) )
			: ( search
				? h( EmptyState, { icon: '🔍', title: __( 'No ban matches that search', 'loyal-security' ), hint: __( 'Try part of an address, or a word from the reason or the source.', 'loyal-security' ) } )
				: h( EmptyState, { icon: '✅', title: emptyTitle || __( 'No active bans', 'loyal-security' ), hint: emptyHint || __( 'No IPs are currently blocked.', 'loyal-security' ) } ) ) ),
		data && total > BANS_PER_PAGE && h( 'div', { className: 'ts-bans__pager' },
			h( Button, { variant: 'ghost', disabled: offset <= 0 || loading, onClick: () => setOffset( Math.max( 0, offset - BANS_PER_PAGE ) ) }, __( '← Prev', 'loyal-security' ) ),
			h( 'span', { className: 'ts-muted' }, rangeText( offset, items.length, total ) ),
			h( Button, { variant: 'ghost', disabled: offset + BANS_PER_PAGE >= total || loading, onClick: () => setOffset( offset + BANS_PER_PAGE ) }, __( 'Next →', 'loyal-security' ) )
		),
		feed && exceptions.length > 0 && h( 'details', { className: 'ts-bans__allowed' },
			h( 'summary', null, sprintf( /* translators: %s: number of addresses the owner allowed. */ _n( '%s allowed entry (kept out of the feed bans)', '%s allowed entries (kept out of the feed bans)', exceptions.length, 'loyal-security' ), exceptions.length ) ),
			h( 'ul', null, exceptions.map( ( ip ) => h( 'li', { key: ip },
				h( 'code', null, ip ),
				h( Button, { variant: 'ghost', onClick: () => stopAllowing( ip ) }, __( 'Stop allowing', 'loyal-security' ), h( 'span', { className: 'screen-reader-text' }, ' ' + ip ) )
			) ) )
		)
	);
}
