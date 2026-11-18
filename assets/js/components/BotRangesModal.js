/**
 * "View ranges" screen of the Bot Rules list (KAN-152): the IP ranges a bot is verified against.
 *
 * A built-in bot's ranges are the ones its operator publishes (data/bot-ranges.php, refreshed at release time);
 * they can run to well over a thousand blocks, so they are never loaded whole: the server filters and pages
 * (/firewall/bot-ranges, 100 blocks at a time) and this screen renders only that page. A rule the owner added by
 * hand has a short list of its own, kept in the rule: that one is filtered here, in the browser.
 */
import { h, useState, useEffect, useRef } from '../el.js';
import { api } from '../api.js';
import { Button, Modal, Spinner, LoadError, Badge } from './ui.js';
import { parseAddress, rangeContains } from '../bot-trust.js';
import { __, _n, sprintf } from '../i18n.js';

const PER_PAGE = 100;

export function BotRangesModal( { rule, onClose } ) {
	const builtin = 'builtin' === rule.origin;
	const [ search, setSearch ] = useState( '' );
	const [ offset, setOffset ] = useState( 0 );
	const [ view, setView ] = useState( null );
	const [ error, setError ] = useState( null );
	const [ loading, setLoading ] = useState( builtin );
	const [ retry, setRetry ] = useState( 0 );
	const seq = useRef( 0 );

	// Built-in: ask the server, debounced while typing, ignoring a slow answer to an older question.
	useEffect( () => {
		if ( ! builtin ) return undefined;
		const mine = ++seq.current;
		setLoading( true );
		const timer = setTimeout( () => {
			api.get( '/firewall/bot-ranges', { signature: rule.signature, search: search.trim() || undefined, offset, per_page: PER_PAGE } )
				.then( ( d ) => { if ( mine === seq.current ) { setView( d ); setError( null ); setLoading( false ); } } )
				.catch( ( e ) => { if ( mine === seq.current ) { setError( e.message || __( 'Could not load the ranges.', 'loyal-security' ) ); setLoading( false ); } } );
		}, view ? 300 : 0 );
		return () => clearTimeout( timer );
	}, [ search, offset, rule.signature, retry ] );

	const onSearch = ( e ) => {
		setSearch( e.target.value );
		setOffset( 0 );
	};

	let counts;
	let items;
	let matched;
	let ipCheck = null;
	if ( builtin ) {
		counts = view ? view.counts : null;
		items = view ? view.items : [];
		matched = view ? view.matched : 0;
		ipCheck = view ? view.ip_check : null;
	} else {
		const all = ( rule.trusted_ranges || [] ).map( ( cidr ) => ( { cidr, family: cidr.includes( ':' ) ? 'v6' : 'v4' } ) );
		counts = { v4: all.filter( ( b ) => 'v4' === b.family ).length, v6: all.filter( ( b ) => 'v6' === b.family ).length, total: all.length };
		const q = search.trim().toLowerCase();
		let list = all;
		if ( q && null !== parseAddress( q ) ) {
			// The same bit-by-bit match as the server's: any spelling, an IPv4-mapped IPv6 address as its IPv4 address.
			const hit = all.find( ( b ) => rangeContains( b.cidr, q ) );
			ipCheck = { ip: q, inside: !! hit, range: hit ? hit.cidr : '' };
			list = hit ? [ hit ] : [];
		} else if ( q ) {
			list = all.filter( ( b ) => b.cidr.includes( q ) );
		}
		matched = list.length;
		items = list.slice( offset, offset + PER_PAGE );
	}

	const title = builtin
		? ( view
			? sprintf( /* translators: 1: operator name (e.g. Meta), 2: the bot's user-agent signature. */ __( 'IP ranges: %1$s (%2$s)', 'loyal-security' ), view.label, rule.signature )
			: sprintf( /* translators: %s: the bot's user-agent signature. */ __( 'IP ranges: %s', 'loyal-security' ), rule.signature ) )
		: sprintf( /* translators: %s: the bot's user-agent signature. */ __( 'Trusted IP ranges: %s', 'loyal-security' ), rule.signature );
	const from = matched ? offset + 1 : 0;
	const to = Math.min( offset + PER_PAGE, matched );
	const sources = view && view.sources ? view.sources : [];

	return h( Modal, { open: true, onClose, title, icon: '🌐', size: 'md' },
		builtin && ! view && loading && h( Spinner, null ),
		builtin && error && h( LoadError, { message: error, onRetry: () => setRetry( retry + 1 ) } ),
		( ! builtin || view ) && h( 'div', { className: 'ts-botranges' },
			h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
				builtin
					? __( 'A request is verified for this bot when its User-Agent names the bot and its address is inside one of these ranges, which the operator publishes itself. Nothing is looked up when a visitor arrives; this list is refreshed with every plugin release.', 'loyal-security' )
					: __( 'A request is verified for this rule when its User-Agent contains the signature and its address is inside one of these ranges. Nothing is looked up when a visitor arrives.', 'loyal-security' )
			),
			counts && h( 'div', { className: 'ts-botranges__facts' },
				h( Badge, { tone: 'info' }, sprintf( /* translators: %s: number of IP ranges. */ _n( '%s range', '%s ranges', counts.total, 'loyal-security' ), counts.total ) ),
				h( Badge, { tone: 'neutral' }, sprintf( /* translators: %s: number of IPv4 ranges. */ __( 'IPv4: %s', 'loyal-security' ), counts.v4 ) ),
				h( Badge, { tone: counts.v6 ? 'neutral' : 'warning' }, sprintf( /* translators: %s: number of IPv6 ranges. */ __( 'IPv6: %s', 'loyal-security' ), counts.v6 ) ),
				builtin && view && view.generated && h( 'span', { className: 'ts-muted' }, sprintf( /* translators: %s: a date, YYYY-MM-DD. */ __( 'Refreshed %s', 'loyal-security' ), view.generated ) ),
				builtin && view && view.published && h( 'span', { className: 'ts-muted' }, sprintf( /* translators: %s: a date, YYYY-MM-DD. */ __( 'Published by the operator %s', 'loyal-security' ), view.published ) )
			),
			builtin && view && view.no_ipv6 && h( 'p', { className: 'ts-notice ts-notice--info' },
				sprintf( /* translators: %s: operator name. */ __( '%s publishes IPv4 ranges only, so there is no IPv6 range to show. An IPv6 visitor naming this bot is treated as an ordinary visitor unless the bot has a trusted DNS suffix that confirms it.', 'loyal-security' ), view.label )
			),
			builtin && sources.length > 0 && h( 'p', { className: 'ts-hint' },
				__( 'Source:', 'loyal-security' ) + ' ',
				sources.map( ( url, i ) => h( 'span', { key: url }, i ? ', ' : '', /^https?:\/\//.test( url )
					? h( 'a', { href: url, target: '_blank', rel: 'noopener noreferrer' }, url.replace( /^https?:\/\//, '' ) )
					: h( 'code', null, url ) ) )
			),
			! builtin && 0 === counts.total && h( 'p', { className: 'ts-hint' }, __( 'This rule has no IP ranges.', 'loyal-security' ) ),
			( builtin || counts.total > 0 ) && h( 'div', { className: 'ts-field ts-botranges__search' },
				h( 'label', { htmlFor: 'ts-botranges-search' }, __( 'Search', 'loyal-security' ) ),
				h( 'input', {
					id: 'ts-botranges-search', name: 'botranges_search', type: 'search', value: search, onChange: onSearch, autoComplete: 'off',
					placeholder: __( 'An IP address to check, or part of a range', 'loyal-security' ), 'data-autofocus': true,
				} )
			),
			ipCheck && h( 'p', { className: 'ts-notice ts-notice--' + ( ipCheck.inside ? 'success' : 'warning' ), role: 'status' },
				ipCheck.inside
					? sprintf( /* translators: 1: an IP address, 2: the range that holds it. */ __( '%1$s is inside %2$s.', 'loyal-security' ), ipCheck.ip, ipCheck.range )
					: sprintf( /* translators: %s: an IP address. */ __( '%s is not inside any of these ranges.', 'loyal-security' ), ipCheck.ip )
			),
			h( 'div', { 'aria-live': 'polite' },
				loading && view && h( 'p', { className: 'ts-hint' }, __( 'Searching…', 'loyal-security' ) ),
				! loading && 0 === matched && ( counts && counts.total > 0 ) && ! ipCheck && h( 'p', { className: 'ts-hint' }, __( 'No range matches that search.', 'loyal-security' ) )
			),
			items.length > 0 && h( 'ul', { className: 'ts-botranges__list', 'aria-label': __( 'IP ranges', 'loyal-security' ) },
				items.map( ( b ) => h( 'li', { key: b.cidr }, h( 'code', null, b.cidr ) ) )
			),
			matched > PER_PAGE && h( 'div', { className: 'ts-botranges__pager' },
				h( 'span', { className: 'ts-muted' }, sprintf( /* translators: 1: first item shown, 2: last item shown, 3: total number of items in the list. */ __( 'Showing %1$s to %2$s of %3$s', 'loyal-security' ), from, to, matched ) ),
				h( 'span', null,
					h( Button, { variant: 'ghost', disabled: offset <= 0 || loading, onClick: () => setOffset( Math.max( 0, offset - PER_PAGE ) ) }, __( 'Previous', 'loyal-security' ) ),
					h( Button, { variant: 'ghost', disabled: to >= matched || loading, onClick: () => setOffset( offset + PER_PAGE ) }, __( 'Next', 'loyal-security' ) )
				)
			)
		)
	);
}
