/**
 * Firewall > Active bans (KAN-155 / KAN-156): the bans this site made itself (burst, brute-force, Sentinel, manual
 * and so on), with a search box, a ban date and paging. The IP reputation feed's bans, which can number in the
 * thousands, sit behind a button in the card's header and open in their own popup.
 */
import { h, useState, useEffect } from '../el.js';
import { Card, Badge, Button } from './ui.js';
import { BansList } from './BansList.js';
import { FeedBansModal } from './FeedBansModal.js';
import { __, sprintf } from '../i18n.js';
import { wantsBansCard } from '../dashboard-tiles.js';

/**
 * @param {Object} props
 * @param {number} props.reloadKey Change it to load the list again (a ban was added by the form or an import).
 */
export function BansPanel( { reloadKey } ) {
	const [ counts, setCounts ] = useState( null );
	const [ feedOpen, setFeedOpen ] = useState( false );
	const feedCount = counts ? Number( counts.feed ) || 0 : 0;
	const allowedCount = counts ? Number( counts.allowed ) || 0 : 0;
	const siteCount = counts ? Number( counts.site ) || 0 : null;
	// The popup is also where allowed entries are taken off again, so it stays reachable while any exist, feed bans or not.
	const feedLabel = feedCount > 0
		? ( allowedCount > 0
			? sprintf( /* translators: 1: number of bans from the IP reputation feed, 2: number of entries the owner allowed. */ __( 'IP reputation feed bans (%1$s, %2$s allowed)', 'loyal-security' ), feedCount.toLocaleString(), allowedCount.toLocaleString() )
			: sprintf( /* translators: %s: number of bans from the IP reputation feed. */ __( 'IP reputation feed bans (%s)', 'loyal-security' ), feedCount.toLocaleString() ) )
		: sprintf( /* translators: %s: number of entries the owner allowed. */ __( 'IP reputation feed: %s allowed', 'loyal-security' ), allowedCount.toLocaleString() );

	// Arriving from the Dashboard's "Active bans" tile (#/firewall?view=bans): bring this card into view once the
	// screen above it has settled, and put keyboard focus on it so the next Tab is inside the list.
	useEffect( () => {
		if ( ! wantsBansCard( window.location.hash ) ) return undefined;
		const show = () => {
			const el = document.getElementById( 'ts-active-bans' );
			if ( el ) {
				el.scrollIntoView( { block: 'start' } );
				el.focus( { preventScroll: true } );
			}
		};
		const t1 = window.setTimeout( show, 60 );
		const t2 = window.setTimeout( show, 600 );
		return () => { window.clearTimeout( t1 ); window.clearTimeout( t2 ); };
	}, [] );

	return h( 'div', { id: 'ts-active-bans', tabIndex: -1 },
		h( Card, {
			title: __( 'Active bans', 'loyal-security' ),
			actions: h( 'div', { className: 'ts-bans__head' },
				( feedCount > 0 || allowedCount > 0 ) && h( Button, { variant: 'secondary', onClick: () => setFeedOpen( true ), title: __( 'Networks banned from the IP reputation feed, and the entries you allowed', 'loyal-security' ) }, feedLabel ),
				null !== siteCount && h( Badge, { tone: 'neutral' }, siteCount )
			),
		},
		h( 'p', { className: 'ts-hint', style: { marginTop: 0 } }, __( 'Addresses this site banned itself: repeated failed logins, request floods, the firewall, Sentinel, and the bans you add by hand. Remove one to let that visitor back in.', 'loyal-security' ) ),
		h( BansList, {
			group: 'site', reloadKey,
			// Every answer carries the counts of both lists, so lifting a ban in either keeps both numbers right.
			onAnswer: ( d ) => setCounts( d.counts || null ),
		} ) ),
		feedOpen && h( FeedBansModal, {
			onAnswer: ( d ) => setCounts( d.counts || null ),
			onClose: () => setFeedOpen( false ),
		} )
	);
}
