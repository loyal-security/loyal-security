/**
 * The IP reputation feed's bans in a popup of their own (KAN-156). Loyal Security Pro downloads public blocklists
 * twice a day and bans every network on them, often well over a thousand, so they are kept out of the Active bans
 * card (which lists the bans this site made itself) and are searched, paged and lifted here.
 */
import { h } from '../el.js';
import { Modal } from './ui.js';
import { BansList } from './BansList.js';
import { __ } from '../i18n.js';

export function FeedBansModal( { onAnswer, onClose } ) {
	return h( Modal, { open: true, onClose, title: __( 'IP reputation feed bans', 'loyal-security' ), icon: '🛡️', size: 'xl' },
		h( 'p', { className: 'ts-hint', style: { marginTop: 0 } },
			__( 'These networks come from public lists of addresses known for abuse. The list is refreshed twice a day and every listed network is banned. "Remove" lifts one ban until the next refresh, which bans it again if it is still on the list. "Allow" lifts it and keeps that entry out of the feed bans from now on.', 'loyal-security' )
		),
		h( BansList, {
			group: 'feed', onAnswer,
			emptyTitle: __( 'No feed bans', 'loyal-security' ),
			emptyHint: __( 'The IP reputation feed has not banned any address.', 'loyal-security' ),
		} )
	);
}
