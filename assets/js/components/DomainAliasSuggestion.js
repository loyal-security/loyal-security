/**
 * "Add this as a domain alias" suggestion.
 *
 * PHP (DomainAliasSuggester) notices a host that real visitors keep arriving under and hands it over in
 * `window.LoyalSecurity.domain_alias_suggestion`. This shows it on the dashboard and next to the Domain
 * aliases setting. Nothing is added unless the person clicks "Add as domain alias" and confirms; Dismiss
 * hides these hosts for this person (admin-ajax, per user). Hosts are text, never markup.
 */
import { h, useState, useEffect } from '../el.js';
import { api } from '../api.js';
import { Button, confirmAction } from './ui.js';
import { __, _n, sprintf } from '../i18n.js';
import { visibleSuggestion as visible, mergeAliases, wasAdded } from '../domain-alias.js';

export { mergeAliases };

// Hosts handled in this page load (added or dismissed): every instance on the page hides them.
const gone = new Set();
const EVENT = 'loyalsec:alias-suggestion';

export function DomainAliasSuggestion( { store, onAdded } ) {
	const cfg = ( window.LoyalSecurity && window.LoyalSecurity.domain_alias_suggestion ) || null;
	const [ , tick ] = useState( 0 );
	const [ busy, setBusy ] = useState( false );
	useEffect( () => {
		const on = () => tick( ( n ) => n + 1 );
		window.addEventListener( EVENT, on );
		return () => window.removeEventListener( EVENT, on );
	}, [] );

	const s = visible( cfg, gone );
	if ( ! s ) return null;
	const names = s.hosts.map( ( x ) => x.host );
	const more = Number( s.more ) || 0;
	const hide = ( list ) => { list.forEach( ( n ) => gone.add( n ) ); window.dispatchEvent( new Event( EVENT ) ); };

	// One host at a time: a click never adds the other hosts shown, each must be confirmed on its own.
	const add = async ( host ) => {
		const ok = await confirmAction(
			sprintf( /* translators: %s: a domain name. */ __( 'Add %s to your domain aliases?', 'loyal-security' ), host ),
			{ title: __( 'Add as domain alias', 'loyal-security' ), consequence: __( 'Only add domains you own.', 'loyal-security' ), confirmLabel: __( 'Add as domain alias', 'loyal-security' ), danger: false }
		);
		if ( ! ok ) return;
		setBusy( true );
		try {
			// The saved list is read again so nothing saved in the meantime is overwritten.
			const all = await api.get( '/settings' );
			const saved = await api.post( '/settings/hardening', { domain_aliases: mergeAliases( all && all.hardening && all.hardening.domain_aliases, [ host ] ) } );
			if ( onAdded ) onAdded( saved );
			// The list holds at most 50 domains: a save that cut this one off did not add it.
			if ( ! wasAdded( saved, host ) ) {
				store.toast( sprintf( /* translators: %s: a domain name. */ __( '%s was not added: the list of domain aliases is full. Remove one you no longer need first.', 'loyal-security' ), host ), 'warning' );
				return;
			}
			store.toast( __( 'Domain alias added.', 'loyal-security' ), 'success' );
			hide( [ host ] );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( false );
		}
	};

	const dismiss = async () => {
		hide( names );
		try {
			const body = new URLSearchParams( { action: s.action, _wpnonce: s.nonce, hosts: names.join( ',' ) } );
			await window.fetch( s.ajax_url, { method: 'POST', credentials: 'same-origin', body } );
		} catch ( e ) { /* hidden for this page anyway; it shows again next time */ }
	};

	const hostsText = names.join( ', ' )
		+ ( more > 0 ? ' ' + sprintf( /* translators: %s: number of further addresses. */ _n( '(and %s more)', '(and %s more)', more, 'loyal-security' ), more ) : '' );

	return h( 'div', { className: 'ts-notice ts-notice--info ts-alias-suggest', role: 'status', style: { marginBottom: '16px' } },
		h( 'p', { style: { margin: '0 0 8px' } },
			sprintf(
				/* translators: 1: number of visits, 2: number of days, 3: the address(es) the visits arrived under. */
				_n( '%1$s visit in the last %2$s days arrived under another address: %3$s.', '%1$s visits in the last %2$s days arrived under another address: %3$s.', Number( s.visits ) || 0, 'loyal-security' ),
				Number( s.visits ) || 0, Number( s.days ) || 7, hostsText
			),
			' ',
			__( 'If this is a domain you own, add it under Domain aliases so visitors are sent to your main domain without a warning.', 'loyal-security' ),
			names.length > 1 && ' ' + __( 'Check that each one is really yours: add them one at a time.', 'loyal-security' )
		),
		h( 'ul', { className: 'ts-alias-suggest__hosts', style: { margin: '0 0 8px', paddingLeft: 0, listStyle: 'none' } },
			s.hosts.map( ( x ) => h( 'li', { key: x.host, style: { display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', margin: '0 0 4px' } },
				h( 'code', null, x.host ),
				h( 'span', null, sprintf( /* translators: %s: number of visits. */ _n( '%s visit', '%s visits', Number( x.visits ) || 0, 'loyal-security' ), Number( x.visits ) || 0 ) ),
				h( Button, { variant: 'primary', disabled: busy, onClick: () => add( x.host ) }, __( 'Add as domain alias', 'loyal-security' ), h( 'span', { className: 'screen-reader-text' }, ' ' + x.host ) )
			) )
		),
		h( 'div', { className: 'ts-actions-row' },
			h( Button, { variant: 'ghost', disabled: busy, onClick: dismiss }, __( 'Dismiss', 'loyal-security' ) )
		)
	);
}
