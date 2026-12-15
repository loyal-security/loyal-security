/**
 * "Show me what to set": the dialog opened from the server-redirect notice. It lists each address the plugin redirects
 * today and where it goes (a permanent 301 that keeps the page and the query), gives ready-to-copy Apache and nginx
 * settings, and short Plesk and cPanel steps that name the exact addresses. Everything is read-only text; the snippets
 * come from PHP (ServerRedirectSnippets), which only ever writes validated hosts into them.
 */
import { h, useState } from '../el.js';
import { Modal } from './ui.js';
import { hostList, mainHost } from '../redirect-help.js';
import { __, sprintf } from '../i18n.js';

function copyText( text ) {
	if ( navigator.clipboard && navigator.clipboard.writeText ) {
		return navigator.clipboard.writeText( text );
	}
	return new Promise( ( resolve, reject ) => {
		const ta = document.createElement( 'textarea' );
		ta.value = text;
		ta.setAttribute( 'readonly', '' );
		ta.style.position = 'fixed';
		ta.style.opacity = '0';
		document.body.appendChild( ta );
		ta.select();
		try { document.execCommand( 'copy' ) ? resolve() : reject( new Error( 'copy' ) ); } catch ( e ) { reject( e ); } finally { document.body.removeChild( ta ); }
	} );
}

function Snippet( { id, title, text, note } ) {
	const [ state, setState ] = useState( '' );
	const copy = () => {
		copyText( text ).then( () => setState( 'copied' ) ).catch( () => setState( 'failed' ) );
	};
	return h( 'section', { className: 'ts-redirect-help__block', 'aria-labelledby': id + '-title' },
		h( 'h4', { id: id + '-title', className: 'ts-redirect-help__h' }, title ),
		note && h( 'p', { className: 'ts-hint', style: { margin: '0 0 6px' } }, note ),
		h( 'div', { className: 'ts-details' }, h( 'pre', { id: id + '-code', tabIndex: 0, role: 'region', 'aria-label': title }, text ) ),
		h( 'div', { className: 'ts-redirect-help__copy' },
			h( 'button', { type: 'button', className: 'ts-btn', onClick: copy, 'aria-describedby': id + '-status' },
				/* translators: %s: the name of the server software, e.g. Apache. */
				sprintf( __( 'Copy the %s settings', 'loyal-security' ), title ) ),
			h( 'span', { id: id + '-status', role: 'status', className: 'ts-hint' },
				'copied' === state ? __( 'Copied', 'loyal-security' ) : ( 'failed' === state ? __( 'Could not copy: select the text and copy it by hand.', 'loyal-security' ) : '' ) )
		)
	);
}

export function RedirectHelpModal( { data, onClose } ) {
	const rows = data.rows;
	const addresses = hostList( rows );
	const plain = rows.filter( ( r ) => 'host' === r.kind );
	const main = mainHost( data );
	const kindText = ( kind ) => ( 'wildcard' === kind ? __( 'every subdomain', 'loyal-security' ) : ( 'ip' === kind ? __( 'IP address', 'loyal-security' ) : __( 'address', 'loyal-security' ) ) );

	return h( Modal, { open: true, onClose, title: __( 'Redirect these addresses on your server', 'loyal-security' ), icon: '↪️', size: 'lg' },
		h( 'div', { className: 'ts-redirect-help' },
			h( 'p', { style: { marginTop: 0 } },
				sprintf(
					/* translators: %s: the main web address of the site, e.g. https://example.com. */
					__( 'Set these on your web server so the addresses below are sent to %s before WordPress loads. Use a permanent redirect (301) that keeps the page and the query.', 'loyal-security' ),
					data.target
				)
			),
			h( 'div', { className: 'ts-redirect-help__table-wrap' },
				h( 'table', { className: 'ts-table' },
					h( 'caption', { className: 'screen-reader-text' }, __( 'Addresses the plugin redirects now', 'loyal-security' ) ),
					h( 'thead', null, h( 'tr', null,
						h( 'th', { scope: 'col' }, __( 'This address', 'loyal-security' ) ),
						h( 'th', { scope: 'col' }, __( 'Goes to', 'loyal-security' ) ),
						h( 'th', { scope: 'col' }, __( 'Redirect', 'loyal-security' ) )
					) ),
					h( 'tbody', null, rows.map( ( r ) => h( 'tr', { key: r.from },
						h( 'td', null, h( 'code', null, r.from ), ' ', h( 'span', { className: 'ts-hint' }, '(' + kindText( r.kind ) + ')' ) ),
						h( 'td', null, h( 'code', null, r.to ) ),
						h( 'td', null, __( 'Permanent (301), keep the page and query', 'loyal-security' ) )
					) ) )
				)
			),
			h( Snippet, { id: 'ts-rh-apache', title: __( 'Apache (.htaccess)', 'loyal-security' ), text: data.apache,
				note: __( 'Put it at the top of the .htaccess file in your site\'s main folder, above the WordPress block.', 'loyal-security' ) } ),
			h( Snippet, { id: 'ts-rh-nginx', title: __( 'nginx', 'loyal-security' ), text: data.nginx,
				note: __( 'Add it as a new server block, then reload nginx.', 'loyal-security' ) } ),
			h( 'section', { className: 'ts-redirect-help__block', 'aria-labelledby': 'ts-rh-plesk-title' },
				h( 'h4', { id: 'ts-rh-plesk-title', className: 'ts-redirect-help__h' }, __( 'Plesk', 'loyal-security' ) ),
				h( 'ol', null,
					h( 'li', null, __( 'Open Websites & Domains and your main domain.', 'loyal-security' ) ),
					plain.length > 0 && h( 'li', null,
						sprintf(
							/* translators: %s: comma-separated list of addresses. */
							__( 'Add each of these as a domain alias, and tick “Redirect with the HTTP 301 code”: %s', 'loyal-security' ),
							hostList( plain )
						)
					),
					h( 'li', null,
						sprintf(
							/* translators: %s: the main host name, e.g. example.com. */
							__( 'For the www or non-www twin of your main address: Hosting Settings → Preferred domain → choose %s.', 'loyal-security' ),
							main
						)
					),
					plain.length < rows.length && h( 'li', null, __( 'Wildcard and IP address entries cannot be set there: use the Apache or nginx settings above.', 'loyal-security' ) )
				)
			),
			h( 'section', { className: 'ts-redirect-help__block', 'aria-labelledby': 'ts-rh-cpanel-title' },
				h( 'h4', { id: 'ts-rh-cpanel-title', className: 'ts-redirect-help__h' }, __( 'cPanel', 'loyal-security' ) ),
				h( 'ol', null,
					h( 'li', null, __( 'Open Domains → Redirects.', 'loyal-security' ) ),
					h( 'li', null, __( 'Set the type to “Permanent (301)”.', 'loyal-security' ) ),
					h( 'li', null,
						sprintf(
							/* translators: 1: comma-separated list of addresses, 2: the main web address, e.g. https://example.com. */
							__( 'For each of these addresses, add a redirect to %2$s: %1$s', 'loyal-security' ),
							addresses, data.target
						)
					),
					h( 'li', null, __( 'Tick “Wild Card Redirect” so the page is kept, then choose Add.', 'loyal-security' ) )
				)
			),
			h( 'p', { className: 'ts-hint' }, __( 'On other hosts, send this page to support and ask them to set a permanent (301) redirect for these addresses to your main address.', 'loyal-security' ) ),
			h( 'div', { className: 'ts-redirect-help__foot' },
				data.dismiss_url && h( 'a', { className: 'ts-btn ts-btn--primary', href: data.dismiss_url }, __( 'I did it: hide this notice', 'loyal-security' ) ),
				h( 'button', { type: 'button', className: 'ts-btn', onClick: onClose, 'data-autofocus': '' }, __( 'Close', 'loyal-security' ) )
			)
		)
	);
}
