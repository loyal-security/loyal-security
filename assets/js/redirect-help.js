/**
 * "Show me what to set" for the server-redirect notice: reading the data PHP printed into the notice, and the button that opens
 * the dialog. PHP (ServerRedirectSnippets) already refused every host that is not a plain host name or IPv4 address; the checks
 * here only make sure a damaged or foreign block of JSON is shown as nothing instead of as something odd. Every value is
 * rendered as text, never as markup.
 */
import { h, createRoot, render } from './el.js';

const DATA_ID = 'loyalsec-redirect-help-data';
const KINDS = [ 'host', 'wildcard', 'ip' ];

/**
 * Parse and check the notice's JSON.
 *
 * @param {string} text The script tag's text.
 * @return {null|{main:string,target:string,rows:Array,apache:string,nginx:string,dismiss_url:string}}
 */
export function readHelpData( text ) {
	let d;
	try { d = JSON.parse( String( text ) ); } catch ( e ) { return null; }
	if ( ! d || 'object' !== typeof d || ! Array.isArray( d.rows ) || 0 === d.rows.length ) return null;
	if ( 'string' !== typeof d.main || 'string' !== typeof d.target || 'string' !== typeof d.apache || 'string' !== typeof d.nginx ) return null;
	const rows = d.rows.filter( ( r ) => r && 'string' === typeof r.from && 'string' === typeof r.to && KINDS.includes( r.kind ) );
	if ( 0 === rows.length ) return null;
	return {
		main: d.main,
		target: d.target,
		rows: rows.map( ( r ) => ( { from: r.from, to: r.to, kind: r.kind, code: 301 } ) ),
		apache: d.apache,
		nginx: d.nginx,
		dismiss_url: safeUrl( d.dismiss_url, ( typeof location !== 'undefined' && location.href ) || 'http://localhost/' ),
	};
}

/** A link for the "I did it" button: only an http(s) address on this site, else ''. */
export function safeUrl( url, base ) {
	if ( 'string' !== typeof url || '' === url ) return '';
	try {
		const u = new URL( url, base );
		const b = new URL( base );
		return ( 'http:' === u.protocol || 'https:' === u.protocol ) && u.origin === b.origin ? u.href : '';
	} catch ( e ) {
		return '';
	}
}

/** The addresses as one readable list for the step text: "a.example, b.example". */
export function hostList( rows ) {
	return ( rows || [] ).map( ( r ) => r.from ).join( ', ' );
}

/** The value the Preferred domain setting should be set to: the main host without the scheme. */
export function mainHost( data ) {
	return String( data && data.main ? data.main : '' );
}

let host = null;
let root = null;
let opener = null;

function close() {
	if ( root ) { root.unmount(); root = null; }
	if ( host && host.parentNode ) host.parentNode.removeChild( host );
	host = null;
	if ( opener && opener.focus ) opener.focus();
	opener = null;
}

/** Open the dialog for a data block. `Dialog` is passed in so this file stays free of the component imports. */
export function openRedirectHelp( data, Dialog, from ) {
	if ( host ) close();
	opener = from || document.activeElement;
	const parent = document.getElementById( 'loyalsec-app' ) || document.body;
	host = document.createElement( 'div' );
	parent.appendChild( host );
	const el = h( Dialog, { data, onClose: close } );
	if ( createRoot ) {
		root = createRoot( host );
		root.render( el );
	} else {
		render( el, host );
	}
}

/** Start listening for the notice's button (once per page). */
export function startRedirectHelp( Dialog ) {
	document.addEventListener( 'click', ( e ) => {
		const btn = e.target && e.target.closest ? e.target.closest( '[data-loyalsec-redirect-help]' ) : null;
		if ( ! btn ) return;
		e.preventDefault();
		const tag = document.getElementById( DATA_ID );
		const data = tag ? readHelpData( tag.textContent ) : null;
		if ( data ) openRedirectHelp( data, Dialog, btn );
	} );
}
