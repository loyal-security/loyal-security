/**
 * Other plugins' admin notices, collapsed into one bar on the Loyal Security screens.
 *
 * WordPress prints every plugin's notice at the top of the page, and on a busy site they push the
 * dashboard below the fold. Here the notices that are not ours are moved (not deleted, not edited:
 * their own dismiss buttons and scripts keep working) into one bar that reads "N notices from other
 * plugins" and opens on a click or Enter. Our own notices and WordPress core's update nag stay where
 * they are. Notices that arrive later are collapsed too. Whether the bar is open is remembered for the
 * browser session only.
 *
 * The decisions (which notice is ours, how severe a set is) are pure functions so they can be tested
 * without a browser; the DOM part is a thin layer over them.
 */
import { __, _n, sprintf } from './i18n.js';

/** Where notices are printed or moved to. */
export const NOTICE_SELECTOR = 'div.notice, div.updated, div.error';

const OPEN_KEY = 'loyalsec_foreign_notices_open';
const SEVERITY_ORDER = [ 'error', 'warning', 'info', 'success' ];

/**
 * The severity of a notice from its classes (WordPress: notice-error, notice-warning, notice-info,
 * notice-success, and the older `error` / `updated`). Anything else counts as info.
 *
 * @param {string} className The element's class attribute.
 */
export function noticeSeverity( className ) {
	const c = ' ' + String( className || '' ).toLowerCase().replace( /\s+/g, ' ' ) + ' ';
	if ( c.includes( ' notice-error ' ) || c.includes( ' error ' ) ) return 'error';
	if ( c.includes( ' notice-warning ' ) ) return 'warning';
	if ( c.includes( ' notice-success ' ) || c.includes( ' updated ' ) ) return 'success';
	return 'info';
}

/** The most severe of a list of severities (error, warning, info, success), or '' for an empty list. */
export function mostSevere( severities ) {
	let best = -1;
	( severities || [] ).forEach( ( s ) => {
		const i = SEVERITY_ORDER.indexOf( s );
		if ( i >= 0 && ( best < 0 || i < best ) ) best = i;
	} );
	return best < 0 ? '' : SEVERITY_ORDER[ best ];
}

/**
 * Whether the bar should open by itself: the most severe collapsed notice is an error, and it was not one before (a person who
 * closes the bar again is not forced to open it on every later change; a new error opens it again).
 *
 * @param {string} worst    The most severe severity now.
 * @param {string} previous The most severe severity before ('' when the bar was just built).
 */
export function shouldAutoExpand( worst, previous ) {
	return 'error' === worst && 'error' !== previous;
}

/**
 * Whether a notice belongs to Loyal Security (or is WordPress core's update nag) and so stays put.
 *
 * @param {{className:string, id:string, html:string, text:string}} n The notice, as plain data.
 */
export function isOwnNotice( n ) {
	const cls = ' ' + String( n.className || '' ).toLowerCase() + ' ';
	const id = String( n.id || '' ).toLowerCase();
	// Core's update nag, and notices that are hidden templates or inline help of a screen.
	if ( cls.includes( ' update-nag ' ) || 'update-nag' === id || cls.includes( ' inline ' ) || cls.includes( ' hidden ' ) ) return true;
	// Ours: the class the plugin puts on its own notices, anything named after it, a link to its
	// screens, or its name in the text (the Pro plugin's notices have no class of their own).
	if ( cls.includes( ' loyalsec-notice ' ) || /loyal-?sec/.test( cls ) || /loyal-?sec/.test( id ) ) return true;
	if ( /page=loyal-security/i.test( String( n.html || '' ) ) ) return true;
	if ( /loyal security/i.test( String( n.text || '' ) ) ) return true;
	return false;
}

function infoOf( el ) {
	return { className: el.className && el.className.baseVal !== undefined ? el.className.baseVal : String( el.className || '' ), id: el.id || '', html: el.innerHTML || '', text: el.textContent || '' };
}

function severityWord( s ) {
	return { error: __( 'Error', 'loyal-security' ), warning: __( 'Warning', 'loyal-security' ), info: __( 'Info', 'loyal-security' ), success: __( 'Success', 'loyal-security' ) }[ s ] || '';
}

function remembered() {
	try { return '1' === window.sessionStorage.getItem( OPEN_KEY ); } catch ( e ) { return false; }
}
function remember( open ) {
	try { window.sessionStorage.setItem( OPEN_KEY, open ? '1' : '0' ); } catch ( e ) { /* storage blocked: the bar just starts closed next time */ }
}

/**
 * Start collapsing foreign notices. Safe to call more than once; does nothing off a Loyal Security screen.
 */
export function startNoticeCollapse() {
	const wrap = document.querySelector( '.loyalsec-wrap' );
	if ( ! wrap || wrap.dataset.loyalsecNoticeCollapse ) return;
	wrap.dataset.loyalsecNoticeCollapse = '1';

	let bar = null;
	let list = null;
	let toggle = null;
	let label = null;
	let badge = null;
	let setOpen = null;
	let lastWorst = '';

	const refresh = () => {
		if ( ! bar ) return;
		const items = Array.from( list.children );
		if ( ! items.length ) {
			bar.remove();
			bar = list = toggle = label = badge = setOpen = null;
			lastWorst = '';
			return;
		}
		const worst = mostSevere( items.map( ( el ) => noticeSeverity( infoOf( el ).className ) ) );
		label.textContent = sprintf( /* translators: %s: number of admin notices. */ _n( '%s notice from other plugins', '%s notices from other plugins', items.length, 'loyal-security' ), items.length );
		badge.textContent = severityWord( worst );
		bar.className = 'loyalsec-foreign-notices loyalsec-foreign-notices--' + worst;
		// A broken-site error should not hide behind a closed bar. Not remembered: only this page load opens.
		if ( shouldAutoExpand( worst, lastWorst ) ) setOpen( true );
		lastWorst = worst;
	};

	const build = () => {
		bar = document.createElement( 'div' );
		bar.setAttribute( 'role', 'region' );
		bar.setAttribute( 'aria-label', __( 'Notices from other plugins', 'loyal-security' ) );
		toggle = document.createElement( 'button' );
		toggle.type = 'button';
		toggle.className = 'loyalsec-foreign-notices__toggle';
		label = document.createElement( 'span' );
		label.className = 'loyalsec-foreign-notices__label';
		badge = document.createElement( 'span' );
		badge.className = 'loyalsec-foreign-notices__badge';
		const chevron = document.createElement( 'span' );
		chevron.className = 'loyalsec-foreign-notices__chevron';
		chevron.setAttribute( 'aria-hidden', 'true' );
		toggle.append( chevron, label, badge );
		list = document.createElement( 'div' );
		list.className = 'loyalsec-foreign-notices__list';
		list.id = 'loyalsec-foreign-notices-list';
		toggle.setAttribute( 'aria-controls', list.id );
		setOpen = ( open ) => {
			toggle.setAttribute( 'aria-expanded', open ? 'true' : 'false' );
			list.hidden = ! open;
			chevron.textContent = open ? '▾' : '▸';
		};
		setOpen( remembered() );
		toggle.addEventListener( 'click', () => {
			const open = 'true' !== toggle.getAttribute( 'aria-expanded' );
			setOpen( open );
			remember( open );
		} );
		bar.append( toggle, list );
		wrap.insertBefore( bar, wrap.firstChild );
		// A notice dismissed from inside the bar removes itself: keep the count right.
		new MutationObserver( refresh ).observe( list, { childList: true } );
	};

	const collapse = ( candidates ) => {
		const moving = candidates.filter( ( el ) => el.nodeType === 1 && el.matches( NOTICE_SELECTOR )
			&& ! el.closest( '.loyalsec-foreign-notices, .ts-content' )
			&& ! el.hidden && 'none' !== el.style.display
			&& ! isOwnNotice( infoOf( el ) ) );
		if ( ! moving.length ) return;
		if ( ! bar ) build();
		moving.forEach( ( el ) => list.appendChild( el ) );
		refresh();
	};

	const sweep = () => collapse( Array.from( document.querySelectorAll( '#wpbody-content ' + NOTICE_SELECTOR.split( ', ' ).join( ', #wpbody-content ' ) ) ) );

	// Late notices: anything added under the wrap or beside it in the content area. Only the added
	// nodes themselves are looked at, so React re-rendering the page costs one `matches` per node.
	const onMutate = ( records ) => {
		const added = [];
		records.forEach( ( r ) => r.addedNodes.forEach( ( n ) => { if ( n.nodeType === 1 && n.matches( NOTICE_SELECTOR ) ) added.push( n ); } ) );
		if ( added.length ) collapse( added );
	};
	const content = document.getElementById( 'wpbody-content' ) || wrap.parentNode;
	const observer = new MutationObserver( onMutate );
	observer.observe( content, { childList: true, subtree: true } );

	// WordPress moves the notices under the page heading once the page is ready; sweep after that.
	const later = () => { sweep(); window.setTimeout( sweep, 300 ); };
	if ( window.jQuery ) window.jQuery( later ); else if ( 'loading' === document.readyState ) document.addEventListener( 'DOMContentLoaded', later ); else later();
	window.addEventListener( 'load', sweep );
}
