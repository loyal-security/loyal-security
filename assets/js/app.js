/**
 * Entry module for the Loyal Security dashboard.
 *
 * Mounts the React app into the `#loyalsec-app` node rendered by PHP. Uses the modern
 * `createRoot` API when available (WP 6.2+) and falls back to legacy `render`.
 */
import { h, render, createRoot } from './el.js';
import { App } from './components/App.js';
import { startNoticeCollapse } from './notice-collapse.js';
import { startRedirectHelp } from './redirect-help.js';
import { RedirectHelpModal } from './components/RedirectHelpModal.js';

function mount() {
	const node = document.getElementById( 'loyalsec-app' );
	if ( ! node ) return;

	// Clear the PHP-rendered boot placeholder.
	node.innerHTML = '';

	if ( createRoot ) {
		createRoot( node ).render( h( App, null ) );
	} else if ( render ) {
		render( h( App, null ), node );
	}
}

// Other plugins' admin notices go into one bar on these screens (see notice-collapse.js).
try { startNoticeCollapse(); } catch ( e ) { /* a page without the expected markup keeps its notices as they are */ }

// The "Show me what to set" button of the server-redirect notice opens its dialog from the data in the notice.
try { startRedirectHelp( RedirectHelpModal ); } catch ( e ) { /* the notice still explains the steps in words */ }

if ( document.readyState === 'loading' ) {
	document.addEventListener( 'DOMContentLoaded', mount );
} else {
	mount();
}
