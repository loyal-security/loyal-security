/**
 * Nonce-aware REST client for the Loyal Security API.
 *
 * Reads configuration injected by PHP (`window.LoyalSecurity`) and attaches the
 * `X-WP-Nonce` header to every request so the WordPress REST cookie authentication
 * succeeds. All endpoints return the `{ success, data }` envelope; this unwraps `data`.
 */

import { __, sprintf } from './i18n.js';

const cfg = window.LoyalSecurity || { root: '', nonce: '' };

/** How long a read may take before it is given up (ms). A hung read must not hold one of the three read lanes forever. */
export const READ_TIMEOUT_MS = 45000;

async function request( path, { method = 'GET', body = null, params = null, timeout = 0 } = {} ) {
	let url = cfg.root.replace( /\/$/, '' ) + path;

	if ( params ) {
		// Callers commonly pass `value || undefined` for optional filters. URLSearchParams
		// stringifies `undefined`/`null` to the literal text "undefined"/"null" instead of
		// omitting the key, which servers then see as a real (non-empty) filter value —
		// so strip those out here rather than relying on every call site to do it.
		const cleaned = {};
		for ( const key in params ) {
			const value = params[ key ];
			if ( value !== undefined && value !== null ) cleaned[ key ] = value;
		}
		const qs = new URLSearchParams( cleaned ).toString();
		if ( qs ) url += ( url.includes( '?' ) ? '&' : '?' ) + qs;
	}

	// Build server-side strings (recommendations, module titles, error messages) in the logged-in
	// user's profile language rather than the site language; core honours `_locale=user`.
	url += ( url.includes( '?' ) ? '&' : '?' ) + '_locale=user';

	// Only reads are given a time limit; a write (a save, a scan start) may legitimately take long.
	const controller = timeout > 0 && 'undefined' !== typeof AbortController ? new AbortController() : null;
	const timer      = controller ? setTimeout( () => controller.abort(), timeout ) : null;
	let res;
	let raw;
	try {
		res = await fetch( url, {
			method,
			credentials: 'same-origin',
			headers: {
				'Content-Type': 'application/json',
				'X-WP-Nonce': cfg.nonce,
			},
			body: body ? JSON.stringify( body ) : null,
			...( controller ? { signal: controller.signal } : {} ),
		} );

		// Read the raw body first so we can detect responses that are *almost* JSON but have
		// been corrupted by stray output (e.g. a compromised core/plugin file echoing a payload
		// before WordPress sends the REST JSON). Silently treating those as {} produces baffling
		// downstream errors (an undefined scan_id → HTTP 422), so we surface them explicitly.
		raw = await res.text();
	} catch ( e ) {
		if ( controller && controller.signal.aborted ) {
			const err = new Error( __( 'The server did not answer in time. Check the connection and try again.', 'loyal-security' ) );
			err.status = 0;
			err.code = 'loyalsec_timeout';
			throw err;
		}
		throw e;
	} finally {
		if ( timer ) clearTimeout( timer );
	}
	let json = null;
	let parseFailed = false;
	try {
		json = raw ? JSON.parse( raw ) : {};
	} catch ( e ) {
		// Retry by trimming any garbage before the first JSON token — a classic injected
		// `echo` leaves valid JSON intact but prefixes it with noise.
		const start = raw.search( /[\[{]/ );
		if ( start > 0 ) {
			try {
				json = JSON.parse( raw.slice( start ) );
			} catch ( e2 ) {
				parseFailed = true;
			}
		} else {
			parseFailed = true;
		}
	}

	if ( parseFailed ) {
		const leak = raw.replace( /\s+/g, ' ' ).trim().slice( 0, 120 );
		const err = new Error(
			sprintf( /* translators: 1: HTTP status code, 2: the first characters of the unexpected output. */ __( 'The server returned a non-JSON response (HTTP %1$s). This usually means injected or stray output is corrupting responses — check recently modified core/plugin files. Leading output: "%2$s"', 'loyal-security' ), res.status, leak )
		);
		err.status = res.status;
		err.code = 'loyalsec_corrupt_response';
		err.raw = raw;
		throw err;
	}

	json = json || {};

	if ( ! res.ok ) {
		const message = json && json.message ? json.message : sprintf( /* translators: %s: HTTP status code. */ __( 'Request failed (HTTP %s)', 'loyal-security' ), res.status );
		const err = new Error( message );
		err.status = res.status;
		err.code = json && json.code ? json.code : 'http_error';
		// WP_Error's extra data (anything besides `status`) rides along in `json.data` — e.g.
		// AuthController's login-url failure attaches `nginx_snippet` here so a caller can show
		// the manual fallback even when the request itself failed, not just when it succeeded.
		err.data = json && json.data ? json.data : null;

		throw err;
	}

	// A 200 response that doesn't carry our { success, data } envelope but *did* contain a
	// leading-noise recovery means output was injected ahead of valid JSON — flag it.
	return json && Object.prototype.hasOwnProperty.call( json, 'data' ) ? json.data : json;
}

/*
 * Reads are paced. Every REST call is a full WordPress boot on the server, and a screen used to start
 * about ten at once (several of them the same one), which can take most of a small server's PHP workers
 * for a moment. Reads now share three lanes (a fourth waits for a free one), and a read that is already
 * on its way is shared instead of sent twice. Writes are never queued behind reads.
 */
export const MAX_PARALLEL_READS = 3;
const waiting = [];
const inFlight = new Map();
let running = 0;

function pump() {
	while ( running < MAX_PARALLEL_READS && waiting.length ) {
		const job = waiting.shift();
		running++;
		job.start().then( job.resolve, job.reject ).finally( () => {
			running--;
			pump();
		} );
	}
}

function pacedGet( path, params ) {
	// Same path and the same filters: one request, shared (a result is never kept for later).
	const key = path + '?' + JSON.stringify( params || {} );
	if ( inFlight.has( key ) ) {
		return inFlight.get( key );
	}
	const promise = new Promise( ( resolve, reject ) => {
		waiting.push( { start: () => request( path, { method: 'GET', params, timeout: READ_TIMEOUT_MS } ), resolve, reject } );
		pump();
	} ).finally( () => {
		if ( inFlight.get( key ) === promise ) inFlight.delete( key );
	} );
	inFlight.set( key, promise );
	return promise;
}

/**
 * Run `fn` every `ms` while this browser tab is visible, and once when the tab becomes visible again.
 * A hidden tab makes no requests. Returns the function that stops it.
 *
 * @param {Function} fn Work to repeat.
 * @param {number}   ms Interval in milliseconds.
 * @return {Function} Cleanup.
 */
export function everyWhileVisible( fn, ms ) {
	const id = setInterval( () => {
		if ( ! document.hidden ) fn();
	}, ms );
	const onVisible = () => {
		if ( ! document.hidden ) fn();
	};
	document.addEventListener( 'visibilitychange', onVisible );
	return () => {
		clearInterval( id );
		document.removeEventListener( 'visibilitychange', onVisible );
	};
}

/**
 * A write is sent at once. Reads already in flight stop being shared from the moment it starts until it ends, so a
 * read asked for after a save is never answered by one that began before it (that answer could be the old data).
 */
function write( path, options ) {
	inFlight.clear();
	return request( path, options ).finally( () => inFlight.clear() );
}

export const api = {
	get: ( path, params ) => pacedGet( path, params ),
	post: ( path, body ) => write( path, { method: 'POST', body } ),
	put: ( path, body ) => write( path, { method: 'PUT', body } ),
	patch: ( path, body ) => write( path, { method: 'PATCH', body } ),
	del: ( path, body ) => write( path, { method: 'DELETE', body } ),
};

export const config = cfg;

/**
 * Save text returned by a REST endpoint as a file in the browser. Download endpoints return
 * JSON ({ filename, content, mime }) rather than streaming raw output; this turns that into a
 * normal file download via a temporary Blob URL.
 *
 * @param {string} filename Suggested file name.
 * @param {string} content  File contents.
 * @param {string} [mime]   MIME type.
 */
export function saveFile( filename, content, mime = 'application/octet-stream' ) {
	const blob = new Blob( [ content ], { type: mime } );
	const url  = URL.createObjectURL( blob );
	const a    = document.createElement( 'a' );
	a.href     = url;
	a.download = filename;
	document.body.appendChild( a );
	a.click();
	a.remove();
	setTimeout( () => URL.revokeObjectURL( url ), 0 );
}
