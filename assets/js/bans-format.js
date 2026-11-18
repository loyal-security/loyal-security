/**
 * Words and numbers for the Firewall > Active bans lists (KAN-155 / KAN-156): who made a ban, and how long ago.
 * Pure functions (no React, no DOM), so docs/tests/kan155-bans-view.test.cjs runs them under Node.
 */
import { __, _n, sprintf } from './i18n.js';

/** Bans per page in both lists. */
export const BANS_PER_PAGE = 50;

/**
 * Who created a ban (BanStore `source`). Unknown sources are shown as stored. Keep in step with
 * BanStore::source_labels() in PHP: the search box matches these names as well as the stored source.
 * The IP reputation feed is the only source in the second list (BanStore::FEED_SOURCE).
 */
export function sourceLabels() {
	return {
		manual: __( 'Manual', 'loyal-security' ),
		bruteforce: __( 'Brute-force protection', 'loyal-security' ),
		ddos: __( 'DDoS protection', 'loyal-security' ),
		honeypot: __( 'Honeypot trap', 'loyal-security' ),
		imported: __( 'Imported', 'loyal-security' ),
		// Sources the Pro plugin adds.
		ip_reputation: __( 'IP reputation feed', 'loyal-security' ),
		cloudflare: __( 'Cloudflare', 'loyal-security' ),
		under_attack: __( 'Under Attack Mode', 'loyal-security' ),
		ai_sentinel: __( 'Sentinel AI', 'loyal-security' ),
	};
}

export function sourceLabel( source ) {
	const labels = sourceLabels();
	return Object.prototype.hasOwnProperty.call( labels, source ) ? labels[ source ] : source;
}

/**
 * "5 minutes ago" for a Unix time, measured against the server's clock (`now` comes with every answer, so a
 * wrong clock on the admin's computer does not matter). 0 means the date was never recorded.
 */
export function agoText( ts, now ) {
	if ( ! ts ) return '—';
	const secs = Math.max( 0, Math.round( now - ts ) );
	if ( secs < 60 ) return __( 'just now', 'loyal-security' );
	const mins = Math.floor( secs / 60 );
	if ( mins < 60 ) return sprintf( /* translators: %s: number of minutes. */ _n( '%s minute ago', '%s minutes ago', mins, 'loyal-security' ), mins );
	const hours = Math.floor( mins / 60 );
	if ( hours < 24 ) return sprintf( /* translators: %s: number of hours. */ _n( '%s hour ago', '%s hours ago', hours, 'loyal-security' ), hours );
	const days = Math.floor( hours / 24 );
	if ( days < 60 ) return sprintf( /* translators: %s: number of days. */ _n( '%s day ago', '%s days ago', days, 'loyal-security' ), days );
	const months = Math.floor( days / 30 );
	if ( months < 24 ) return sprintf( /* translators: %s: number of months. */ _n( '%s month ago', '%s months ago', months, 'loyal-security' ), months );
	const years = Math.floor( days / 365 );
	return sprintf( /* translators: %s: number of years. */ _n( '%s year ago', '%s years ago', years, 'loyal-security' ), years );
}

/** "in 15 minutes" for a ban's expiry; a ban that has run out reads "expired". 0 means it never expires. */
export function untilText( ts, now ) {
	if ( ! ts ) return __( 'Never', 'loyal-security' );
	const secs = Math.round( ts - now );
	if ( secs <= 0 ) return __( 'Expired', 'loyal-security' );
	if ( secs < 60 ) return __( 'in under a minute', 'loyal-security' );
	const mins = Math.floor( secs / 60 );
	if ( mins < 60 ) return sprintf( /* translators: %s: number of minutes. */ _n( 'in %s minute', 'in %s minutes', mins, 'loyal-security' ), mins );
	const hours = Math.floor( mins / 60 );
	if ( hours < 24 ) return sprintf( /* translators: %s: number of hours. */ _n( 'in %s hour', 'in %s hours', hours, 'loyal-security' ), hours );
	const days = Math.floor( hours / 24 );
	return sprintf( /* translators: %s: number of days. */ _n( 'in %s day', 'in %s days', days, 'loyal-security' ), days );
}

/** The exact time for a tooltip: the server formats it in the site's time zone. */
export function exactText( local ) {
	return local ? sprintf( /* translators: %s: a date and time, e.g. 2026-11-14 09:30:00. */ __( '%s (site time)', 'loyal-security' ), local ) : __( 'The date was not recorded for this ban.', 'loyal-security' );
}

/** A ban with no expiry reads as permanent, whatever its stored type (the firewall treats it the same way). */
export function isPermanent( ban ) {
	return 'permanent' === ban.type || ! ban.expires_ts;
}

/** The query for GET /firewall/bans (undefined values are dropped by the API client). */
export function bansQuery( { group, search, order, offset } ) {
	return {
		source_group: group,
		search: ( search || '' ).trim() || undefined,
		orderby: 'created_at',
		order: 'asc' === order ? 'asc' : 'desc',
		per_page: BANS_PER_PAGE,
		offset: offset || 0,
	};
}

/**
 * Where to go after an answer arrives: when the page we asked for is empty because the last rows of it were
 * just removed (or the list shrank), step back to the last page that has rows.
 *
 * @return {number|null} The offset to ask for instead, or null when the answer can be shown as it is.
 */
export function offsetAfterAnswer( offset, total, itemCount ) {
	if ( offset > 0 && 0 === itemCount && total > 0 ) {
		return Math.max( 0, Math.floor( ( total - 1 ) / BANS_PER_PAGE ) * BANS_PER_PAGE );
	}
	return null;
}

/** "Showing 1 to 50 of 1,758" (the numbers formatted for the browser's language). */
export function rangeText( offset, count, total ) {
	const fmt = ( n ) => Number( n ).toLocaleString();
	return sprintf( /* translators: 1: first item shown, 2: last item shown, 3: total number of items in the list. */ __( 'Showing %1$s to %2$s of %3$s', 'loyal-security' ), fmt( total ? offset + 1 : 0 ), fmt( offset + count ), fmt( total ) );
}
