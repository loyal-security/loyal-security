/**
 * The optional "last N hours" window of the Audit Log (#/logs?since_hours=24, opened by the Dashboard tiles): reading the value
 * and the words for it. The server does the real checking and clamps to the retention window; a value that is not a whole
 * number of hours of at least 1 is ignored here too, so the list is then simply not narrowed.
 */
import { _n, sprintf } from './i18n.js';

/** @param {*} raw A hash or request value. @return {number} Hours, or 0 for "no window". */
export function parseSinceHours( raw ) {
	const text = String( raw === undefined || raw === null ? '' : raw ).trim();
	if ( ! /^[0-9]{1,9}$/.test( text ) ) return 0;
	const hours = parseInt( text, 10 );
	return hours >= 1 ? hours : 0;
}

/** "Last 24 hours", "Last 7 days", "Last 1 hour". */
export function windowText( hours ) {
	const n = parseSinceHours( hours );
	if ( 0 === n ) return '';
	if ( 0 === n % 24 ) {
		const days = n / 24;
		/* translators: %s: number of days. */
		return sprintf( _n( 'Last %s day', 'Last %s days', days, 'loyal-security' ), days );
	}
	/* translators: %s: number of hours. */
	return sprintf( _n( 'Last %s hour', 'Last %s hours', n, 'loyal-security' ), n );
}
