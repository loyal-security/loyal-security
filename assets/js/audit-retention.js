/**
 * How long the audit log really reaches back. The log keeps events for `retention_days` days and at most
 * `max_rows` rows; on a busy site the row limit is reached first and the oldest events go long before the
 * days are up. Pure (no DOM, no WordPress globals) so it can be tested on its own.
 */

/** The log counts as "at the cap" from this share of the row limit. */
export const NEAR_CAP = 0.95;

/**
 * @param {{rows:number, max_rows:number, oldest:?string, retention_days:number}} stats The /logs/stats payload.
 * @param {number} nowMs Current time in milliseconds.
 * @return {?{days:number}} How many days the stored events cover, or null when the days limit is what decides.
 */
export function effectiveRetention( stats, nowMs ) {
	if ( ! stats || ! ( Number( stats.max_rows ) > 0 ) || ! stats.oldest ) return null;
	if ( Number( stats.rows ) < NEAR_CAP * Number( stats.max_rows ) ) return null;
	const oldest = Date.parse( String( stats.oldest ).replace( ' ', 'T' ) + 'Z' );
	if ( ! Number.isFinite( oldest ) ) return null;
	const ageDays = ( nowMs - oldest ) / 86400000;
	if ( ageDays < 0 || ageDays >= Number( stats.retention_days ) ) return null;
	return { days: Math.max( 1, Math.round( ageDays ) ) };
}
