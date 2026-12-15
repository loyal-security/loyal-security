/**
 * How old a stored scan result is, in whole days, and whether it is old enough to say so.
 * Pure (no DOM, no WordPress globals) so it can be tested on its own.
 */

/** Default age, in days, after which the Attack Surface result is called out. PHP can change it (loyalsec_exposure_stale_days). */
export const EXPOSURE_STALE_DAYS = 7;

/**
 * @param {number} scannedAt Unix time of the scan, in seconds.
 * @param {number} nowMs     Current time in milliseconds.
 * @param {number} staleDays Age in days above which the result counts as old.
 * @return {{days:number, stale:boolean}}
 */
export function resultAge( scannedAt, nowMs, staleDays ) {
	const secs = Math.max( 0, Math.floor( nowMs / 1000 ) - Number( scannedAt || 0 ) );
	const days = Math.floor( secs / 86400 );
	const limit = Number( staleDays );
	return { days, stale: limit >= 1 && days > limit };
}

/** The stale-after setting handed over by PHP, or the default when it is missing or unusable. */
export function configuredStaleDays( cfg ) {
	const n = Number( cfg && cfg.exposure_stale_days );
	return Number.isFinite( n ) && n >= 1 ? Math.floor( n ) : EXPOSURE_STALE_DAYS;
}
