/**
 * Which kinds of files a file-integrity run could not compare with a baseline yet (KAN-190).
 * Pure functions (no React, no DOM), so docs/tests/kan190-integrity-baseline.test.cjs runs them under Node.
 */
import { __, sprintf } from './i18n.js';

/**
 * The kinds that have at least one item without a baseline: 'themes', 'plugins', 'mu', 'dropins'.
 * A kind with nothing installed is never listed (an empty must-use folder has nothing to compare).
 *
 * @param {Object|null} integrity The result of the last integrity run.
 * @return {string[]} Kind keys, in display order.
 */
export function unbaselinedKinds( integrity ) {
	if ( ! integrity ) {
		return [];
	}
	const missing = ( list ) => ( list || [] ).some( ( s ) => s && s.has_baseline === false );
	const mu = integrity.mu || [];
	const kinds = [];
	if ( missing( integrity.themes ) ) {
		kinds.push( 'themes' );
	}
	if ( integrity.plugins && missing( integrity.plugins.unverifiable ) ) {
		kinds.push( 'plugins' );
	}
	if ( missing( mu.filter( ( m ) => m && m.source !== 'dropins' ) ) ) {
		kinds.push( 'mu' );
	}
	if ( missing( mu.filter( ( m ) => m && m.source === 'dropins' ) ) ) {
		kinds.push( 'dropins' );
	}
	return kinds;
}

/**
 * The names of the kinds, as one list for a sentence.
 *
 * @param {string[]} kinds Result of unbaselinedKinds().
 * @return {string} For example "themes, must-use plugins".
 */
export function kindNames( kinds ) {
	const names = {
		themes: __( 'themes', 'loyal-security' ),
		plugins: __( 'plugins that WordPress.org cannot verify', 'loyal-security' ),
		mu: __( 'must-use plugins', 'loyal-security' ),
		dropins: __( 'drop-ins', 'loyal-security' ),
	};
	return kinds.map( ( k ) => names[ k ] || k ).join( ', ' );
}

/**
 * The text of the "no baseline yet" notice, or '' when every kind that has items has a baseline.
 *
 * @param {Object|null} integrity The result of the last integrity run.
 * @return {string} The notice, or ''.
 */
export function baselineNotice( integrity ) {
	const kinds = unbaselinedKinds( integrity );
	if ( ! kinds.length ) {
		return '';
	}
	return sprintf(
		/* translators: %s: list of file kinds without a baseline, for example "themes, must-use plugins". */
		__( '⚠️ No baseline recorded yet for: %s. Click “Snapshot baseline” so tampering — and any newly-planted drop-in backdoor or malicious premium plugin — can be detected on future runs.', 'loyal-security' ),
		kindNames( kinds )
	);
}
