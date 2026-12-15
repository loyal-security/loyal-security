/**
 * Vulnerability findings, shaped for the findings table.
 *
 * The scanner stores a plugin/theme vulnerability as a finding whose `snippet` is a JSON object
 * (title, cve_id, type, slug, installed, fixed_in, cvss_score, severity_label, source, ...).
 * This module reads that, merges entries that carry the same title, and groups what is left per
 * plugin/theme so a plugin with many advisories is one row that expands. It changes nothing that
 * is stored: severity, scoring and the per-finding actions stay with the finding itself.
 *
 * Pure functions, no DOM and no WordPress globals, so they can be tested on their own.
 */

/** @param {object} f A finding row from /scan/findings. */
export function isVulnerabilityFinding( f ) {
	return !! f && 'vulnerability' === f.category;
}

/**
 * Read the context of a vulnerability finding. Never throws: a row whose snippet is not JSON
 * (an older row, a hand-edited one) falls back to what the path and rule say.
 */
export function parseVulnDetail( f ) {
	let d = {};
	try {
		const parsed = JSON.parse( String( f.snippet || '' ) );
		if ( parsed && 'object' === typeof parsed && ! Array.isArray( parsed ) ) d = parsed;
	} catch ( e ) { /* fall back below */ }
	const m = String( f.path || '' ).match( /^(plugin|theme|core):(.*)$/ );
	const type = String( d.type || ( m ? m[ 1 ] : '' ) );
	const slug = String( d.slug || ( m && 'core' !== m[ 1 ] ? m[ 2 ] : '' ) || ( 'core' === type ? 'wordpress' : '' ) );
	const cve = String( d.cve_id || f.rule || '' );
	const score = null === d.cvss_score || undefined === d.cvss_score || '' === d.cvss_score ? NaN : Number( d.cvss_score );
	return {
		title: String( d.title || '' ).trim() || cve,
		cve_id: cve,
		type,
		slug,
		installed: String( d.installed || '' ),
		fixed_in: String( d.fixed_in || '' ),
		cvss: Number.isFinite( score ) ? score : null,
		severity_label: String( d.severity_label || '' ).toLowerCase(),
		source: String( d.source || '' ),
	};
}

/** Compare two dotted version strings: negative, zero or positive. Non-numeric parts compare as text. */
export function compareVersions( a, b ) {
	const pa = String( a || '' ).split( /[.\-+_]/ );
	const pb = String( b || '' ).split( /[.\-+_]/ );
	const n = Math.max( pa.length, pb.length );
	for ( let i = 0; i < n; i++ ) {
		const x = pa[ i ] ?? '0';
		const y = pb[ i ] ?? '0';
		const nx = /^\d+$/.test( x ), ny = /^\d+$/.test( y );
		if ( nx && ny ) {
			if ( Number( x ) !== Number( y ) ) return Number( x ) - Number( y );
		} else if ( x !== y ) {
			return x < y ? -1 : 1;
		}
	}
	return 0;
}

function highestVersion( list ) {
	let best = '';
	list.forEach( ( v ) => { if ( v && ( '' === best || compareVersions( v, best ) > 0 ) ) best = v; } );
	return best;
}

/**
 * Turn the (already filtered) findings into table rows.
 *
 * - `{ kind: 'finding', f }`: anything that is not a plugin/theme/core vulnerability, untouched.
 * - `{ kind: 'vuln', entry }`: a plugin/theme with one distinct vulnerability.
 * - `{ kind: 'group', group }`: a plugin/theme with several; `group.entries` are the distinct ones.
 *
 * A group is placed where its first finding was, so the server's severity ordering is kept.
 *
 * @param {Array} findings Findings in display order.
 */
export function buildFindingRows( findings ) {
	const rows = [];
	const groups = new Map();
	( findings || [] ).forEach( ( f ) => {
		if ( ! isVulnerabilityFinding( f ) ) {
			rows.push( { kind: 'finding', f } );
			return;
		}
		const d = parseVulnDetail( f );
		const key = d.type + ':' + d.slug;
		let g = groups.get( key );
		if ( ! g ) {
			g = { key, type: d.type, slug: d.slug, installed: d.installed, entries: [], byTitle: new Map(), findings: [], severity: 0, source: '' };
			groups.set( key, g );
			rows.push( { kind: 'pending', group: g } );
		}
		g.findings.push( f );
		g.severity = Math.max( g.severity, Number( f.severity ) || 0 );
		if ( ! g.installed ) g.installed = d.installed;
		const tkey = d.title.toLowerCase();
		let e = g.byTitle.get( tkey );
		if ( ! e ) {
			e = { key: key + '#' + tkey, title: d.title, cves: [], findings: [], fixedIns: [], cvss: null, severity: 0, severity_label: '', source: '' };
			g.byTitle.set( tkey, e );
			g.entries.push( e );
		}
		e.findings.push( f );
		if ( d.cve_id && ! e.cves.includes( d.cve_id ) ) e.cves.push( d.cve_id );
		if ( d.fixed_in ) e.fixedIns.push( d.fixed_in );
		if ( null !== d.cvss && ( null === e.cvss || d.cvss > e.cvss ) ) e.cvss = d.cvss;
		const sev = Number( f.severity ) || 0;
		if ( sev >= e.severity ) { e.severity = sev; if ( d.severity_label ) e.severity_label = d.severity_label; }
		if ( ! e.source ) e.source = d.source;
		if ( ! g.source ) g.source = d.source;
	} );
	return rows.map( ( r ) => {
		if ( 'pending' !== r.kind ) return r;
		const g = r.group;
		g.entries.forEach( ( e ) => { e.fixed_in = highestVersion( e.fixedIns ); e.type = g.type; e.slug = g.slug; e.installed = g.installed; } );
		g.count = g.entries.length;
		g.fixedIn = highestVersion( g.entries.map( ( e ) => e.fixed_in ) );
		g.fixedCount = g.entries.filter( ( e ) => !! e.fixed_in ).length;
		delete g.byTitle;
		return 1 === g.entries.length ? { kind: 'vuln', entry: g.entries[ 0 ] } : { kind: 'group', group: g };
	} );
}

/** True when any listed vulnerability came from the Wordfence Intelligence feed (attribution is required then). */
export function hasWordfenceSource( findings ) {
	return ( findings || [] ).some( ( f ) => isVulnerabilityFinding( f ) && 'wordfence' === parseVulnDetail( f ).source.toLowerCase() );
}

/** Findings sent to the server at once when several are ignored together. */
export const IGNORE_CHUNK = 20;

/** A list cut into pieces of at most `size` items (a size under 1 gives one piece per item). */
export function chunksOf( list, size = IGNORE_CHUNK ) {
	const n = Math.max( 1, Math.floor( Number( size ) ) || 1 );
	const out = [];
	for ( let i = 0; i < ( list || [] ).length; i += n ) out.push( list.slice( i, i + n ) );
	return out;
}
