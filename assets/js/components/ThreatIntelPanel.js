/**
 * Threat Intelligence panel — feed status and CVE vulnerability table.
 *
 * Every site gets every dataset and the vulnerability scanner; updates arrive twice a day, or
 * hourly with a Loyal Security Pro subscription to the feed service.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, LoadError, severityTone } from './ui.js';
import { useStore } from '../store.js';
import { usePaged, ListSearch, matchesQuery } from './PaginatedList.js';
import { __, sprintf, interpolate } from '../i18n.js';

export function ThreatIntelPanel() {
	const store = useStore();
	const [ status, setStatus ]     = useState( null );
	const [ statusError, setStatusError ] = useState( null );
	const [ vulns, setVulns ]       = useState( null );
	const [ vulnsError, setVulnsError ] = useState( null );
	const [ syncing, setSyncing ]       = useState( false );
	const [ conn, setConn ]             = useState( null );
	const [ testing, setTesting ]       = useState( false );
	const [ registering, setRegistering ] = useState( false );

	const loadStatus = () =>
		api.get( '/threatintel/status' )
			.then( ( d ) => { setStatus( d ); setStatusError( null ); } )
			.catch( ( e ) => {
				store.toast( e.message, 'error' );
				setStatusError( e.message || __( 'Failed to load feed status.', 'loyal-security' ) );
			} );

	const loadVulns = () =>
		api.get( '/threatintel/vulnerabilities' )
			.then( ( d ) => { setVulns( d ); setVulnsError( null ); } )
			.catch( ( e ) => {
				store.toast( e.message, 'error' );
				setVulnsError( e.message || __( 'Failed to load vulnerabilities.', 'loyal-security' ) );
			} );

	useEffect( () => {
		loadStatus();
		loadVulns();
	}, [] );

	const sync = async () => {
		setSyncing( true );
		try {
			const s = await api.post( '/threatintel/sync', {} );
			setStatus( s );

			const result = s.sync_result || {};
			const errorDatasets = Object.keys( result.errors || {} );
			if ( result.synced ) {
				store.toast( __( 'Feed synced — new rules downloaded.', 'loyal-security' ), 'success' );
			} else if ( errorDatasets.length > 0 ) {
				store.toast( sprintf( /* translators: %s: comma-separated list of data sets, e.g. WAF rules, CVE DB. */ __( 'Sync failed for: %s.', 'loyal-security' ), errorDatasets.map( datasetLabel ).join( ', ' ) ), 'error' );
			} else {
				store.toast( __( 'Already up to date — no new signatures available from the feed right now.', 'loyal-security' ), 'info' );
			}

			loadVulns();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setSyncing( false );
		}
	};

	const runConnectionTest = async () => {
		setTesting( true );
		try {
			const res = await api.post( '/threatintel/connection-test', {} );
			setConn( res );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setTesting( false );
		}
	};

	/**
	 * Grant bypass-telemetry consent (if not already given) and register this install with
	 * LicenseKit right now — the same action available on the Bypass Telemetry settings screen,
	 * surfaced here too since this is where the operator sees "Install recognized" fail.
	 */
	const registerInstall = async () => {
		setRegistering( true );
		try {
			// force: true — discards any existing local secret first. Without it, a stale/orphaned
			// secret (e.g. the server-side record was lost) makes this button a silent no-op
			// forever, since ensure_secret() short-circuits once ANY non-empty secret is stored
			// locally, regardless of whether the server still recognizes it.
			const res = await api.post( '/telemetry/consent', { accepted: true, force: true } );
			store.toast( res.registered ? __( 'Registered with LicenseKit.', 'loyal-security' ) : __( 'Consent granted, but registration failed — try again shortly.', 'loyal-security' ), res.registered ? 'success' : 'error' );
			await runConnectionTest();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setRegistering( false );
		}
	};

	if ( ! status ) {
		if ( statusError ) {
			return h( Card, { title: __( 'Threat Intelligence', 'loyal-security' ) }, h( LoadError, { message: statusError, onRetry: loadStatus } ) );
		}
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	const isPro    = status.tier === 'pro';
	const channel  = status.channel || 'free';
	const lastSync = status.last_sync || '—';
	const versions = status.feed_versions || {};

	return h( Fragment, null,

		/* Status card */
		h( Card, {
			title: __( 'Threat Intelligence Feed', 'loyal-security' ),
			actions: h( 'div', { style: { display: 'flex', gap: '8px', alignItems: 'center' } },
				h( Button, {
					variant: 'ghost',
					disabled: testing,
					onClick: runConnectionTest,
					title: __( 'Check that this site can reach LicenseKit and is authenticated correctly', 'loyal-security' ),
				}, testing ? __( 'Testing…', 'loyal-security' ) : __( 'Test connection', 'loyal-security' ) ),
				h( Button, {
					variant: 'primary',
					disabled: syncing,
					onClick: sync,
				}, syncing ? __( 'Syncing…', 'loyal-security' ) : __( 'Sync now', 'loyal-security' ) ),
			),
		},
			h( 'div', { className: 'ts-tiles' },
				h( StatusTile, { label: __( 'Channel', 'loyal-security' ), value: 'pro' === channel ? __( 'PRO', 'loyal-security' ) : ( 'free' === channel ? __( 'FREE', 'loyal-security' ) : channel.toUpperCase() ),
					tone: isPro ? 'success' : 'neutral' } ),
				h( StatusTile, { label: __( 'Last sync', 'loyal-security' ), value: lastSync } ),
				h( StatusTile, { label: __( 'WAF rules', 'loyal-security' ), value: versions.waf || '—' } ),
				h( StatusTile, { label: __( 'Malware sigs', 'loyal-security' ), value: versions.malware || '—' } ),
				h( StatusTile, { label: __( 'Patches', 'loyal-security' ), value: versions.patches || '—' } ),
				h( StatusTile, { label: __( 'CVE DB', 'loyal-security' ), value: versions.cve || '—' } ),
			)
		),

		/* Connection self-test result (only after the operator runs it) */
		conn && h( ConnectionTestCard, { conn, onRegister: registerInstall, registering } ),

		/* Patch-gap protection (early virtual patching) */
		h( PatchGapCard, { patchGap: status.patch_gap } ),

		/* The feed service delivers updates twice a day; a Pro subscription makes it hourly. */
		! isPro && h( Card, { title: __( 'Hourly updates with Pro', 'loyal-security' ) },
			h( 'p', { style: { marginBottom: '12px' } },
				interpolate(
					__( 'This site receives firewall, malware and vulnerability data twice a day. A Pro subscription to the feed service delivers the same updates <strong>every hour</strong>.', 'loyal-security' ),
					{ strong: h( 'strong' ) }
				)
			),
			h( 'a', { href: '#/upgrade', className: 'ts-btn' }, __( 'See upgrade options →', 'loyal-security' ) )
		),

		/* Vulnerability status summary */
		h( VulnerabilityStatusCard, { vulns, isPro, lastSync } ),

		/* Vulnerabilities table */
		h( VulnerabilitiesCard, { vulns, vulnsError, onRetry: loadVulns, isPro, store } )
	);
}

/**
 * Renders the LicenseKit connection self-test: liveness + the /diagnostics report, translated
 * into a pass/fail line per link (reachability, install, signature, license) with the exact fix
 * for whatever is wrong — mirrors the symptom→fix table in docs/plugin-integration.md §6.
 */
function ConnectionTestCard( { conn, onRegister, registering } ) {
	const d = conn.diagnostics || null;
	const reachable = !! ( conn.health && conn.health.ok );
	const needsRegister = !! ( d && d.install && ! d.install.registered );

	// Overall verdict.
	const chainOk = reachable && d &&
		d.install && d.install.registered &&
		( d.signature === 'valid' || d.signature === 'missing' );

	const rows = [];
	const row = ( ok, label, detail ) => rows.push(
		h( 'li', { key: label, className: 'ts-modlist__item' },
			h( 'span', null,
				h( 'span', { style: { marginRight: '6px' } }, ok ? '✅' : ( ok === null ? '➖' : '❌' ) ),
				label
			),
			detail && h( 'span', { className: 'ts-muted', style: { fontSize: '12px' } }, detail )
		)
	);

	row( reachable, __( 'Reachable', 'loyal-security' ), reachable ? ( conn.base || '' ) : ( conn.error === 'not_configured' ? __( 'No API base configured', 'loyal-security' ) : ( conn.base ? sprintf( /* translators: %s: server URL. */ __( 'Cannot reach %s', 'loyal-security' ), conn.base ) : __( 'Cannot reach the server', 'loyal-security' ) ) ) );

	if ( d ) {
		const inst = d.install || {};
		row( !! inst.recognized, __( 'Install recognized', 'loyal-security' ), inst.registered ? __( 'HMAC secret registered', 'loyal-security' ) : __( 'Call telemetry/register (grant consent)', 'loyal-security' ) );

		const sigOk = d.signature === 'valid' ? true : ( d.signature === 'missing' ? null : false );
		row( sigOk, sprintf( /* translators: %s: signature status code, e.g. valid. */ __( 'Signature: %s', 'loyal-security' ), d.signature || '—' ), sigInterpretation( d.signature ) );

		const lic = d.license || {};
		const tier = lic.tier || 'free';
		row( tier === 'pro', 'pro' === tier ? __( 'License tier: Pro', 'loyal-security' ) : ( 'free' === tier ? __( 'License tier: Free', 'loyal-security' ) : sprintf( /* translators: %s: licence tier code. */ __( 'License tier: %s', 'loyal-security' ), tier ) ), tier === 'pro' ? '' : __( 'Free/unknown — check the X-LoyalSec-License hash or plan', 'loyal-security' ) );

		const skew = Math.abs( Number( d.clock_skew_seconds || 0 ) );
		row( skew < 300, sprintf( /* translators: %s: number of seconds. */ __( 'Clock skew: %ss', 'loyal-security' ), d.clock_skew_seconds ?? '?' ), skew < 300 ? '' : __( 'Fix server NTP — reputation will reject as stale', 'loyal-security' ) );

		if ( d.require_hmac ) {
			row( d.signature === 'valid', __( 'HMAC enforced by server', 'loyal-security' ), d.signature === 'valid' ? '' : __( 'Server now requires a valid signature', 'loyal-security' ) );
		}
	}

	return h( Card, {
		title: __( '🔌 LicenseKit connection test', 'loyal-security' ),
		actions: h( Badge, { tone: chainOk ? 'success' : 'danger' }, chainOk ? __( 'Wired correctly', 'loyal-security' ) : __( 'Needs attention', 'loyal-security' ) ),
	},
		! d && ! reachable && h( 'p', { className: 'ts-notice ts-notice--danger' },
			__( 'Could not reach LicenseKit. Check the API base URL and that the site has outbound network access.', 'loyal-security' ) ),
		h( 'ul', { className: 'ts-modlist' }, rows ),
		needsRegister && h( 'div', { className: 'ts-actions-row', style: { marginTop: '8px' } },
			h( Button, {
				variant: 'secondary',
				disabled: !! registering,
				onClick: onRegister,
				title: __( 'Grants bypass-telemetry consent (if not already given) and registers this install with LicenseKit for a signed HMAC secret', 'loyal-security' ),
			}, registering ? __( 'Registering…', 'loyal-security' ) : __( 'Grant consent & register', 'loyal-security' ) )
		)
	);
}

function sigInterpretation( sig ) {
	switch ( sig ) {
		case 'valid':               return '';
		case 'missing':             return __( 'Unsigned (accepted until server cutover)', 'loyal-security' );
		case 'no_secret_on_server': return __( 'Register first, then sign with the returned secret', 'loyal-security' );
		case 'invalid':             return __( 'HMAC wrong — sign the exact raw body bytes', 'loyal-security' );
		default:                    return '';
	}
}

/**
 * Early virtual patching (patch-gap protection): plugins that shipped a security fix the site
 * has not installed yet, but which are already shielded by a virtual patch from the feed.
 */
function PatchGapCard( { patchGap } ) {
	const items = ( patchGap && patchGap.items ) || [];
	const count = ( patchGap && patchGap.count ) || 0;

	return h( Card, {
		title: __( '🛡️ Early Virtual Patching', 'loyal-security' ),
		actions: h( Badge, { tone: count ? 'warning' : 'success' },
			count ? sprintf( /* translators: %s: number of plugins. */ __( '%s shielded', 'loyal-security' ), count ) : __( 'none active', 'loyal-security' ) ),
	},
		h( 'p', { className: 'ts-muted', style: { marginTop: 0 } },
			__( 'When a plugin releases a security fix, the feed can deploy a virtual patch that protects this site during the gap before you update. These plugins are shielded now — update them when convenient to remove the vulnerable code entirely.', 'loyal-security' )
		),
		count === 0
			? h( 'p', { className: 'ts-notice ts-notice--success' },
				__( '✅ No installed plugin is currently in a patch gap.', 'loyal-security' ) )
			: h( 'table', { className: 'ts-table' },
				h( 'thead', null, h( 'tr', null,
					h( 'th', null, __( 'Plugin', 'loyal-security' ) ),
					h( 'th', null, __( 'Installed', 'loyal-security' ) ),
					h( 'th', null, __( 'Fixed in', 'loyal-security' ) ),
					h( 'th', null, __( 'Issue', 'loyal-security' ) ),
					h( 'th', null, __( 'Confidence', 'loyal-security' ) ),
				) ),
				h( 'tbody', null, items.map( ( p ) =>
					h( 'tr', { key: p.rule_id || p.slug },
						h( 'td', null,
							h( 'div', null, p.name || p.slug ),
							p.detected_at && h( 'div', { style: { fontSize: '11px', opacity: '.7' } },
								sprintf( /* translators: %s: date and time. */ __( 'detected %s', 'loyal-security' ), p.detected_at ) )
						),
						h( 'td', null, p.installed_version || '—' ),
						h( 'td', null, p.version_to ? p.version_to : '—' ),
						h( 'td', null,
							h( 'span', null, patchGapTypeLabel( p.vulnerability_type ) ),
							p.summary && h( 'div', { style: { fontSize: '11px', opacity: '.7' } }, p.summary )
						),
						h( 'td', null, patchGapConfidence( p.confidence ) )
					)
				) )
			)
	);
}

function patchGapTypeLabel( t ) {
	if ( ! t ) return __( 'Security fix', 'loyal-security' );
	return String( t ).replace( /_/g, ' ' ).replace( /\b\w/g, ( c ) => c.toUpperCase() );
}

function patchGapConfidence( c ) {
	if ( c === null || c === undefined || isNaN( Number( c ) ) ) return '—';
	const pct = Math.round( Number( c ) * 100 );
	const tone = pct >= 85 ? 'success' : ( pct >= 50 ? 'warning' : 'neutral' );
	return h( Badge, { tone }, pct + '%' );
}

/**
 * At-a-glance vulnerability posture: open finding count, last scan date, a feed-quality banner
 * (community vs. real-time CVE), and the three most recent CVE findings with severity badges.
 */
function VulnerabilityStatusCard( { vulns, isPro, lastSync } ) {
	const items   = ( vulns && vulns.vulnerabilities ) || [];
	const openCnt = items.length;
	// Most recent first when a date is available, otherwise preserve feed order.
	const recent  = items
		.slice()
		.sort( ( a, b ) => vulnTime( b ) - vulnTime( a ) )
		.slice( 0, 3 );

	return h( Card, {
		title: __( 'Vulnerability Status', 'loyal-security' ),
		actions: h( Badge, { tone: openCnt ? 'danger' : 'success' }, sprintf( /* translators: %s: number of open vulnerabilities. */ __( '%s open', 'loyal-security' ), openCnt ) ),
	},
		h( 'div', { className: 'ts-tiles' },
			h( 'div', { className: 'ts-tile' },
				h( 'div', { className: 'ts-tile__value' }, openCnt ),
				h( 'div', { className: 'ts-tile__label' }, __( 'Open vulnerabilities', 'loyal-security' ) )
			),
			h( 'div', { className: 'ts-tile' },
				h( 'div', { className: 'ts-tile__value', style: { fontSize: '14px' } }, lastSync || '—' ),
				h( 'div', { className: 'ts-tile__label' }, __( 'Last scan', 'loyal-security' ) )
			)
		),

		isPro
			? h( 'p', { className: 'ts-notice ts-notice--success' }, __( '✅ Hourly vulnerability updates active.', 'loyal-security' ) )
			: h( 'p', { className: 'ts-notice ts-notice--info' }, __( 'Vulnerability data updates twice a day.', 'loyal-security' ) ),

		recent.length > 0 && h( 'ul', { className: 'ts-modlist' },
			recent.map( ( v ) => h( 'li', { key: v.id, className: 'ts-modlist__item' },
				h( 'span', null,
					h( 'code', null, v.cve_id || '—' ),
					' ',
					h( 'span', { className: 'ts-muted' }, v.title || v.slug || v.type || '' )
				),
				h( Badge, { tone: vulnTone( v ) }, vulnSevLabel( v ) )
			) )
		)
	);
}

/** Best-effort timestamp for a vulnerability finding (epoch seconds, ms, or date string). */
function vulnTime( v ) {
	const raw = v.published || v.detected_at || v.created_at || v.updated || 0;
	if ( ! raw ) return 0;
	if ( typeof raw === 'number' ) return raw < 1e12 ? raw * 1000 : raw;
	// SQL datetimes are UTC; parse them as such (a bare date like "2026-10-01" already is).
	const t = new Date( ( ( s ) => ( /T[\d:.]+$/.test( s ) ? s + 'Z' : s ) )( ( '' + raw ).replace( ' ', 'T' ) ) ).getTime();
	return isNaN( t ) ? 0 : t;
}

/**
 * Tone/label for a vulnerability, matching the Vulnerabilities table below exactly (same
 * severityTone( v.severity ) + v.severity_label/cvss_score fields) so the same finding never
 * shows two different severities depending on which card happens to render it.
 */
function vulnTone( v ) {
	const sev = Number( v.severity );
	if ( ! isNaN( sev ) && sev > 0 ) return severityTone( sev );
	const cvss = Number( v.cvss_score );
	if ( ! isNaN( cvss ) && cvss > 0 ) {
		if ( cvss >= 9 ) return 'danger';
		if ( cvss >= 7 ) return 'warning';
		if ( cvss >= 4 ) return 'info';
		return 'neutral';
	}
	return 'danger';
}

/** Translated name of a feed data set key. */
function datasetLabel( key ) {
	switch ( key ) {
		case 'waf': return __( 'WAF rules', 'loyal-security' );
		case 'malware': return __( 'Malware sigs', 'loyal-security' );
		case 'patches': return __( 'Patches', 'loyal-security' );
		case 'cve': return __( 'CVE DB', 'loyal-security' );
		default: return key;
	}
}

/** Translated vulnerability severity from the feed (critical/high/medium/low); others as sent. */
function vulnSeverityName( label ) {
	switch ( String( label || '' ).toLowerCase() ) {
		case 'critical': return __( 'Critical', 'loyal-security' );
		case 'high': return __( 'High', 'loyal-security' );
		case 'medium': return __( 'Medium', 'loyal-security' );
		case 'low': return __( 'Low', 'loyal-security' );
		default: {
			const s = String( label );
			return s.charAt( 0 ).toUpperCase() + s.slice( 1 ).toLowerCase();
		}
	}
}

function vulnSevLabel( v ) {
	if ( v.severity_label ) {
		return vulnSeverityName( v.severity_label );
	}
	const cvss = Number( v.cvss_score );
	if ( ! isNaN( cvss ) && cvss > 0 ) {
		return sprintf( /* translators: %s: CVSS score, 0 to 10. */ __( 'CVSS %s', 'loyal-security' ), cvss );
	}
	return __( 'Known CVE', 'loyal-security' );
}

function StatusTile( { label, value, tone } ) {
	return h( 'div', { className: 'ts-tile' },
		tone
			? h( Badge, { tone }, value )
			: h( 'div', { className: 'ts-tile__value' }, value ),
		h( 'div', { className: 'ts-tile__label' }, label )
	);
}

function VulnerabilitiesCard( { vulns, vulnsError, onRetry, isPro, store } ) {
	const [ vulnQuery, setVulnQuery ] = useState( '' );
	const [ vulnSeverity, setVulnSeverity ] = useState( '' ); // '' | 'critical' | 'high' | 'medium' | 'low'

	// All hooks (including the useState inside usePaged) must run unconditionally on every
	// render — the early returns below for the loading/error/empty states must come after every
	// hook call, or the hook count changes between renders and React throws error #310.
	const items = ( vulns && vulns.vulnerabilities ) || [];

	// Search + severity filter + pagination. Even after the server-side "active CVEs only" fix a
	// site on old plugins can legitimately have many advisories, so make the list navigable.
	const sevBucket = ( v ) => {
		const s = Number( v.severity );
		if ( s >= 40 || 'critical' === String( v.severity_label || '' ).toLowerCase() ) return 'critical';
		if ( s >= 30 || 'high' === String( v.severity_label || '' ).toLowerCase() ) return 'high';
		if ( s >= 20 || 'medium' === String( v.severity_label || '' ).toLowerCase() ) return 'medium';
		return 'low';
	};
	const filtered = items.filter( ( v ) => {
		if ( vulnSeverity && sevBucket( v ) !== vulnSeverity ) return false;
		return matchesQuery( v, vulnQuery, [ 'cve_id', 'title', 'slug', 'type', 'source' ] );
	} );
	const { pageItems: pagedVulns, pager: vulnsPager } = usePaged( filtered, 25 );

	if ( ! vulns ) {
		if ( vulnsError ) {
			return h( Card, { title: __( 'Vulnerabilities', 'loyal-security' ) }, h( LoadError, { message: vulnsError, onRetry } ) );
		}
		return h( Card, { title: __( 'Vulnerabilities', 'loyal-security' ) }, h( Spinner, null ) );
	}

	if ( vulns.cve_db_loaded === false ) {
		return h( Card, { title: __( 'Vulnerabilities', 'loyal-security' ) },
			h( EmptyState, {
				icon: '⚠️',
				title: __( 'CVE database not loaded', 'loyal-security' ),
				hint: __( 'The CVE advisory database has not been synced yet. Click "Sync now" above to fetch the latest advisories from the feed server.', 'loyal-security' ),
			} )
		);
	}
	// Wordfence's vulnerability database requires visible attribution wherever its data is
	// displayed — shown whenever any currently-listed finding is Wordfence-sourced, rather
	// than per-row, so it reads as a clear data-source credit rather than clutter. Source
	// value spelling is our best guess (see docs) pending confirmation from LicenseKit's dev.
	const wordfenceNotice = items.some( ( v ) => 'wordfence' === String( v.source || '' ).toLowerCase() )
		? h( 'p', { className: 'ts-notice ts-notice--info' },
			interpolate(
				/* translators: <link /> is the "Wordfence Intelligence" credit link. */
				__( 'Some vulnerability data provided by <link />.', 'loyal-security' ),
				{ link: h( 'a', { href: 'https://www.wordfence.com/', target: '_blank', rel: 'noopener noreferrer' }, 'Wordfence Intelligence' ) }
			)
		  )
		: null;

	// Feed-supplied virtual patches for a known CVE are merged into the active ruleset
	// automatically whenever virtual patching is enabled (both Standard and Optimized mode) —
	// there is no per-CVE "apply" action to perform here. So this only navigates to the
	// Firewall panel where the operator can confirm virtual patching is on and see the rule,
	// rather than firing a no-op request and toasting a fake "applied" success.
	const viewInFirewall = ( patchId ) => {
		if ( ! patchId ) return;
		window.location.hash = '#/firewall';
	};

	return h( Card, {
		title: __( 'Vulnerabilities', 'loyal-security' ),
		actions: h( Badge, { tone: items.length ? 'danger' : 'success' }, String( items.length ) ),
	},
		wordfenceNotice,
		items.length > 0 && h( 'div', { className: 'ts-toolbar', style: { display: 'flex', gap: '8px', margin: '0 0 12px', alignItems: 'center' } },
			h( ListSearch, { value: vulnQuery, onChange: setVulnQuery, placeholder: __( 'Search CVE, component, slug, source…', 'loyal-security' ) } ),
			h( 'select', { id: 'ts-vuln-severity', name: 'vuln_severity', value: vulnSeverity, onChange: ( e ) => setVulnSeverity( e.target.value ) },
				h( 'option', { value: '' }, __( 'All severities', 'loyal-security' ) ),
				h( 'option', { value: 'critical' }, __( 'Critical', 'loyal-security' ) ),
				h( 'option', { value: 'high' }, __( 'High', 'loyal-security' ) ),
				h( 'option', { value: 'medium' }, __( 'Medium', 'loyal-security' ) ),
				h( 'option', { value: 'low' }, __( 'Low', 'loyal-security' ) )
			),
			( vulnQuery || vulnSeverity ) && h( Button, { variant: 'ghost', onClick: () => { setVulnQuery( '' ); setVulnSeverity( '' ); } }, __( 'Clear', 'loyal-security' ) )
		),
		items.length === 0
			? h( EmptyState, { icon: '✅', title: __( 'No vulnerabilities found', 'loyal-security' ),
				hint: __( 'No installed plugins, themes, or core match the CVE database.', 'loyal-security' ) } )
			: filtered.length === 0
			? h( EmptyState, { icon: '🔍', title: __( 'No matching vulnerabilities', 'loyal-security' ), hint: __( 'Try a different search term or clear the filter.', 'loyal-security' ) } )
			: h( Fragment, null, h( 'table', { className: 'ts-table' },
				h( 'thead', null, h( 'tr', null,
					h( 'th', null, __( 'CVE', 'loyal-security' ) ),
					h( 'th', null, __( 'Component', 'loyal-security' ) ),
					h( 'th', null, __( 'Severity', 'loyal-security' ) ),
					h( 'th', null, __( 'Installed', 'loyal-security' ) ),
					h( 'th', null, __( 'Fixed in', 'loyal-security' ) ),
					h( 'th', null, __( 'Source', 'loyal-security' ) ),
					h( 'th', null, __( 'Protection', 'loyal-security' ) ),
				) ),
				h( 'tbody', null, pagedVulns.map( ( v ) =>
					h( 'tr', { key: v.id },
						h( 'td', null, h( 'code', null, v.cve_id ) ),
						h( 'td', null,
							h( 'div', null, v.title ),
							h( 'div', { style: { fontSize: '11px', opacity: '.7' } }, v.slug || v.type )
						),
						h( 'td', null, h( Badge, { tone: severityTone( v.severity ) },
							( v.severity_label ? vulnSeverityName( v.severity_label ) : null ) || ( null != v.cvss_score ? sprintf( /* translators: %s: CVSS score, 0 to 10. */ __( 'CVSS %s', 'loyal-security' ), v.cvss_score ) : '—' ) ) ),
						h( 'td', null, v.installed || '—' ),
						h( 'td', null, v.max_version ? '<= ' + v.max_version : '—' ),
						h( 'td', null, v.source || '—' ),
						h( 'td', null,
							v.virtual_patch_id
								? h( Button, {
									variant: 'secondary',
									onClick: () => viewInFirewall( v.virtual_patch_id ),
									title: __( 'This CVE has a virtual patch that is active automatically while virtual patching is enabled. Opens the Firewall panel to confirm.', 'loyal-security' ),
								  }, __( 'View in Firewall →', 'loyal-security' ) )
								: h( Badge, { tone: 'neutral' }, __( 'No patch available', 'loyal-security' ) )
						)
					)
				) )
			), vulnsPager
	) );
}	
