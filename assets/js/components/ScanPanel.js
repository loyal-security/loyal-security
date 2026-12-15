/**
 * Scanner panel — runs batched malware scans, file-integrity checks, and shows findings.
 *
 * Findings are remediation-aware: core files collapse into a single "Reinstall core" action
 * and WordPress.org plugin files into a per-plugin "Reinstall" (because the correct fix there
 * is a clean reinstall, not editing individual files), while premium/custom/theme code offers
 * a conservative, backed-up per-file "Fix". Quarantine remains for true one-off junk.
 */
import { h, useState, useEffect, useRef, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, EmptyState, LoadError, severityTone, InfoTip, confirmAction } from './ui.js';
import { threatMeta, severityLabel } from '../events.js';
import { useStore } from '../store.js';
import { CodeInspector } from './CodeInspector.js';
import { useJobPoller, JobProgress } from './JobProgress.js';
import { usePaged } from './PaginatedList.js';
import { ProGate } from './ProGate.js';
import { __, _n, sprintf, interpolate } from '../i18n.js';
import { baselineNotice } from '../integrity-baseline.js';
import { buildFindingRows, hasWordfenceSource, chunksOf, IGNORE_CHUNK } from '../vuln-findings.js';

export function ScanPanel( { defaultTab } ) {
	const store = useStore();
	const [ tab, setTab ] = useState( defaultTab || 'scanner' ); // 'scanner' | 'integrity' | 'combined'
	const [ type, setType ] = useState( 'full' );
	const [ progress, setProgress ] = useState( null );
	const [ running, setRunning ] = useState( false );
	const [ findings, setFindings ] = useState( [] );
	const [ findingsError, setFindingsError ] = useState( null );
	const [ findingsQuery, setFindingsQuery ] = useState( '' );
	const [ findingsSeverity, setFindingsSeverity ] = useState( '' ); // '' | 'critical' | 'warning' | 'notice'
	const [ openGroups, setOpenGroups ] = useState( () => new Set() ); // vulnerability groups that are expanded
	const [ triage, setTriage ] = useState( null );
	const [ integrity, setIntegrity ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ integrityJob, setIntegrityJob ] = useState( null ); // Latest state of the running integrity check or snapshot.
	const [ integrityNotice, setIntegrityNotice ] = useState( null ); // What the last integrity check or snapshot could not complete (list of sentences), or null.
	const [ inspecting, setInspecting ] = useState( null );
	const [ recent, setRecent ] = useState( [] );
	const [ refreshing, setRefreshing ] = useState( false );

	// Cleared on unmount so the self-rescheduling drive() loop and its
	// setState calls stop instead of running forever (and warning) after the panel is gone.
	const alive = useRef( true );

	// Background reinstall job (single plugin or bulk) — async-first via the JobStore poller.
	const [ repairJob, setRepairJob ] = useState( null ); // { id, title }
	const repairSnap = useJobPoller( repairJob && repairJob.id, {
		onDone: ( j ) => {
			store.toast( ( j.result && j.result.message ) || j.step || __( 'Reinstall complete.', 'loyal-security' ), 'success' );
			setRepairJob( null );
			refresh();
		},
		onError: ( j ) => {
			store.toast( j.error || __( 'Reinstall failed.', 'loyal-security' ), 'error' );
			setRepairJob( null );
			refresh();
		},
	} );

	const loadHistory = () => api.get( '/scanner/history' ).then( ( d ) => setRecent( d.items || [] ) ).catch( () => {} );
	// Must not silently swallow a failure here: this drives the main "Open findings" list, and a
	// failed request falling through to the empty-state ("No open findings — nothing suspicious
	// detected") would be a false all-clear on the malware scanner's primary view.
	const loadFindings = () => api.get( '/scan/findings', { status: 'open' } ).then( ( d ) => {
		setFindings( d.items || [] );
		setFindingsError( null );
	} ).catch( ( e ) => setFindingsError( e.message || __( 'Failed to load findings.', 'loyal-security' ) ) );
	const loadTriage = () => api.get( '/incident/triage' ).then( setTriage ).catch( () => setTriage( null ) );
	const refresh = () => { loadFindings(); loadTriage(); loadHistory(); };

	useEffect( () => {
		refresh();
		// On entering the panel, show the latest scan state and resume driving it if a scan
		// is still running (e.g. it was started, then the panel/tab was left and came back).
		api.get( '/scan/progress' ).then( ( p ) => {
			setProgress( p );
			if ( p && p.status === 'running' && p.scan_id ) {
				drive( p.scan_id );
			}
		} ).catch( () => {} );

		// An integrity check or snapshot still running (started in another tab, or left when this one was closed with
		// WP-Cron off, when nothing else continues it): pick it up and carry it on from here.
		api.get( '/integrity/active' ).then( ( d ) => {
			const job = d && d.job;
			if ( job && job.job_id && alive.current && ! window.__loyalsecIntegrityFollowing ) {
				window.__loyalsecIntegrityFollowing = job.job_id;
				runIntegrityJob( 'snapshot' === job.kind ? 'snapshot' : 'run', { job_id: job.job_id, kind: job.kind, existing: true, job } )
					.finally( () => { window.__loyalsecIntegrityFollowing = ''; } );
			}
		} ).catch( () => {} );

		alive.current = true;
		return () => { alive.current = false; };
	}, [] );

	// Drive a scan's batches to completion. A page-global guard ensures only one driver runs
	// at a time even if several panels/effects try to resume the same scan; the server-side
	// cron driver is the fallback when no tab is open.
	const drive = async ( scanId ) => {
		// Another driver (this or another mount) already owns the loop — don't start a second,
		// but DON'T leave this instance's button stuck on "running" either: clear it, since the
		// owning driver updates progress via the shared /scan/progress the effect reads.
		if ( window.__loyalsecDriving ) {
			setRunning( false );
			return;
		}
		window.__loyalsecDriving = scanId;
		setRunning( true );
		try {
			let state = { scan_id: scanId, status: 'running' };
			// Stop the batch loop the moment the panel unmounts — the server-side cron driver
			// finishes the scan, so there's no need to keep POSTing after navigation.
			let lastScanned = -1;
			while ( state.status === 'running' && alive.current ) {
				state = await api.post( '/scan/batch', { scan_id: scanId } );
				if ( ! alive.current ) break;
				setProgress( state );
				// No progress since the last answer means another driver holds the scan: give
				// it a moment instead of asking again at once.
				// The token also moves during the database phase, when the file count stands still.
				const token = state.progress_token !== undefined ? state.progress_token : state.scanned_files;
				if ( state.status === 'running' && token === lastScanned ) {
					await new Promise( ( resolve ) => setTimeout( resolve, 1000 ) );
				}
				lastScanned = token;
			}
			if ( state.status !== 'running' ) {
				// "Run your first scan" is a setup step: let the setup banner re-check.
				window.dispatchEvent( new Event( 'loyalsec:setup-changed' ) );
			}
			if ( alive.current && state.status !== 'running' ) {
				if ( 'completed' === state.status ) {
					const found = Number( state.findings ) || 0;
					store.toast( sprintf( /* translators: %s: number of findings. */ _n( 'Scan complete — %s finding.', 'Scan complete — %s findings.', found, 'loyal-security' ), found ), found ? 'warning' : 'success' );
				} else if ( 'incomplete' === state.status || 'failed' === state.status ) {
					store.toast( __( 'The scan did not finish, so some files were not checked. The activity log says why. Run the scan again.', 'loyal-security' ), 'warning' );
				} else {
					// Any other answer (for example "unknown" when the scan record is gone) is not a result.
					store.toast( __( 'The scan stopped and its result is not known. Run the scan again.', 'loyal-security' ), 'warning' );
				}
				refresh();
			}
		} catch ( e ) {
			if ( alive.current ) store.toast( e.message, 'error' );
		} finally {
			if ( alive.current ) setRunning( false );
			window.__loyalsecDriving = null;
		}
	};

	const runScan = async () => {
		// Flip the button and show a starting message immediately — /scan/start builds the
		// file list before responding, which can take a second or two on a large site, and
		// without this the UI looks unresponsive between the click and the first progress tick.
		setRunning( true );
		setProgress( null );
		try {
			const start = await api.post( '/scan/start', { type } );
			setProgress( { scan_id: start.scan_id, status: 'running', total_files: start.total, scanned_files: 0, findings: 0 } );
			drive( start.scan_id );
		} catch ( e ) {
			store.toast( e.message, 'error' );
			setRunning( false );
		}
	};

	// Follow an integrity check or snapshot to its end. Starting it answers with the job and a first
	// slice of work; each /integrity/continue call does one more slice. If this tab is closed a
	// background event (when WP-Cron is on) finishes the job, and the findings table has the result.
	const followIntegrity = async ( started ) => {
		let job = started.job || { status: started.status };
		setIntegrityJob( job );
		let wait = 0;
		let bad = 0;
		let waitingSince = 0;
		while ( alive.current && job.status !== 'done' && job.status !== 'error' ) {
			if ( wait ) await new Promise( ( resolve ) => setTimeout( resolve, wait ) );
			job = await api.post( '/integrity/continue', { job_id: started.job_id } );
			if ( ! alive.current ) return null;
			if ( ! job || typeof job.status !== 'string' ) {
				// An answer that is not a job: back off, and give up after a few.
				bad++;
				if ( bad >= 5 ) throw new Error( __( 'The integrity task stopped answering. Run it again.', 'loyal-security' ) );
				job = { status: 'running' };
				wait = 1000 * bad;
				continue;
			}
			bad = 0;
			setIntegrityJob( job );
			// Another driver, or WordPress itself, is busy: ask less often, and stop asking after a while
			// (with WP-Cron on, the background event carries on without this tab).
			if ( job.busy ) {
				waitingSince = waitingSince || Date.now();
				if ( Date.now() - waitingSince > 12 * 60 * 1000 ) {
					throw new Error( __( 'The integrity task is still waiting for another process. It carries on in the background; check back later.', 'loyal-security' ) );
				}
			} else {
				waitingSince = 0;
			}
			wait = job.waiting ? 5000 : ( job.busy ? 1500 : 250 );
		}
		return job;
	};

	// The real size of a list whose copy in the result is capped (see `counts` in the result).
	const integrityCount = ( key, list ) => ( integrity && integrity.counts && integrity.counts[ key ] ) || ( list || [] ).length;

	// Plain-language name of a step a job reports as not finished.
	const stepName = ( u ) => {
		const parts = String( u ).split( ':' );
		const kind = parts.shift();
		const name = parts.join( ':' );
		if ( kind === 'plugin' || kind === 'snap_plugin' ) return sprintf( /* translators: %s: plugin folder name. */ __( 'plugin %s', 'loyal-security' ), name );
		if ( kind === 'theme' || kind === 'snap_theme' ) return sprintf( /* translators: %s: theme folder name. */ __( 'theme %s', 'loyal-security' ), name );
		const labels = {
			core_manifest: __( 'the official WordPress checksums', 'loyal-security' ),
			core_chunk: __( 'a group of WordPress core files', 'loyal-security' ),
			core_unknown: __( 'the search for unexpected files in WordPress core folders', 'loyal-security' ),
			core_deep: __( 'the scan of changed WordPress core files', 'loyal-security' ),
			mu_plugins: __( 'must-use plugins', 'loyal-security' ),
			mu_dropins: __( 'drop-ins', 'loyal-security' ),
			snap_mu: __( 'must-use plugins', 'loyal-security' ),
			snap_dropins: __( 'drop-ins', 'loyal-security' ),
		};
		return labels[ kind ] || __( 'one step', 'loyal-security' );
	};

	// Everything a finished job could not complete, as sentences. Empty when it all went through.
	const integrityProblems = ( res ) => {
		const out = ( res.errors || [] ).map( ( e ) => sprintf( /* translators: %s: what could not be checked, such as "plugin akismet". */ __( 'Not checked: %s.', 'loyal-security' ), stepName( e.u ) ) );
		const notes = res.notes || {};
		const unscanned = ( notes.deep_lost || 0 ) + ( notes.deep_failed || 0 );
		if ( unscanned ) {
			out.push( sprintf( /* translators: %s: number of files. */ _n( '%s changed WordPress core file could not be scanned for malicious code.', '%s changed WordPress core files could not be scanned for malicious code.', unscanned, 'loyal-security' ), unscanned ) );
		}
		if ( notes.waited_for_update ) {
			out.push( __( 'WordPress was still updating when the check went ahead (after waiting about ten minutes), so results for items being updated may be inaccurate.', 'loyal-security' ) );
		}
		if ( notes.overlaps ) {
			out.push( sprintf( /* translators: %s: number of items. */ _n( '%s item was checked while WordPress was updating it, so what it shows may be a change made by the update.', '%s items were checked while WordPress was updating them, so what they show may be changes made by the update.', notes.overlaps, 'loyal-security' ), notes.overlaps ) );
		}
		return out;
	};

	// Show what a finished job produced, as the inline answers used to be shown. A job that could
	// not complete every step is never shown as a clean result.
	const applyIntegrityResult = ( kind, res ) => {
		const problems = integrityProblems( res );
		setIntegrityNotice( problems.length ? problems : null );
		if ( kind === 'snapshot' ) {
			// The snapshot covers every source the last run reported without a baseline, so the
			// "no baseline yet" nudge (drawn from that run's result) no longer applies.
			const baselined = ( list ) => ( list || [] ).map( ( s ) => ( s && false === s.has_baseline ? { ...s, has_baseline: true } : s ) );
			setIntegrity( ( prev ) => ( prev ? {
				...prev,
				themes: baselined( prev.themes ),
				mu: baselined( prev.mu ),
				plugins: prev.plugins ? { ...prev.plugins, unverifiable: baselined( prev.plugins.unverifiable ) } : prev.plugins,
			} : prev ) );
			if ( problems.length ) {
				store.toast( sprintf( /* translators: %s: number of problems. */ _n( 'Baseline recorded, but %s problem needs attention — see the notice.', 'Baseline recorded, but %s problems need attention — see the notice.', problems.length, 'loyal-security' ), problems.length ), 'warning' );
				return;
			}
			store.toast( sprintf( /* translators: %s: number of files. */ _n( 'Baseline recorded (%s file).', 'Baseline recorded (%s files).', res.recorded, 'loyal-security' ), res.recorded ), 'success' );
			return;
		}
		setIntegrity( res );
		if ( problems.length ) {
			store.toast( sprintf( /* translators: %s: number of problems. */ _n( 'Integrity check finished with %s problem — see the notice.', 'Integrity check finished with %s problems — see the notice.', problems.length, 'loyal-security' ), problems.length ), 'warning' );
		} else {
			store.toast( sprintf( /* translators: %s: number of changed files. */ _n( 'Integrity check done — %s change.', 'Integrity check done — %s changes.', res.changed, 'loyal-security' ), res.changed ), res.changed ? 'warning' : 'success' );
		}
		refresh();
	};

	// `resume` is a job found running when the panel opened (see the mount effect): follow it instead of starting one.
	const runIntegrityJob = async ( kind, resume ) => {
		setBusy( kind === 'snapshot' ? 'snapshot' : 'integrity' );
		setIntegrityNotice( null );
		try {
			const started = resume || await api.post( kind === 'snapshot' ? '/integrity/snapshot' : '/integrity/run', {} );
			if ( started.existing && started.kind !== kind ) {
				store.toast( __( 'Another integrity task is already running — showing its progress.', 'loyal-security' ), 'warning' );
			}
			const job = await followIntegrity( started );
			if ( ! job ) return;
			if ( job.status === 'error' || ! job.result ) {
				throw new Error( job.error || job.step || __( 'The integrity task stopped unexpectedly.', 'loyal-security' ) );
			}
			applyIntegrityResult( started.kind || kind, job.result );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			if ( alive.current ) {
				setBusy( '' );
				setIntegrityJob( null );
			}
		}
	};

	const runIntegrity = () => runIntegrityJob( 'run' );

	const snapshot = () => runIntegrityJob( 'snapshot' );

	// Finding-status actions (quarantine / ignore).
	const act = async ( finding, status ) => {
		try {
			if ( status === 'quarantined' ) {
				await api.post( '/quarantine/add', { finding_id: finding.id } );
				store.toast( __( 'File quarantined.', 'loyal-security' ), 'success' );
			} else {
				await api.post( '/scan/findings/status', { id: finding.id, status } );
				store.toast( __( 'Finding updated.', 'loyal-security' ), 'success' );
			}
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	// Dismiss all findings where the file no longer exists.
	const dismissStale = async () => {
		const stale = findings.filter( ( f ) => f.file_missing );
		if ( ! stale.length ) return;
		if ( ! await confirmAction( sprintf( /* translators: %s: number of findings. */ _n( 'Mark %s stale finding as ignored? It points to a file that no longer exists on disk.', 'Mark %s stale findings as ignored? These point to files that no longer exist on disk.', stale.length, 'loyal-security' ), stale.length ) ) ) return;
		try {
			await Promise.all( stale.map( ( f ) => api.post( '/scan/findings/status', { id: f.id, status: 'ignored' } ) ) );
			store.toast( sprintf( /* translators: %s: number of findings. */ _n( '%s stale finding dismissed.', '%s stale findings dismissed.', stale.length, 'loyal-security' ), stale.length ), 'success' );
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	// Re-check every open finding without a full rescan: clears findings whose file is gone, now
	// matches an official WordPress.org release, or no longer matches the rule that flagged it.
	const refreshFindings = async () => {
		setRefreshing( true );
		try {
			const res = await api.post( '/scan/findings/refresh', {} );
			store.toast(
				sprintf( /* translators: 1: number of findings checked, 2: number cleared. */ _n( 'Rechecked %1$s open finding — %2$s no longer valid and cleared.', 'Rechecked %1$s open findings — %2$s no longer valid and cleared.', res.checked, 'loyal-security' ), res.checked, res.resolved ),
				res.resolved ? 'success' : 'info'
			);
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setRefreshing( false );
		}
	};

	// Bulk-clear the Open findings list. "Ignore all" is reversible (Ignored filter); "Whitelist
	// all" additionally suppresses those paths from future scans.
	const bulkClear = async ( action ) => {
		const msg = action === 'whitelist'
			? sprintf( /* translators: %s: number of findings. */ _n( 'Whitelist and clear %s open finding? Its file will be marked safe and skipped in future scans. Only do this if you trust it.', 'Whitelist and clear all %s open findings? Their files will be marked safe and skipped in future scans. Only do this if you trust them.', findings.length, 'loyal-security' ), findings.length )
			: sprintf( /* translators: %s: number of findings. */ _n( 'Ignore %s open finding? It moves to the Ignored list and can be reviewed later.', 'Ignore all %s open findings? They move to the Ignored list and can be reviewed later.', findings.length, 'loyal-security' ), findings.length );
		if ( ! await confirmAction( msg ) ) return;
		setBusy( 'bulk:' + action );
		try {
			const res = await api.post( '/scan/findings/bulk', { action } );
			store.toast(
				action === 'whitelist'
					? sprintf( /* translators: 1: number of findings cleared, 2: number of paths whitelisted. */ _n( '%1$s cleared, %2$s path whitelisted.', '%1$s cleared, %2$s paths whitelisted.', res.whitelisted, 'loyal-security' ), res.updated, res.whitelisted )
					: sprintf( /* translators: %s: number of findings. */ _n( '%s finding ignored.', '%s findings ignored.', res.updated, 'loyal-security' ), res.updated ),
				'success'
			);
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// Whitelist a single finding's path (mark a known false positive safe forever).
	const whitelistOne = async ( f ) => {
		if ( ! await confirmAction( __( 'Mark this file as safe and skip it in future scans? Use this only for confirmed false positives.', 'loyal-security' ), { danger: false } ) ) return;
		setBusy( 'wl:' + f.id );
		try {
			await api.post( '/scan/whitelist', { value: f.path, type: 'path', finding_id: f.id } );
			store.toast( __( 'Whitelisted.', 'loyal-security' ), 'success' );
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// Repair actions.
	const runRepair = async ( endpoint, body, key, okMsg ) => {
		if ( busy ) return;
		setBusy( key );
		try {
			const res = await api.post( endpoint, body );
			store.toast( ( res && res.message ) || okMsg, 'success' );
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// Start a background reinstall job (single plugin or bulk). Async-first: the server returns a
	// job id we poll; if it ran inline we just refresh.
	const startRepairJob = async ( endpoint, body, title ) => {
		if ( repairJob ) return;
		// Disable the trigger button and show the "Starting…" progress row immediately —
		// JobProgress already renders that state for a null job snapshot — rather than leaving
		// the button looking inert while /incident/repair-* builds the job server-side.
		setRepairJob( { id: null, title } );
		try {
			const res = await api.post( endpoint, body );
			if ( res && res.job_id ) {
				setRepairJob( { id: res.job_id, title } );
				store.toast( sprintf( /* translators: %s: name of the repair task. */ __( '%s — running in the background. You can keep working.', 'loyal-security' ), title ), 'info' );
			} else {
				store.toast( ( res && res.message ) || __( 'Done.', 'loyal-security' ), 'success' );
				setRepairJob( null );
				refresh();
			}
		} catch ( e ) {
			setRepairJob( null );
			store.toast( e.message, 'error' );
		}
	};

	const reinstallCore = async () => {
		if ( ! await confirmAction( __( 'Reinstall clean WordPress core for the running version? This restores flagged core files and removes malware-dropped files in wp-admin/ and wp-includes/. wp-content and wp-config.php are untouched.', 'loyal-security' ) ) ) return;
		runRepair( '/incident/repair-core', {}, 'core', __( 'Core repaired.', 'loyal-security' ) );
	};
	const reinstallPlugin = async ( slug ) => {
		if ( ! await confirmAction( sprintf( /* translators: %s: plugin slug. */ __( 'Reinstall a clean copy of "%s"? It runs in the background and the current folder is backed up first.', 'loyal-security' ), slug ) ) ) return;
		startRepairJob( '/incident/repair-plugin', { slug }, sprintf( /* translators: %s: plugin slug. */ __( 'Reinstalling “%s”', 'loyal-security' ), slug ) );
	};
	// Verify a wp.org plugin against official checksums and clear false positives (no reinstall).
	// Ideal when a freshly installed plugin still shows flagged files.
	const verifyPlugin = async ( slug ) => {
		setBusy( 'vf:' + slug );
		try {
			const res = await api.post( '/incident/verify-plugin', { slug } );
			store.toast( res.message || __( 'Verified.', 'loyal-security' ), res.kept ? 'warning' : 'success' );
			refresh();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const removeFile = async ( finding ) => {
		if ( ! await confirmAction( __( 'Delete this file? A backup is kept (restorable from the Repair Center) and the site is automatically restored if the deletion breaks it.', 'loyal-security' ) ) ) return;
		runRepair( '/incident/remove-file', { finding_id: finding.id, path: finding.path }, 'rm:' + finding.id, __( 'File deleted.', 'loyal-security' ) );
	};
	const fixFile = async ( finding ) => {
		if ( ! await confirmAction( __( 'Attempt to strip the injected code from this file? The original is backed up and automatically restored if the site breaks.', 'loyal-security' ) ) ) return;
		runRepair( '/incident/fix-file', { finding_id: finding.id, path: finding.path }, 'fx:' + finding.id, __( 'File fixed.', 'loyal-security' ) );
	};

	// Build lookup sets from the triage groups.
	const coreIds = new Set( ( triage && triage.core && triage.core.ids ) || [] );
	const pluginById = new Map();
	( ( triage && triage.plugins ) || [] ).forEach( ( p ) =>
		( p.ids || [] ).forEach( ( id ) => pluginById.set( id, p ) )
	);

	const pct = progress && progress.total_files ? Math.round( ( progress.scanned_files / progress.total_files ) * 100 ) : 0;
	const staleCount = findings.filter( ( f ) => f.file_missing ).length;
	// Client-side filter over the already-fetched findings — a full scan can easily produce
	// 100+ rows with no way to jump to a specific file/rule, so search by path/rule/category/
	// snippet text plus an optional severity narrow.
	const visibleFindings = findings.filter( ( f ) => {
		if ( findingsSeverity && sevLabel( f.severity ) !== findingsSeverity ) return false;
		if ( ! findingsQuery ) return true;
		const q = findingsQuery.toLowerCase();
		return [ f.path, f.rule, f.category, f.snippet ].some( ( v ) => ( v || '' ).toLowerCase().includes( q ) );
	} );
	// Paginate: a full scan can produce hundreds of findings — render one page at a time.
	// Vulnerability findings are merged and grouped per plugin/theme first (see vuln-findings.js);
	// every other finding stays a row of its own. The pages count table rows, not findings.
	const findingRows = buildFindingRows( visibleFindings );
	const { pageItems: pagedFindings, pager: findingsPager } = usePaged( findingRows, 25 );
	// The Line column only means something for file findings.
	const showLine = pagedFindings.some( ( r ) => 'finding' === r.kind );
	const wporgGroups = ( ( triage && triage.plugins ) || [] ).filter( ( p ) => p.on_wporg );
	const hasRecs = !! ( triage && ( ( triage.core && triage.core.count > 0 ) || wporgGroups.length ) );

	const showScanner   = tab === 'scanner'   || tab === 'combined';
	const showIntegrity = tab === 'integrity' || tab === 'combined';

	return h(
		Fragment,
		null,
		inspecting && h( CodeInspector, { finding: inspecting, onClose: () => setInspecting( null ), onChanged: refresh } ),

		/* ---- Tab bar -------------------------------------------------------- */
		h( 'div', { className: 'ts-tabbar ts-tabbar--toplevel', style: { marginBottom: '16px' } },
			[
				[ 'scanner',   __( '🔬 Malware Scanner', 'loyal-security' ) ],
				[ 'integrity', __( '🧬 Integrity Check', 'loyal-security' ) ],
				[ 'combined',  __( '⚡ Combined', 'loyal-security' ) ],
			].map( ( [ key, label ] ) =>
				h( 'button', {
					key,
					type: 'button',
					className: 'ts-tab' + ( tab === key ? ' ts-tab--active' : '' ),
					onClick: () => setTab( key ),
				}, label )
			)
		),

		showScanner && h(
			Card,
			{ title: __( 'Run a malware scan', 'loyal-security' ) },
			h( 'div', { className: 'ts-actions-row' },
				h( 'select', { id: 'ts-scan-type', name: 'scan_type', value: type, disabled: running, onChange: ( e ) => setType( e.target.value ) },
					h( 'option', { value: 'full' }, __( 'Full site', 'loyal-security' ) ),
					h( 'option', { value: 'content' }, __( 'wp-content', 'loyal-security' ) ),
					h( 'option', { value: 'uploads' }, __( 'Uploads only', 'loyal-security' ) ),
					h( 'option', { value: 'core' }, __( 'Core directories', 'loyal-security' ) )
				),
				h( Button, { variant: 'primary', disabled: running, onClick: runScan }, running ? __( 'Scanning…', 'loyal-security' ) : __( 'Start scan', 'loyal-security' ) ),
			),
			running && ! progress && h( 'div', { className: 'ts-job-progress', style: { marginTop: '12px' } },
				h( 'div', { className: 'ts-job-progress__footer' },
					h( 'span', { className: 'ts-spinner ts-spinner--sm', 'aria-hidden': 'true' } ),
					h( 'span', { className: 'ts-job-progress__step' }, __( 'Scanner is starting…', 'loyal-security' ) )
				)
			),
			running && progress && h( 'div', { className: 'ts-job-progress', style: { marginTop: '12px' } },
				h( 'div', { className: 'ts-job-progress__title' },
					progress.phase === 'database'
						? __( 'Checking the database…', 'loyal-security' )
						: __( 'Scanning files…', 'loyal-security' )
				),
				h( 'div', { className: 'ts-job-bar' },
					h( 'div', { className: 'ts-job-bar__fill', style: { width: pct + '%' } } )
				),
				h( 'div', { className: 'ts-job-progress__footer' },
					h( 'span', { className: 'ts-spinner ts-spinner--sm', 'aria-hidden': 'true' } ),
					h( 'span', { className: 'ts-job-progress__step' },
						sprintf( /* translators: 1: files scanned so far, 2: total number of files. */ __( '%1$s of %2$s files scanned', 'loyal-security' ), ( progress.scanned_files || 0 ).toLocaleString(), ( progress.total_files   || '?' ).toLocaleString() )
					),
					h( 'span', { className: 'ts-job-progress__pct' },
						sprintf( /* translators: %s: number of findings. */ _n( '%s finding', '%s findings', progress.findings || 0, 'loyal-security' ), progress.findings || 0 )
					)
				)
			),
			! running && progress && progress.status && progress.status !== 'none' && progress.status !== 'running' && h( 'p', { className: 'ts-muted', style: { fontSize: '12px', marginTop: '8px' } },
				sprintf( /* translators: %s: scan status, e.g. ✓ Complete. */ __( 'Last scan: %s', 'loyal-security' ), scanStatusLabel( progress.status ) ) + ' · '
					+ sprintf( /* translators: %s: number of files. */ _n( '%s file', '%s files', progress.scanned_files || 0, 'loyal-security' ), ( progress.scanned_files || 0 ).toLocaleString() ) + ' · '
					+ sprintf( /* translators: %s: number of findings. */ _n( '%s finding', '%s findings', progress.findings || 0, 'loyal-security' ), progress.findings || 0 )
			)
		),

		/* ---- Integrity controls -------------------------------------------- */
		showIntegrity && h(
			Card,
			{ title: __( 'File Integrity Check', 'loyal-security' ) },
			h( 'p', null, __( 'Verify that WordPress core files, plugins, and theme files match the official checksums from WordPress.org. Use the baseline snapshot to detect drift in custom code, premium/unverifiable plugins, must-use plugins, and drop-ins (none of which WordPress.org publishes checksums for).', 'loyal-security' ) ),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, { variant: 'primary', disabled: !! busy, onClick: runIntegrity }, busy === 'integrity' ? __( 'Checking…', 'loyal-security' ) : __( 'Run integrity check', 'loyal-security' ) ),
				h( Button, { variant: 'ghost', disabled: !! busy, onClick: snapshot, title: __( 'Record a theme / plugin / mu-plugin / drop-in baseline for drift detection', 'loyal-security' ) }, busy === 'snapshot' ? __( 'Recording…', 'loyal-security' ) : __( 'Snapshot baseline', 'loyal-security' ) )
			),
			// Nudge: drift detection for anything without an official checksum source (themes,
			// unverifiable/premium plugins, mu-plugins, drop-ins) only works once a baseline
			// exists. If a run reported any source without one, prompt the operator to snapshot.
			showIntegrity && baselineNotice( integrity ) && h(
				'p',
				{ className: 'ts-hint', style: { marginTop: '10px', color: '#b45309' } },
				baselineNotice( integrity )
			),
			( busy === 'integrity' || busy === 'snapshot' ) && h( 'div', { style: { marginTop: '12px' } }, h( JobProgress, { job: integrityJob } ) ),
			// What the last run could not complete stays here until the next run.
			integrityNotice && h(
				'div',
				{ className: 'ts-hint', role: 'alert', style: { marginTop: '10px', color: '#b45309' } },
				h( 'strong', null, __( '⚠️ Some checks could not be completed, so the result below does not cover them. Run the check again.', 'loyal-security' ) ),
				h( 'ul', { style: { margin: '6px 0 0 18px' } }, integrityNotice.map( ( t, i ) => h( 'li', { key: i }, t ) ) )
			),
			// WP-Cron off: nothing continues the job in the background.
			( busy === 'integrity' || busy === 'snapshot' ) && integrityJob && integrityJob.cron_disabled && h( 'p', { className: 'ts-hint', style: { marginTop: '8px' } }, __( 'WP-Cron is turned off on this site, so this check only continues while this page stays open.', 'loyal-security' ) )
		),

		showScanner && hasRecs && h(
			Card,
			{
				title: __( 'Recommended fixes', 'loyal-security' ),
				actions: h( Badge, { tone: 'warning' }, __( 'one-click', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-hint' }, __( 'These findings are best remediated by reinstalling clean code rather than editing files individually. For a plugin you just installed, use “Verify clean” first — it checks the files against the official WordPress.org copy and clears any that match (false positives) without a reinstall.', 'loyal-security' ) ),
			wporgGroups.length > 1 && h( ProGate, {
				feature: 'incident.bulk_repair',
				title: __( 'Reinstall every flagged plugin at once', 'loyal-security' ),
				bullets: [ __( 'One background job for all flagged WordPress.org plugins', 'loyal-security' ), __( 'Each plugin backed up first, site health-checked between steps', 'loyal-security' ) ],
			} ),

			// Live progress for an in-flight single/bulk reinstall (non-blocking).
			repairJob && h( JobProgress, { job: repairSnap, title: repairJob.title } ),

			triage.core && triage.core.count > 0 && h( 'div', { className: 'ts-rec' },
				h( 'div', { className: 'ts-rec__text' },
					h( 'strong', null, __( '🧬 WordPress core', 'loyal-security' ) ),
					h( 'span', { className: 'ts-muted' }, ' ', sprintf( /* translators: %s: number of files. */ _n( '%s flagged core file', '%s flagged core files', triage.core.count, 'loyal-security' ), triage.core.count ) )
				),
				h( Button, { variant: 'primary', disabled: !! busy || !! repairJob, onClick: reinstallCore }, busy === 'core' ? __( 'Reinstalling…', 'loyal-security' ) : __( 'Reinstall core', 'loyal-security' ) )
			),
			wporgGroups.map( ( p ) => h( 'div', { className: 'ts-rec', key: p.slug },
				h( 'div', { className: 'ts-rec__text' },
					h( 'strong', null, '🧩 ' + p.name ),
					h( 'span', { className: 'ts-muted' }, ' ', sprintf( /* translators: 1: plugin version, 2: number of files. */ _n( '%1$s · %2$s flagged file', '%1$s · %2$s flagged files', p.count, 'loyal-security' ), p.version || '', p.count ) )
				),
				h( 'div', { className: 'ts-actions-row' },
					h( Button, { variant: 'default', disabled: !! busy || !! repairJob, onClick: () => verifyPlugin( p.slug ), title: __( 'Check these files against the official WordPress.org copy and clear any that match (false positives)', 'loyal-security' ) }, busy === 'vf:' + p.slug ? __( 'Verifying…', 'loyal-security' ) : __( 'Verify clean', 'loyal-security' ) ),
					h( Button, { variant: 'primary', disabled: !! busy || !! repairJob, onClick: () => reinstallPlugin( p.slug ) }, __( 'Reinstall clean', 'loyal-security' ) )
				)
			) )
		),

		showIntegrity && integrity && h(
			Card,
			{ title: __( 'Integrity summary', 'loyal-security' ) },
			h( 'ul', { className: 'ts-modlist' },
				integrity.core && row( __( 'Core', 'loyal-security' ), sprintf( /* translators: 1-4: numbers of core files checked, modified, missing and unknown. */ __( '%1$s checked, %2$s modified, %3$s missing, %4$s unknown', 'loyal-security' ), integrity.core.checked, integrityCount( 'core_modified', integrity.core.modified ), integrityCount( 'core_missing', integrity.core.missing ), integrityCount( 'core_unknown', integrity.core.unknown ) ), integrity.core.modified.length || integrity.core.missing.length || ( integrity.core.unknown || [] ).length ),
				integrity.plugins && row(
					__( 'Plugins', 'loyal-security' ),
					sprintf( /* translators: 1-3: numbers of plugins verified, modified and unverifiable. */ __( '%1$s verified, %2$s modified, %3$s unverifiable', 'loyal-security' ), integrity.plugins.verified, integrityCount( 'plugins_modified', integrity.plugins.modified ), integrity.plugins.unverifiable.length ),
					integrity.plugins.modified.length || integrity.plugins.unverifiable.length > 0
				),
				( integrity.plugins ? integrity.plugins.unverifiable : [] ).map( ( u ) => row(
					sprintf( /* translators: %s: plugin slug. */ __( '— %s (unverifiable)', 'loyal-security' ), u.slug ),
					u.has_baseline
						? sprintf( /* translators: 1-3: numbers of files modified, added and deleted. */ __( '%1$s modified, %2$s added, %3$s deleted since baseline', 'loyal-security' ), u.modified_total || u.modified.length, u.added_total || u.added.length, u.deleted_total || u.deleted.length )
						: __( 'not on WordPress.org — no baseline yet, snapshot to enable drift detection', 'loyal-security' ),
					u.has_baseline ? ( u.modified.length || u.added.length ) : true
				) ),
				( integrity.mu || [] ).map( ( m ) => row(
					m.source === 'dropins' ? __( 'Drop-ins', 'loyal-security' ) : __( 'MU-plugins', 'loyal-security' ),
					m.has_baseline
						? sprintf( /* translators: 1-3: numbers of files modified, added and deleted. */ __( '%1$s modified, %2$s added, %3$s deleted', 'loyal-security' ), m.modified_total || m.modified.length, m.added_total || m.added.length, m.deleted_total || m.deleted.length )
						: __( 'no baseline yet — snapshot to enable drift detection', 'loyal-security' ),
					m.has_baseline && ( m.modified.length || m.added.length )
				) )
			)
		),

		h(
			Card,
			{
				title: __( 'Open findings', 'loyal-security' ),
				actions: h( Fragment, null,
					findings.length > 0 && h( Button, { variant: 'default', disabled: refreshing, onClick: refreshFindings, title: __( 'Re-check every open finding against the current file content and official WordPress.org checksums — clears any that are no longer valid without running a full scan', 'loyal-security' ) }, refreshing ? __( 'Refreshing…', 'loyal-security' ) : __( '🔄 Refresh', 'loyal-security' ) ),
					' ',
					findings.length > 0 && h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => bulkClear( 'ignore' ), title: __( 'Move every open finding to the Ignored list. No files are touched — if an issue is still real, it will reappear as a new open finding on the next scan or Refresh.', 'loyal-security' ) }, busy === 'bulk:ignore' ? __( 'Ignoring…', 'loyal-security' ) : __( 'Ignore all', 'loyal-security' ) ),
					' ',
					findings.length > 0 && h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => bulkClear( 'whitelist' ), title: __( 'Mark all open findings safe and skip them in future scans', 'loyal-security' ) }, busy === 'bulk:whitelist' ? __( 'Whitelisting…', 'loyal-security' ) : __( 'Whitelist all', 'loyal-security' ) ),
					' ',
					staleCount > 0 && h( Button, { variant: 'ghost', onClick: dismissStale, title: __( 'Dismiss findings for files that no longer exist', 'loyal-security' ) }, sprintf( /* translators: %s: number of stale findings. */ __( 'Dismiss %s stale', 'loyal-security' ), staleCount ) ),
					' ',
					h( Badge, { tone: findings.length ? 'danger' : 'success' }, findings.length )
				),
			},
			findings.length > 1 && h( ProGate, {
				feature: 'scanner.cleanup',
				title: __( 'Clean Site in one click', 'loyal-security' ),
				bullets: [ __( 'Repairs, quarantines or flags every open finding automatically', 'loyal-security' ), __( 'Runs in the background; every repair is backed up and reversible', 'loyal-security' ) ],
			} ),
			findings.length > 0 && h( 'div', { className: 'ts-toolbar', style: { display: 'flex', flexWrap: 'wrap', gap: '8px', margin: '0 0 12px' } },
				h( 'input', {
					id: 'ts-scan-findings-search',
					name: 'findings_search',
					type: 'text',
					placeholder: __( 'Search path, rule, category, or detail…', 'loyal-security' ),
					value: findingsQuery,
					onChange: ( e ) => setFindingsQuery( e.target.value ),
					style: { flex: '1 1 auto', minWidth: '200px' },
				} ),
				h( 'select', { id: 'ts-scan-findings-severity', name: 'findings_severity', value: findingsSeverity, onChange: ( e ) => setFindingsSeverity( e.target.value ) },
					h( 'option', { value: '' }, __( 'All severities', 'loyal-security' ) ),
					h( 'option', { value: 'critical' }, __( 'Critical', 'loyal-security' ) ),
					h( 'option', { value: 'warning' }, __( 'Warning', 'loyal-security' ) ),
					h( 'option', { value: 'notice' }, __( 'Notice', 'loyal-security' ) )
				),
				( findingsQuery || findingsSeverity ) && h( Button, { variant: 'ghost', onClick: () => { setFindingsQuery( '' ); setFindingsSeverity( '' ); } }, __( 'Clear', 'loyal-security' ) )
			),
			hasWordfenceSource( findings ) && h( 'p', { className: 'ts-notice ts-notice--info' },
				interpolate(
					/* translators: <link /> is the "Wordfence Intelligence" credit link. */
					__( 'Some vulnerability data provided by <link />.', 'loyal-security' ),
					{ link: h( 'a', { href: 'https://www.wordfence.com/', target: '_blank', rel: 'noopener noreferrer' }, 'Wordfence Intelligence' ) }
				)
			),
			findingsError
				? h( LoadError, { message: findingsError, onRetry: loadFindings } )
				: findings.length === 0
				? h( EmptyState, { icon: '✅', title: __( 'No open findings', 'loyal-security' ), hint: __( 'Nothing suspicious detected.', 'loyal-security' ) } )
				: visibleFindings.length === 0
				? h( EmptyState, { icon: '🔍', title: __( 'No matching findings', 'loyal-security' ), hint: __( 'Try a different search term or clear the filter.', 'loyal-security' ) } )
				: h( 'table', { className: 'ts-table ts-table--scroll' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Sev', 'loyal-security' ) ), h( 'th', null, __( 'Threat', 'loyal-security' ) ), h( 'th', null, __( 'Path', 'loyal-security' ) ),
							showLine && h( 'th', null, __( 'Line', 'loyal-security' ) ), h( 'th', null, __( 'Detail', 'loyal-security' ) ), h( 'th', null, __( 'Actions', 'loyal-security' ) )
						) ),
						h( 'tbody', null, pagedFindings.map( ( r ) => 'finding' === r.kind ? h( 'tr', { key: 'f' + r.f.id },
								h( 'td', null,
									h( Badge, { tone: severityTone( Number( r.f.severity ) ) }, severityLabel( r.f.severity ) )
								),
								h( 'td', null, h( 'span', { className: 'ts-evt__text' }, h( 'span', { className: 'ts-row__name' }, h( 'strong', null, threatMeta( r.f.category ).label ), h( InfoTip, { help: threatMeta( r.f.category ), label: threatMeta( r.f.category ).label } ) ), h( 'code', { className: 'ts-evt__code' }, r.f.rule ) ) ),
								h( 'td', { className: 'ts-uri', title: r.f.path }, locationLabel( r.f.path ) ),
								showLine && h( 'td', null, r.f.line || '—' ),
								h( 'td', { className: 'ts-uri', title: r.f.snippet }, r.f.snippet || '—' ),
								h( 'td', null, rowActions( r.f ) )
							) : vulnRows( r ) ) )
				  ),
				findingsPager
		),

		h(
			Card,
			{ title: __( 'Recent scans', 'loyal-security' ) },
			recent.length === 0
				? h( EmptyState, { icon: '🕑', title: __( 'No completed scans yet', 'loyal-security' ), hint: __( 'Run a scan to start building history.', 'loyal-security' ) } )
				: h( 'table', { className: 'ts-table' },
						h( 'thead', null, h( 'tr', null,
							h( 'th', null, __( 'Completed', 'loyal-security' ) ), h( 'th', null, __( 'Files', 'loyal-security' ) ),
							h( 'th', null, __( 'Critical', 'loyal-security' ) ), h( 'th', null, __( 'Warning', 'loyal-security' ) ), h( 'th', null, __( 'Notice', 'loyal-security' ) )
						) ),
						h( 'tbody', null, recent.map( ( s, i ) => {
							const fc = s.findings || {};
							return h( 'tr', { key: s.scan_id || i },
								h( 'td', null, s.completed_at || '—' ),
								h( 'td', null, s.files_scanned || 0 ),
								h( 'td', null, h( Badge, { tone: fc.critical ? 'danger' : 'success' }, fc.critical || 0 ) ),
								h( 'td', null, h( Badge, { tone: fc.warning ? 'warning' : 'success' }, fc.warning || 0 ) ),
								h( 'td', null, h( Badge, { tone: fc.notice ? 'neutral' : 'success' }, fc.notice || 0 ) )
							);
						} ) )
				  )
		)
	);

	// Ignore several findings at once (one merged vulnerability can stand for more than one id,
	// a group for several). Uses the same endpoint as the per-finding Ignore button.
	async function ignoreMany( list, confirmText ) {
		if ( confirmText && ! await confirmAction( confirmText, { confirmLabel: __( 'Ignore', 'loyal-security' ), danger: false } ) ) return;
		setBusy( 'ignore:many' );
		try {
			// In chunks: a group can hold hundreds of findings, and all of them at once would be that many requests in flight.
			for ( const chunk of chunksOf( list, IGNORE_CHUNK ) ) {
				await Promise.all( chunk.map( ( f ) => api.post( '/scan/findings/status', { id: f.id, status: 'ignored' } ) ) );
			}
			store.toast( __( 'Finding updated.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
		refresh();
	}

	function toggleGroup( key ) {
		setOpenGroups( ( prev ) => {
			const next = new Set( prev );
			if ( next.has( key ) ) next.delete( key ); else next.add( key );
			return next;
		} );
	}

	/** One distinct vulnerability: title, advisory ids, the plugin and version, the fix and the score. */
	function vulnEntryRow( e, key, nested ) {
		const where = locationLabel( e.type + ':' + e.slug ) + ( e.installed ? ' ' + e.installed : '' );
		const facts = [];
		if ( e.fixed_in ) facts.push( sprintf( /* translators: %s: plugin or theme version that fixes the vulnerability. */ __( 'Update to %s', 'loyal-security' ), e.fixed_in ) );
		else facts.push( __( 'No fixed version is known yet', 'loyal-security' ) );
		if ( null !== e.cvss ) facts.push( sprintf( /* translators: %s: CVSS score, for example 8.1. */ __( 'CVSS %s', 'loyal-security' ), e.cvss.toFixed( 1 ) ) );
		if ( e.severity_label ) facts.push( feedSeverity( e.severity_label ) );
		return h( 'tr', { key, className: nested ? 'ts-vuln-entry' : undefined },
			h( 'td', null, h( Badge, { tone: severityTone( e.severity ) }, severityLabel( e.severity ) ) ),
			h( 'td', null, h( 'span', { className: 'ts-evt__text' }, h( 'strong', null, e.title ), h( 'code', { className: 'ts-evt__code' }, e.cves.join( ', ' ) ) ) ),
			h( 'td', { className: 'ts-uri', colSpan: showLine ? 2 : 1, title: where }, where ),
			h( 'td', null, facts.join( ' · ' ) ),
			h( 'td', null, h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => ignoreMany( e.findings ) }, __( 'Ignore', 'loyal-security' ) ) )
		);
	}

	/** The rows of a vulnerability: one row, or a collapsed group row that expands to its entries. */
	function vulnRows( r ) {
		if ( 'vuln' === r.kind ) return vulnEntryRow( r.entry, 'v:' + r.entry.key, false );
		const g = r.group;
		const open = openGroups.has( g.key );
		const name = g.slug + ( g.installed ? ' ' + g.installed : '' );
		let fix;
		if ( ! g.fixedIn ) fix = __( 'no fixed version is known yet', 'loyal-security' );
		else if ( g.fixedCount === g.count ) fix = sprintf( /* translators: %s: plugin or theme version. */ __( 'updating to %s fixes all', 'loyal-security' ), g.fixedIn );
		else fix = sprintf( /* translators: 1: plugin or theme version, 2: number of vulnerabilities it fixes, 3: total number of vulnerabilities. */ __( 'updating to %1$s fixes %2$s of %3$s', 'loyal-security' ), g.fixedIn, g.fixedCount, g.count );
		const summary = sprintf( /* translators: 1: plugin or theme name and installed version, 2: number of vulnerabilities, 3: what an update would fix. */ _n( '%1$s: %2$s known vulnerability, %3$s', '%1$s: %2$s known vulnerabilities, %3$s', g.count, 'loyal-security' ), name, g.count, fix );
		const head = h( 'tr', { key: 'g:' + g.key, className: 'ts-vuln-group' },
			h( 'td', null, h( Badge, { tone: severityTone( g.severity ) }, severityLabel( g.severity ) ) ),
			h( 'td', { colSpan: showLine ? 4 : 3 },
				h( 'button', { type: 'button', className: 'ts-linkbtn', 'aria-expanded': open ? 'true' : 'false', onClick: () => toggleGroup( g.key ) },
					( open ? '▾ ' : '▸ ' ) + summary )
			),
			h( 'td', null, h( Button, {
				variant: 'ghost', disabled: !! busy,
				onClick: () => ignoreMany( g.findings, sprintf( /* translators: 1: number of findings, 2: plugin or theme name. */ _n( 'Ignore %1$s finding for %2$s? It moves to the Ignored list and can be reviewed later.', 'Ignore all %1$s findings for %2$s? They move to the Ignored list and can be reviewed later.', g.findings.length, 'loyal-security' ), g.findings.length, g.slug ) ),
			}, 'ignore:many' === busy ? __( 'Ignoring…', 'loyal-security' ) : __( 'Ignore all in this group', 'loyal-security' ) ) )
		);
		if ( ! open ) return [ head ];
		return [ head ].concat( g.entries.map( ( e ) => vulnEntryRow( e, 'v:' + e.key, true ) ) );
	}

	function rowActions( f ) {
		const id = Number( f.id );
		// File no longer exists on disk — only allow ignoring.
		if ( f.file_missing ) {
			return h( Fragment, null,
				h( Badge, { tone: 'neutral' }, __( 'File missing', 'loyal-security' ) ),
				' ',
				h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => act( f, 'ignored' ) }, __( 'Ignore', 'loyal-security' ) )
			);
		}
		// Covered by a one-click group repair above.
		if ( coreIds.has( id ) ) {
			return h( 'span', { className: 'ts-muted', title: __( 'Use "Reinstall core" above', 'loyal-security' ) }, __( '↑ via core reinstall', 'loyal-security' ) );
		}
		const pg = pluginById.get( id );
		if ( pg && pg.on_wporg ) {
			return h( 'span', { className: 'ts-muted', title: __( 'Use the plugin reinstall above', 'loyal-security' ) }, __( '↑ via plugin reinstall', 'loyal-security' ) );
		}
		const inspectBtn = isFile( f.path ) && h( Button, { variant: 'default', disabled: !! busy, onClick: () => setInspecting( f ) }, __( 'Inspect', 'loyal-security' ) );
		// Whole-file threats (an unexpected/planted file) can't be surgically cleaned — the
		// entire file is the intruder. Offer inspect / delete / quarantine, not "Fix".
		if ( isWholeFileThreat( f ) ) {
			return h( Fragment, null,
				inspectBtn, ' ',
				isFile( f.path ) && h( Button, { variant: 'danger', disabled: !! busy, onClick: () => removeFile( f ) }, busy === 'rm:' + f.id ? __( 'Deleting…', 'loyal-security' ) : __( 'Delete', 'loyal-security' ) ),
				' ',
				isFile( f.path ) && h( Button, { variant: 'default', disabled: !! busy, onClick: () => act( f, 'quarantined' ) }, __( 'Quarantine', 'loyal-security' ) ),
				' ',
				h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => act( f, 'ignored' ) }, __( 'Ignore', 'loyal-security' ) ),
				' ',
				isFile( f.path ) && h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => whitelistOne( f ), title: __( 'Mark safe and skip in future scans', 'loyal-security' ) }, busy === 'wl:' + f.id ? __( 'Whitelisting…', 'loyal-security' ) : __( 'Whitelist', 'loyal-security' ) )
			);
		}
		// Per-file remediation for premium/custom/theme code.
		return h( Fragment, null,
			inspectBtn, ' ',
			isFile( f.path ) && h( Button, { variant: 'primary', disabled: !! busy, onClick: () => fixFile( f ) }, busy === 'fx:' + f.id ? __( 'Fixing…', 'loyal-security' ) : __( 'Fix', 'loyal-security' ) ),
			' ',
			isFile( f.path ) && h( Button, { variant: 'danger', disabled: !! busy, onClick: () => removeFile( f ) }, busy === 'rm:' + f.id ? __( 'Deleting…', 'loyal-security' ) : __( 'Delete', 'loyal-security' ) ),
			' ',
			isFile( f.path ) && h( Button, { variant: 'default', disabled: !! busy, onClick: () => act( f, 'quarantined' ) }, __( 'Quarantine', 'loyal-security' ) ),
			' ',
			h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => act( f, 'ignored' ) }, __( 'Ignore', 'loyal-security' ) ),
			' ',
			isFile( f.path ) && h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => whitelistOne( f ), title: __( 'Mark safe and skip in future scans', 'loyal-security' ) }, busy === 'wl:' + f.id ? __( 'Whitelisting…', 'loyal-security' ) : __( 'Whitelist', 'loyal-security' ) )
		);
	}

	function row( label, value, bad ) {
		return h( 'li', { className: 'ts-modlist__item' }, h( 'span', null, label ), h( Badge, { tone: bad ? 'warning' : 'success' }, value ) );
	}
}

/** Translated name of a stored scan status (ScanState: running, completed). */
function scanStatusLabel( status ) {
	if ( 'completed' === status || 'done' === status ) return __( '✓ Complete', 'loyal-security' );
	if ( 'running' === status ) return __( 'Running', 'loyal-security' );
	if ( 'failed' === status || 'error' === status ) return __( 'Failed', 'loyal-security' );
	if ( 'incomplete' === status ) return __( 'Did not finish', 'loyal-security' );
	return __( 'Unknown', 'loyal-security' );
}

/** The advisory feed's own severity word (critical, high, medium, low), translated when known. */
function feedSeverity( label ) {
	const known = {
		critical: __( 'Critical', 'loyal-security' ),
		high: __( 'High', 'loyal-security' ),
		medium: __( 'Medium', 'loyal-security' ),
		low: __( 'Low', 'loyal-security' ),
	};
	return known[ label ] || label.charAt( 0 ).toUpperCase() + label.slice( 1 );
}

/** English severity key, used to match the severity filter. Not for display: see severityLabel(). */
function sevLabel( s ) {
	s = Number( s );
	return s >= 40 ? 'critical' : s >= 30 ? 'warning' : s >= 20 ? 'notice' : 'info';
}

function isFile( path ) {
	return ! /^(post:|postmeta:|term:|termmeta:|option:|user:|theme:|comment:|usermeta:|snippet:|mu:|dropin:|plugin:|core:|db:)/.test( path );
}

// Database findings store a locator (e.g. "user:4", "option:foo") instead of a file path
// because the threat lives in the database, not on disk. Render those as a clear, human-readable
// location so the column never looks empty/cryptic; file paths pass through unchanged.
function locationLabel( path ) {
	path = String( path || '' );
	let m;
	if ( ( m = path.match( /^user:(.+)$/ ) ) )   return sprintf( /* translators: %s: user ID. */ __( '👤 Database · User #%s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^option:(.+)$/ ) ) ) return sprintf( /* translators: %s: option name. */ __( '⚙️ Database · Option “%s”', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^post:(.+)$/ ) ) )   return sprintf( /* translators: %s: post ID. */ __( '📝 Database · Post #%s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^postmeta:(\d+):(.+)$/ ) ) ) return sprintf( /* translators: 1: post ID, 2: field name. */ __( '📝 Database · Post #%1$s field “%2$s”', 'loyal-security' ), m[ 1 ], m[ 2 ] );
	if ( ( m = path.match( /^term:(.+)$/ ) ) )     return sprintf( /* translators: %s: term ID. */ __( '🏷️ Database · Term #%s description', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^termmeta:(\d+):(.+)$/ ) ) ) return sprintf( /* translators: 1: term ID, 2: field name. */ __( '🏷️ Database · Term #%1$s field “%2$s”', 'loyal-security' ), m[ 1 ], m[ 2 ] );
	if ( ( m = path.match( /^snippet:(.+)$/ ) ) )  return sprintf( /* translators: %s: snippet ID. */ __( '🧩 Database · Code snippet #%s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^theme:(.+)$/ ) ) )  return sprintf( /* translators: %s: theme name. */ __( '🎨 Theme · %s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^comment:(.+)$/ ) ) )  return sprintf( /* translators: %s: comment ID. */ __( '💬 Database · Comment #%s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^usermeta:(.+)$/ ) ) ) return sprintf( /* translators: %s: user meta key. */ __( '🗄️ Database · Usermeta %s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^mu:(.+)$/ ) ) )       return sprintf( /* translators: %s: must-use plugin file name. */ __( '⚡ MU-Plugin · %s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^dropin:(.+)$/ ) ) )   return sprintf( /* translators: %s: drop-in file name. */ __( '🔌 Drop-in · %s', 'loyal-security' ), m[ 1 ] );
	if ( ( m = path.match( /^plugin:(.+)$/ ) ) )   return sprintf( /* translators: %s: plugin name. */ __( '🧩 Plugin · %s', 'loyal-security' ), m[ 1 ] );
	if ( path === 'core:wordpress' )              return __( '🌐 WordPress core', 'loyal-security' );
	return path; // already a (masked) file path
}

// Findings where the whole file is the threat (a planted/unexpected file) rather than an
// injected snippet in an otherwise-legitimate file — quarantine, don't "fix".
function isWholeFileThreat( f ) {
	return f.rule === 'integrity-core-unknown';
}
