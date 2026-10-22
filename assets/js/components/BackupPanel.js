/**
 * Backup & Recovery panel — create files/full backups, restore or delete them, and manage the
 * standalone recovery token used to restore when the site itself is down.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api, saveFile } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, Toggle, Modal, confirmAction } from './ui.js';
import { ProGate } from './ProGate.js';
import { useStore } from '../store.js';
import { useJobPoller, JobProgress } from './JobProgress.js';
import { usePaged, ListSearch, matchesQuery } from './PaginatedList.js';
import { __, sprintf, interpolate } from '../i18n.js';

function fmtBytes( n ) {
	n = Number( n ) || 0;
	if ( n < 1024 ) return n + ' B';
	if ( n < 1048576 ) return ( n / 1024 ).toFixed( 1 ) + ' KB';
	if ( n < 1073741824 ) return ( n / 1048576 ).toFixed( 1 ) + ' MB';
	return ( n / 1073741824 ).toFixed( 2 ) + ' GB';
}

export function BackupPanel() {
	const store = useStore();
	const [ items, setItems ] = useState( null );
	const [ loadError, setLoadError ] = useState( null );
	const [ backupQuery, setBackupQuery ] = useState( '' );
	const [ recovery, setRecovery ] = useState( { enabled: false } );
	const [ busy, setBusy ] = useState( '' );
	const [ scope, setScope ] = useState( 'full' );
	const [ token, setToken ] = useState( null );
	// Schedule (auto-backup) state — loaded from the server (backup.schedule), not assumed.
	const [ schedule, setSchedule ] = useState( null ); // null until loaded; 'none' | 'weekly' | 'daily'
	// Standalone recovery guided-flow state.
	const [ recoveryStep, setRecoveryStep ] = useState( 'token' ); // 'token' | 'active'
	// Async backup job tracking.
	const [ backupJobId, setBackupJobId ] = useState( null );
	const [ backupSettingsModalOpen, setBackupSettingsModalOpen ] = useState( false );
	const backupJob = useJobPoller( backupJobId, {
		onDone: ( j ) => {
			setBackupJobId( null );
			load();
			const mb = j.result && j.result.zip_bytes ? Math.round( j.result.zip_bytes / 1048576 * 10 ) / 10 : 0;
			store.toast(
				mb
					? sprintf( /* translators: %s: backup size in megabytes. */ __( 'Backup complete (%s MB).', 'loyal-security' ), mb )
					: __( 'Backup complete.', 'loyal-security' ),
				'success'
			);
		},
		onError: ( j ) => {
			setBackupJobId( null );
			store.toast( j.error || __( 'Backup failed.', 'loyal-security' ), 'error' );
		},
	} );

	// On failure `items` MUST stay null (not become []) so the panel shows a retryable error
	// instead of getting stuck on the loading spinner forever or claiming "no backups exist".
	const load = () => api.get( '/backups' ).then( ( d ) => {
		setItems( d.items || [] );
		setRecovery( d.recovery || { enabled: false } );
		setLoadError( null );
	} ).catch( ( e ) => {
		store.toast( e.message, 'error' );
		setLoadError( e.message || __( 'Failed to load backups.', 'loyal-security' ) );
	} );

	// Load the persisted auto-backup cadence so the toggles reflect real server state instead
	// of a hardcoded default.
	const loadSchedule = () => api.get( '/settings' )
		.then( ( d ) => setSchedule( ( d && d.backup && d.backup.schedule ) || 'none' ) )
		.catch( () => setSchedule( 'none' ) );

	useEffect( () => { load(); loadSchedule(); }, [] );

	// If recovery was already enabled in a previous session, jump straight to the "active" step
	// (unless we're mid-flow showing a freshly minted token).
	useEffect( () => {
		if ( recovery.enabled && ! token ) {
			setRecoveryStep( 'active' );
		}
	}, [ recovery.enabled ] );

	const create = async () => {
		if ( backupJobId ) return; // already running
		setBusy( 'create' );
		try {
			// Server returns {job_id, status:'queued'} immediately — actual backup runs in the
			// background via WP-Cron. The useJobPoller hook polls /jobs/{id} every 2 s.
			const res = await api.post( '/backups/create', { scope } );
			setBackupJobId( res.job_id );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const restore = async ( id, withDb ) => {
		if ( ! await confirmAction( withDb
				? __( 'Restore this backup? It overwrites current files and the database. This cannot be undone from here.', 'loyal-security' )
				: __( 'Restore this backup? It overwrites current files. This cannot be undone from here.', 'loyal-security' ) ) ) return;
		setBusy( 'r:' + id );
		try {
			const res = await api.post( '/backups/restore', { id, db: withDb } );
			store.toast( res.message || __( 'Restore complete.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const del = async ( id ) => {
		if ( ! await confirmAction( __( 'Delete this backup permanently?', 'loyal-security' ), { confirmLabel: __( 'Delete', 'loyal-security' ) } ) ) return;
		setBusy( 'd:' + id );
		try {
			await api.post( '/backups/delete', { id } );
			store.toast( __( 'Backup deleted.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const setRecoveryEnabled = async ( enable ) => {
		if ( enable && ! await confirmAction( __( 'Enable the standalone recovery endpoint? It lets anyone with the one-time token restore a backup even if WordPress is down. Keep the token secret.', 'loyal-security' ) ) ) return;
		if ( ! enable && ! await confirmAction( __( 'Disable standalone recovery? The current token will stop working.', 'loyal-security' ) ) ) return;
		setBusy( 'recovery' );
		try {
			const res = await api.post( '/backups/recovery', { enable } );
			if ( enable && res.token ) {
				setToken( { token: res.token } );
			} else {
				setToken( null );
			}
			store.toast( enable ? __( 'Recovery enabled.', 'loyal-security' ) : __( 'Recovery disabled.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// Persist the auto-backup cadence to the real backup.schedule setting. Optimistic, with a
	// rollback to the previous value if the save fails (otherwise the UI would show a cadence
	// the server never accepted).
	const saveSchedule = async ( nextFreq ) => {
		const prev = schedule;
		setSchedule( nextFreq );
		setBusy( 'schedule' );
		try {
			await api.post( '/settings/backup', { schedule: nextFreq } );
			store.toast( nextFreq === 'none' ? __( 'Automatic backups turned off.', 'loyal-security' ) : __( 'Backup schedule saved.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			setSchedule( prev );
			store.toast( e.message || __( 'Could not save schedule.', 'loyal-security' ), 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// Enable standalone recovery and surface the one-time token. There is a single real
	// endpoint for this — POST /backups/recovery { enable: true } (recovery_set()) already
	// returns the fresh plaintext token. (The former /backups/recovery/token +
	// /backups/recovery/enable calls never existed server-side, so this guided flow could
	// never actually turn recovery on.)
	const generateToken = async () => {
		setBusy( 'recovery' );
		try {
			const res = await api.post( '/backups/recovery', { enable: true } );
			if ( res && res.token ) {
				setToken( { token: res.token } );
			}
			store.toast( __( 'Recovery token generated. Save it now.', 'loyal-security' ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message || __( 'Could not generate token.', 'loyal-security' ), 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// The recovery tool is never written to the server by the plugin: the dashboard generates a
	// copy with this site's paths built in and the operator uploads it themselves. It can be
	// re-downloaded any time (e.g. after losing the saved copy) while recovery stays enabled.
	const downloadRecoveryTool = async () => {
		setBusy( 'recovery-download' );
		try {
			const file = await api.get( '/backups/recovery/download' );
			saveFile( file.filename, file.content, file.mime || 'application/octet-stream' );
		} catch ( e ) {
			store.toast( e.message || __( 'Could not download the recovery tool.', 'loyal-security' ), 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// Finalize the guided recovery flow once the operator confirms they saved the token.
	const activateRecovery = () => {
		setRecoveryStep( 'active' );
		store.toast( __( 'Standalone recovery is active.', 'loyal-security' ), 'success' );
	};

	// usePaged() must run on every render (Rules of Hooks) — compute it before the early
	// returns below, using an empty list while backups haven't loaded yet.
	const filteredBackups = ( items || [] ).filter( ( m ) => matchesQuery( m, backupQuery, [ 'created' ] ) );
	const { pageItems: pagedBackups, pager: backupsPager } = usePaged( filteredBackups, 25 );

	if ( ! items ) {
		if ( loadError ) {
			return h( Card, { title: __( 'Backups', 'loyal-security' ) },
				h( 'p', { className: 'ts-error' }, sprintf( /* translators: %s: error message. */ __( '⚠️ Could not load backups: %s', 'loyal-security' ), loadError ) ),
				h( Button, { variant: 'primary', onClick: load }, __( 'Retry', 'loyal-security' ) )
			);
		}
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	return h( Fragment, null,
		h( Card, { title: __( 'Create a backup', 'loyal-security' ) },
			// While a backup job is running, replace the button row with inline live progress.
			backupJobId
				? h( JobProgress, { job: backupJob, title: scope === 'full' ? __( 'Backing up files + database…', 'loyal-security' ) : __( 'Backing up files…', 'loyal-security' ) } )
				: h( Fragment, null,
						h( 'div', { className: 'ts-actions-row' },
							h( 'select', { id: 'ts-backup-scope', name: 'backup_scope', value: scope, disabled: !! busy, onChange: ( e ) => setScope( e.target.value ) },
								h( 'option', { value: 'full' }, __( 'Files + database', 'loyal-security' ) ),
								h( 'option', { value: 'files' }, __( 'Files only', 'loyal-security' ) )
							),
							h( Button, { variant: 'primary', disabled: !! busy, onClick: create }, busy === 'create' ? __( 'Starting…', 'loyal-security' ) : __( 'Create backup', 'loyal-security' ) )
						),
						h( 'p', { className: 'ts-muted', style: { fontSize: '12px', marginTop: '8px' } },
							__( 'Runs in the background — you can keep using the dashboard while the backup is in progress. How many backups are kept is set by “Max Backups” under Settings → Backup & Recovery.', 'loyal-security' )
						)
				  )
		),

		h( Card, {
			title: __( '⚙️ Backup Settings', 'loyal-security' ),
			actions: h( Button, { variant: 'primary', onClick: () => setBackupSettingsModalOpen( true ) }, __( 'Manage settings', 'loyal-security' ) ),
		},
			h( 'p', { className: 'ts-muted', style: { marginTop: 0, marginBottom: 0 } },
				__( 'Automatic backup schedule and standalone recovery.', 'loyal-security' )
			)
		),

		h( Modal, {
			open: backupSettingsModalOpen,
			onClose: () => setBackupSettingsModalOpen( false ),
			title: __( 'Backup Settings', 'loyal-security' ),
			icon: '⚙️',
			size: 'lg',
		},

		/* ---- Schedule (auto-backup) ---- */
		h( Card, { title: __( 'Schedule', 'loyal-security' ) },
			null === schedule
				? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
				: h( Fragment, null,
						h( 'div', { className: 'ts-schedule-row' },
							h( Toggle, {
								checked: schedule === 'weekly' || schedule === 'daily',
								disabled: busy === 'schedule',
								label: __( 'Automatic backup', 'loyal-security' ),
								onChange: ( on ) => saveSchedule( on ? 'weekly' : 'none' ),
							} )
						),
						( schedule === 'weekly' || schedule === 'daily' ) && h( 'div', { className: 'ts-schedule-row' },
							h( Toggle, {
								checked: schedule === 'daily',
								disabled: busy === 'schedule',
								label: __( 'Run daily instead of weekly', 'loyal-security' ),
								onChange: ( on ) => saveSchedule( on ? 'daily' : 'weekly' ),
							} )
						)
				  )
		),

		h( ProGate, {
			feature: 'backup.woo_delta',
			title: __( 'WooCommerce-aware backups', 'loyal-security' ),
			description: __( 'Captures every order, customer, product and stock change between scheduled backups and replays them on restore.', 'loyal-security' ),
			bullets: [
				__( 'No WooCommerce data lost between backups', 'loyal-security' ),
				__( 'Covers orders, customers, products, stock and coupons', 'loyal-security' ),
				__( 'Configurable 7-day delta retention window', 'loyal-security' ),
			],
		} ),

		token && h( Card, { title: __( '⚠️ Save your recovery token now', 'loyal-security' ) },
			h( 'p', null, interpolate( __( 'This token is shown <strong>only once</strong>. Store it somewhere safe — the recovery tool asks for it if the site goes down.', 'loyal-security' ), { strong: h( 'strong' ) } ) ),
			h( 'p', null, __( 'Token:', 'loyal-security' ), ' ', h( 'code', { style: { userSelect: 'all', wordBreak: 'break-all', background: 'var(--ts-bg)', padding: '4px 8px', borderRadius: '4px' } }, token.token ) ),
			h( Button, { variant: 'default', onClick: () => setToken( null ) }, __( 'I have saved it', 'loyal-security' ) )
		),

		h( Card, {
			title: __( 'Standalone recovery', 'loyal-security' ),
			actions: ( recovery.enabled || recoveryStep === 'active' )
				? h( Button, {
						variant: 'danger',
						disabled: busy === 'recovery',
						onClick: () => { setRecoveryStep( 'token' ); setRecoveryEnabled( false ); },
					}, __( 'Disable', 'loyal-security' ) )
				: null,
		},
			h( 'p', { className: 'ts-muted', style: { fontSize: '13px' } },
				__( 'A small, token-protected recovery tool can restore a backup even if WordPress cannot load. You download it here and upload it to your server yourself. Only a hashed token is stored; failed attempts are rate-limited and locked out.', 'loyal-security' )
			),

			/* Step A — no backups yet. */
			items.length === 0 && ! recovery.enabled && recoveryStep !== 'active' && h( 'div', { className: 'ts-recovery-step' },
				h( 'p', null, __( 'You need at least one backup before enabling standalone recovery.', 'loyal-security' ) ),
				h( Button, { variant: 'primary', disabled: !! busy, onClick: create }, busy === 'create' ? __( 'Creating…', 'loyal-security' ) : __( 'Create a backup now', 'loyal-security' ) )
			),

			/* Step B — generate & display token. */
			items.length > 0 && ! ( recovery.enabled && recoveryStep === 'active' ) && recoveryStep !== 'active' && h( 'div', { className: 'ts-recovery-step' },
				h( 'p', null, __( 'Status:', 'loyal-security' ), ' ', recovery.enabled ? h( Badge, { tone: 'success' }, __( 'Enabled', 'loyal-security' ) ) : h( Badge, { tone: 'neutral' }, __( 'Not yet active', 'loyal-security' ) ) ),
				! token && h( Button, { variant: 'primary', disabled: busy === 'recovery', onClick: generateToken },
					busy === 'recovery' ? __( 'Generating…', 'loyal-security' ) : __( 'Generate recovery token', 'loyal-security' )
				),
				token && h( Fragment, null,
					h( 'p', { style: { margin: '12px 0 4px', fontWeight: '600' } }, __( 'Your recovery token:', 'loyal-security' ) ),
					h( 'div', { className: 'ts-token-box' },
						h( 'code', { style: { userSelect: 'all', wordBreak: 'break-all' } }, token.token ),
						h( Button, { variant: 'secondary', onClick: () => {
							try { navigator.clipboard.writeText( token.token ); store.toast( __( 'Token copied.', 'loyal-security' ), 'success' ); } catch ( e ) { store.toast( __( 'Copy failed — select it manually.', 'loyal-security' ), 'error' ); }
						} }, __( 'Copy', 'loyal-security' ) )
					),
					h( Button, { variant: 'primary', style: { marginTop: '12px' }, onClick: activateRecovery },
						__( 'I have saved the token — Activate recovery', 'loyal-security' )
					)
				)
			),

			/* Step C — recovery active. */
			recoveryStep === 'active' && h( 'div', { className: 'ts-recovery-step' },
				h( 'p', null, h( Badge, { tone: 'success' }, __( 'Active', 'loyal-security' ) ), ' ', __( 'Standalone recovery is active.', 'loyal-security' ) ),
				h( 'ol', { className: 'ts-muted', style: { fontSize: '13px', paddingLeft: '18px' } },
					h( 'li', null, __( 'Download the recovery tool below — it is made for this site.', 'loyal-security' ) ),
					h( 'li', null, __( 'Upload it to your server now, while the site works (for example to the site’s root folder), using FTP or your host’s file manager. Any file name works.', 'loyal-security' ) ),
					h( 'li', null, __( 'If the site ever goes down, open that file’s address in your browser and enter your token.', 'loyal-security' ) )
				),
				h( 'button', {
					type: 'button',
					className: 'ts-btn',
					style: { marginRight: '10px' },
					disabled: busy === 'recovery-download',
					onClick: downloadRecoveryTool,
				}, busy === 'recovery-download' ? __( 'Preparing…', 'loyal-security' ) : __( '⬇ Download recovery tool', 'loyal-security' ) ),
				h( 'button', {
					type: 'button',
					className: 'ts-linkbtn',
					onClick: () => { setRecoveryStep( 'token' ); setToken( null ); },
				}, __( 'Regenerate token', 'loyal-security' ) )
			)
		),

		h( ProGate, {
			feature: 'backup.staging',
			title: __( 'Test restores on a staging copy', 'loyal-security' ),
			description: __( 'Restore a backup into an isolated staging copy of the site and check it before touching the live site.', 'loyal-security' ),
			bullets: [ __( 'Disposable staging environment per backup', 'loyal-security' ), __( 'Access-token protected, expires automatically', 'loyal-security' ) ],
		} )
		),

		h( Card, { title: __( 'Backups', 'loyal-security' ), actions: h( Badge, { tone: items.length ? 'neutral' : 'success' }, items.length ) },
			items.length === 0
				? h( EmptyState, { icon: '💾', title: __( 'No backups yet', 'loyal-security' ), hint: __( 'Create your first backup above.', 'loyal-security' ) } )
				: h( Fragment, null,
						items.length > 5 && h( 'div', { className: 'ts-toolbar', style: { margin: '0 0 12px' } },
							h( ListSearch, { value: backupQuery, onChange: setBackupQuery, placeholder: __( 'Search by date…', 'loyal-security' ) } )
						),
						filteredBackups.length === 0
							? h( EmptyState, { icon: '🔍', title: __( 'No matching backups', 'loyal-security' ), hint: __( 'Try a different search term.', 'loyal-security' ) } )
							: h( 'table', { className: 'ts-table' },
									h( 'thead', null, h( 'tr', null,
										h( 'th', null, __( 'Created', 'loyal-security' ) ), h( 'th', null, __( 'Scope', 'loyal-security' ) ), h( 'th', null, __( 'Files', 'loyal-security' ) ),
										h( 'th', null, __( 'Size', 'loyal-security' ) ), h( 'th', null, __( 'Actions', 'loyal-security' ) )
									) ),
									h( 'tbody', null, pagedBackups.map( ( m ) =>
										h( 'tr', { key: m.id },
											h( 'td', null, m.created ),
											h( 'td', null, h( Badge, { tone: m.db_included ? 'warning' : 'neutral' }, m.db_included ? __( 'Files + DB', 'loyal-security' ) : __( 'Files', 'loyal-security' ) ) ),
											h( 'td', null, m.files ),
											h( 'td', null, fmtBytes( ( m.zip_bytes || 0 ) + ( m.db_bytes || 0 ) ) ),
											h( 'td', null,
												h( Button, { variant: 'default', disabled: !! busy, onClick: () => restore( m.id, false ) }, busy === 'r:' + m.id ? __( 'Restoring…', 'loyal-security' ) : __( 'Restore files', 'loyal-security' ) ),
												' ',
												m.db_included && h( Button, { variant: 'primary', disabled: !! busy, onClick: () => restore( m.id, true ) }, __( 'Restore files + DB', 'loyal-security' ) ),
												' ',
												h( Button, { variant: 'danger', disabled: !! busy, onClick: () => del( m.id ) }, __( 'Delete', 'loyal-security' ) )
											)
										)
									) )
							  ),
						backupsPager
				  )
		)
	);
}
