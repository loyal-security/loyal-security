/**
 * Quarantine & recovery panel.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, LoadError, ConfirmDialog } from './ui.js';
import { useStore } from '../store.js';
import { useIsAdvancedView } from './ViewMode.js';
import { usePaged, ListSearch, matchesQuery } from './PaginatedList.js';
import { __, _n, sprintf } from '../i18n.js';

export function QuarantineList() {
	const store = useStore();
	const advanced = useIsAdvancedView();
	const [ items, setItems ] = useState( null );
	const [ loadErr, setLoadErr ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ query, setQuery ] = useState( '' );
	const [ confirm, setConfirm ] = useState( null ); // { title, message, consequence, confirmLabel, danger, key, run }

	// On failure `items` must stay null, not silently become [] — that would render as "Empty,
	// no files are quarantined" with no indication the request actually failed.
	const load = () => {
		setLoadErr( null );
		api.get( '/quarantine' ).then( ( d ) => setItems( d.items || [] ) ).catch( ( e ) => setLoadErr( e.message || __( 'Failed to load quarantined files.', 'loyal-security' ) ) );
	};
	useEffect( () => { load(); }, [] );

	const filtered = ( items || [] ).filter( ( q ) => matchesQuery( q, query, [ 'original_path', 'reason' ] ) );
	const { pageItems: pagedItems, pager } = usePaged( filtered, 25 );

	const act = async ( endpoint, body, msg, key ) => {
		setBusy( key );
		try {
			const res = await api.post( endpoint, body );
			store.toast( res.message || msg, res.ok === false ? 'error' : 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const runConfirm = async () => {
		if ( ! confirm ) return;
		await confirm.run();
		setConfirm( null );
	};

	const recoverCore = () => setConfirm( {
		key: 'recover',
		title: __( 'Recover core files?', 'loyal-security' ),
		message: __( 'This rewrites every WordPress core file to match the official WordPress.org release, replacing anything that was modified or tampered with.', 'loyal-security' ),
		consequence: __( 'Any deliberate customization made directly to core files (not a plugin or theme) will be lost. This does not touch your plugins, themes, or database.', 'loyal-security' ),
		confirmLabel: __( 'Recover Core Files', 'loyal-security' ),
		run: () => act( '/incident/recover-core', {}, __( 'Core recovery complete.', 'loyal-security' ), 'recover' ),
	} );

	const resetPerms = () => setConfirm( {
		key: 'perms',
		title: __( 'Reset file permissions?', 'loyal-security' ),
		message: __( 'Resets all files and folders across the WordPress install to WordPress’s recommended secure permissions.', 'loyal-security' ),
		consequence: advanced
			? __( 'Folders become 755, files become 644. If your host requires different permissions for something to work, this can temporarily break it.', 'loyal-security' )
			: __( 'If your host requires different permissions for something to work, this can temporarily break it.', 'loyal-security' ),
		confirmLabel: __( 'Reset Permissions', 'loyal-security' ),
		run: () => act( '/incident/reset-permissions', {}, __( 'Permissions reset.', 'loyal-security' ), 'perms' ),
	} );

	const restoreItem = ( id ) => setConfirm( {
		key: 'r' + id,
		title: __( 'Restore this file?', 'loyal-security' ),
		message: __( 'Puts the file back at its original location, exactly as it was when it was quarantined.', 'loyal-security' ),
		consequence: __( 'Only do this if you’re sure it was a false positive — if it really was malicious, restoring it re-activates it.', 'loyal-security' ),
		confirmLabel: __( 'Restore File', 'loyal-security' ),
		run: () => act( '/quarantine/restore', { id }, __( 'Restored.', 'loyal-security' ), 'r' + id ),
	} );

	return h(
		Fragment,
		null,
		h( ConfirmDialog, {
			open: !! confirm,
			title: confirm ? confirm.title : '',
			message: confirm ? confirm.message : '',
			consequence: confirm ? confirm.consequence : '',
			confirmLabel: confirm ? confirm.confirmLabel : __( 'Confirm', 'loyal-security' ),
			busy: !! confirm && busy === confirm.key,
			danger: true,
			onCancel: () => setConfirm( null ),
			onConfirm: runConfirm,
		} ),
		h(
			Card,
			{ title: __( 'Recovery tools', 'loyal-security' ) },
			h( 'p', null, __( 'Repair tampered core files from WordPress.org, or normalize file permissions across the install.', 'loyal-security' ) ),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, { variant: 'primary', disabled: !! busy, onClick: recoverCore }, busy === 'recover' ? __( 'Recovering…', 'loyal-security' ) : __( 'Recover core files', 'loyal-security' ) ),
				h( Button, { disabled: !! busy, onClick: resetPerms }, busy === 'perms' ? __( 'Resetting…', 'loyal-security' ) : __( 'Reset permissions', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{
				title: __( 'Quarantined files', 'loyal-security' ),
				actions: h( Fragment, null,
					items && items.length > 0 && h( Button, { variant: 'danger', disabled: !! busy, onClick: clearAll }, busy === 'clear' ? __( 'Clearing…', 'loyal-security' ) : __( 'Delete all', 'loyal-security' ) ),
					' ',
					items ? h( Badge, { tone: items.length ? 'warning' : 'success' }, items.length ) : null
				),
			},
			! items ? ( loadErr ? h( LoadError, { message: loadErr, onRetry: load } ) : h( Spinner, null ) )
				: items.length === 0 ? h( EmptyState, { icon: '🧪', title: __( 'Empty', 'loyal-security' ), hint: __( 'No files are quarantined.', 'loyal-security' ) } )
				: h( Fragment, null,
						items.length > 5 && h( 'div', { className: 'ts-toolbar', style: { margin: '0 0 12px' } },
							h( ListSearch, { value: query, onChange: setQuery, placeholder: __( 'Search path or reason…', 'loyal-security' ) } )
						),
						filtered.length === 0
							? h( EmptyState, { icon: '🔍', title: __( 'No matching files', 'loyal-security' ), hint: __( 'Try a different search term.', 'loyal-security' ) } )
							: h( 'table', { className: 'ts-table' },
								h( 'thead', null, h( 'tr', null,
									h( 'th', null, __( 'Original path', 'loyal-security' ) ), h( 'th', null, __( 'Reason', 'loyal-security' ) ), h( 'th', null, __( 'Size', 'loyal-security' ) ), h( 'th', null, __( 'When', 'loyal-security' ) ), h( 'th', null, __( 'Actions', 'loyal-security' ) )
								) ),
								h( 'tbody', null, pagedItems.map( ( q ) =>
									h( 'tr', { key: q.id },
										h( 'td', { className: 'ts-uri', title: q.original_path }, q.original_path ),
										h( 'td', null, q.reason ),
										h( 'td', null, fmtSize( q.size ) ),
										h( 'td', null, q.created_at ),
										h( 'td', null,
											h( Button, { variant: 'ghost', disabled: !! busy, onClick: () => restoreItem( q.id ) }, __( 'Restore', 'loyal-security' ) ),
											' ',
											h( Button, { variant: 'danger', disabled: !! busy, onClick: () => deleteItem( q.id ) }, __( 'Delete', 'loyal-security' ) )
										)
									)
								) )
							),
						pager
				  )
		)
	);

	function deleteItem( id ) {
		setConfirm( {
			key: 'd' + id,
			title: __( 'Delete this quarantined file?', 'loyal-security' ),
			message: __( 'Permanently deletes the file. It will not be restorable afterward.', 'loyal-security' ),
			confirmLabel: __( 'Delete File', 'loyal-security' ),
			run: () => act( '/quarantine/delete', { id }, __( 'Deleted.', 'loyal-security' ), 'd' + id ),
		} );
	}

	function clearAll() {
		setConfirm( {
			key: 'clear',
			title: __( 'Delete all quarantined files?', 'loyal-security' ),
			message: sprintf( /* translators: %s: number of files. */ _n( 'Permanently deletes %s quarantined file. It will not be restorable afterward.', 'Permanently deletes all %s quarantined files. None will be restorable afterward.', ( items || [] ).length, 'loyal-security' ), ( items || [] ).length ),
			confirmLabel: __( 'Delete All', 'loyal-security' ),
			run: () => act( '/quarantine/clear', {}, __( 'All quarantined files deleted.', 'loyal-security' ), 'clear' ),
		} );
	}
}

function fmtSize( bytes ) {
	bytes = Number( bytes ) || 0;
	if ( bytes < 1024 ) return bytes + ' B';
	if ( bytes < 1048576 ) return ( bytes / 1024 ).toFixed( 1 ) + ' KB';
	return ( bytes / 1048576 ).toFixed( 1 ) + ' MB';
}
