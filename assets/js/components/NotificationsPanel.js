/**
 * Notifications panel: the shell of the five tabs. It holds what the tabs share (settings, status, mute list, saving),
 * the tab bar and the `?tab=` address. Each tab's content is in its own file, with its own style sheet:
 *
 *   overview  NotifOverview.js    css/notif-overview.css
 *   send      NotifWhatToSend.js  css/notif-send.css
 *   rules     RulesTab.js         (styles in css/admin.css)
 *   delivery  NotifDelivery.js    css/notif-delivery.css
 *   history   NotifHistory.js     css/notif-history.css
 *
 * `#/notifications?tab=<id>` opens a tab; without `tab` (as in the emails and notices) it is Overview.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Spinner, LoadError } from './ui.js';
import { useStore } from '../store.js';
import { eventTypeMeta } from '../events.js';
import { RulesTab } from './RulesTab.js';
import { NotifOverview } from './NotifOverview.js';
import { NotifDelivery } from './NotifDelivery.js';
import { WhatToSendTab } from './NotifWhatToSend.js';
import { HistoryTab } from './NotifHistory.js';
import { __, sprintf } from '../i18n.js';

const TAB_IDS = [ 'overview', 'send', 'rules', 'delivery', 'history' ];

/** The tab the address asks for, or null when the address is not this screen's. */
function tabFromHash() {
	const [ path, query ] = window.location.hash.split( '?' );
	if ( ! /^#\/?notifications$/.test( path ) ) {
		return null;
	}
	const wanted = new URLSearchParams( query || '' ).get( 'tab' );
	return TAB_IDS.includes( wanted ) ? wanted : TAB_IDS[ 0 ];
}

const tabElement = ( id ) => document.getElementById( 'ts-notif-tab-' + id );

export function NotificationsPanel() {
	const store  = useStore();
	const [ tab,      setTab      ] = useState( () => tabFromHash() || TAB_IDS[ 0 ] );
	const [ settings, setSettings ] = useState( null );
	const [ status,   setStatus   ] = useState( null );
	const [ busy,     setBusy     ] = useState( '' );
	// Why the screen could not be loaded at all; '' while it is loading.
	const [ loadError, setLoadError ] = useState( '' );
	// Names what `settings` says about the recipients, so a save of them cannot undo one made elsewhere. Only ever set
	// together with the settings it belongs to (never by a re-read of the status alone).
	const [ rev,      setRev      ] = useState( '' );
	// What was typed on the Delivery tab and not saved: held here so that it outlives a change of tab and a re-read of the settings.
	const [ drafts,   setDrafts   ] = useState( {} );
	// The same for the What to send tab.
	const [ sendDraft, setSendDraft ] = useState( null );

	const load = async () => {
		// The revision first: a change between the two reads then only causes a refused save, never a silent overwrite.
		const st = await api.get( '/notifications/status' );
		const se = await api.get( '/settings' );
		const read = { settings: se.notifications || {}, rev: st.recipients_rev || '' };
		setSettings( read.settings );
		setStatus( st );
		setRev( read.rev );
		return read;
	};

	const firstLoad = () => {
		setLoadError( '' );
		load().catch( ( e ) => setLoadError( e.message || __( 'Something went wrong loading this data.', 'loyal-security' ) ) );
	};

	useEffect( firstLoad, [] );

	// A link to another tab followed while the screen is already open.
	useEffect( () => {
		const onHash = () => {
			const wanted = tabFromHash();
			if ( wanted ) {
				setTab( wanted );
			}
		};
		window.addEventListener( 'hashchange', onHash );
		return () => window.removeEventListener( 'hashchange', onHash );
	}, [] );

	/** Replaces the address (no history entry for each tab), so a reload or a copied link opens the same tab. */
	const selectTab = ( id ) => {
		setTab( id );
		window.history.replaceState( window.history.state, '', '#/notifications?tab=' + id );
	};

	/** For a button inside a tab that leads to another one: the button goes away, so the focus moves to the tab. */
	const goToTab = ( id ) => {
		selectTab( id );
		const element = tabElement( id );
		if ( element ) {
			element.focus();
		}
	};

	/** Arrows, Home and End move between the tabs; Enter or Space selects (two tabs load from the server). */
	const onTabKey = ( e ) => {
		if ( e.altKey || e.ctrlKey || e.metaKey ) {
			return;
		}
		const at = TAB_IDS.indexOf( String( e.target.id ).replace( 'ts-notif-tab-', '' ) );
		const step = 'rtl' === document.documentElement.dir ? -1 : 1;
		const to = { ArrowLeft: at - step, ArrowRight: at + step, Home: 0, End: TAB_IDS.length - 1 }[ e.key ];
		if ( at < 0 || undefined === to ) {
			return;
		}
		e.preventDefault();
		tabElement( TAB_IDS[ ( to + TAB_IDS.length ) % TAB_IDS.length ] ).focus();
	};

	/** The counters of the tab bar and Overview. If they cannot be read, what was done still happened. */
	const reloadStatus = () => api.get( '/notifications/status' ).then( setStatus ).catch( () => {} );

	const save = async ( patch ) => {
		setSettings( { ...settings, ...patch } );
		try {
			// Only what changed: a screen that was loaded earlier must not put old values back, recipients above all.
			await api.post( '/settings/notifications', patch );
			store.toast( __( 'Notification settings saved.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
			load(); // rollback optimistic update
		}
	};

	const testEmail = async () => {
		if ( busy ) {
			return;
		}
		setBusy( 'email' );
		try {
			const res = await api.post( '/notifications/test-email', {} );
			store.toast( sprintf( /* translators: %s: email address. */ __( 'Test email sent to %s.', 'loyal-security' ), res.sent_to ), 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	/**
	 * A Save button's write: the screen changes only once the server has taken it; a refused one stays to be corrected.
	 * `refused( error )`, when given, says what went wrong instead of the server's message.
	 */
	const commit = async ( patch, message, refused ) => {
		try {
			const { recipients_rev: nextRev, ...res } = await api.post( '/settings/notifications', patch );
			setSettings( ( s ) => ( { ...s, ...res } ) );
			if ( nextRev ) {
				setRev( nextRev );
			}
			store.toast( message, 'success' );
			reloadStatus();
			return res;
		} catch ( e ) {
			if ( refused ) {
				refused( e );
			} else {
				store.toast( e.message, 'error' );
			}
			return null;
		}
	};

	const testRecipient = async ( email ) => {
		try {
			const res = await api.post( '/notifications/test-email', { email } );
			store.toast( sprintf( /* translators: %s: email address. */ __( 'Test email sent to %s.', 'loyal-security' ), res.sent_to ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	/* ---- Mute list (shared across tabs; source of truth is settings) ---- */
	// "Muted" means muted by hand. A type muted from the start is still in `summary_events`: it goes into the summary and
	// takes any level set for it, so calling it muted would be wrong (Registry::delivery()).
	const listOf = ( value ) => ( Array.isArray( value ) ? value : [] );
	const inSummary = listOf( settings && settings.summary_events );
	const muted = listOf( settings && settings.muted_events ).filter( ( type ) => ! inSummary.includes( type ) );

	const mute = async ( type ) => {
		try {
			const res = await api.post( '/notifications/mute', { type } );
			// The server takes a type muted by hand out of the summary as well.
			setSettings( ( s ) => ( { ...s, muted_events: res.muted, summary_events: listOf( s.summary_events ).filter( ( t ) => t !== type ) } ) );
			store.toast( sprintf( /* translators: %s: event name, e.g. Attack blocked. */ __( 'Muted “%s”. You get no email for it unless one of your own rules asks for it.', 'loyal-security' ), eventTypeMeta( type ).label ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const unmute = async ( type ) => {
		try {
			const res = await api.post( '/notifications/unmute', { type } );
			setSettings( ( s ) => ( { ...s, muted_events: res.muted } ) );
			store.toast( sprintf( /* translators: %s: event name, e.g. Attack blocked. */ __( 'Un-muted “%s”.', 'loyal-security' ), eventTypeMeta( type ).label ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	if ( ! settings ) {
		return loadError
			? h( LoadError, { message: loadError, onRetry: firstLoad } )
			: h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	const labels = {
		overview: __( 'Overview', 'loyal-security' ),
		send:     __( 'What to send', 'loyal-security' ),
		rules:    __( 'My rules', 'loyal-security' ),
		delivery: __( 'Delivery', 'loyal-security' ),
		history:  status && status.history_count ? sprintf( /* translators: %s: number of sent notifications. */ __( 'History (%s)', 'loyal-security' ), status.history_count ) : __( 'History', 'loyal-security' ),
	};

	// Every tab gets what it may need, so that work on one tab does not have to touch this file.
	const shared = { store, settings, status, save, goToTab };
	const content = {
		overview: () => h( NotifOverview, shared ),
		send:     () => h( WhatToSendTab, { ...shared, muted, onUnmute: unmute, draft: sendDraft, setDraft: setSendDraft, commit } ),
		rules:    () => h( RulesTab, { store } ),
		delivery: () => h( NotifDelivery, {
			...shared,
			busy,
			drafts,
			setDrafts,
			commit,
			rev,
			load,
			testEmail,
			testRecipient,
		} ),
		history:  () => h( HistoryTab, { ...shared, muted, onMute: mute, onUnmute: unmute, reloadStatus } ),
	};

	return h(
		Fragment,
		null,
		h(
			'div',
			{ className: 'ts-tabs ts-notif-tabs', role: 'tablist', 'aria-label': __( 'Notifications', 'loyal-security' ), onKeyDown: onTabKey },
			TAB_IDS.map( ( id ) =>
				h(
					'button',
					{
						key: id,
						id: 'ts-notif-tab-' + id,
						type: 'button',
						role: 'tab',
						'aria-selected': tab === id ? 'true' : 'false',
						'aria-controls': 'ts-notif-panel-' + id,
						tabIndex: tab === id ? 0 : -1,
						className: 'ts-tab' + ( tab === id ? ' is-active' : '' ),
						onClick: () => selectTab( id ),
					},
					labels[ id ]
				)
			)
		),

		// All five panels are on the page, so each tab's aria-controls points at something; only one has content.
		TAB_IDS.map( ( id ) =>
			h(
				'div',
				{
					key: id,
					id: 'ts-notif-panel-' + id,
					role: 'tabpanel',
					'aria-labelledby': 'ts-notif-tab-' + id,
					className: 'ts-notif-panel ts-notif-panel--' + id,
					tabIndex: 0,
					hidden: tab !== id,
				},
				tab === id && content[ id ]()
			)
		)
	);
}
