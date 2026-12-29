/**
 * Settings panel — generic, schema-light editor over every module's settings.
 *
 * Renders a control per setting inferred from its value type (boolean → toggle, number →
 * numeric input, array → comma list, string → text/select) and saves per module via the
 * REST API. This keeps "every feature customizable from the backend" without hand-coding a
 * form for each toggle.
 */
import { h, useState, useEffect, useRef } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Toggle, RowName, Spinner, InfoTip, Badge, ScrollPanel, confirmAction } from './ui.js';
import { settingHelp, settingLabel } from '../settings-help.js';
import { useStore } from '../store.js';
import { useIsAdvancedView } from './ViewMode.js';
import { __, sprintf, interpolate } from '../i18n.js';
import { AutoWhitelistSettings } from './WhitelistManager.js';
import { weakened } from './NotifShared.js';
import { DomainAliasSuggestion, mergeAliases } from './DomainAliasSuggestion.js';

/** Friendly labels + module ordering. Exported for reuse anywhere else a module id needs to
 * read as a name a human recognizes (e.g. the Hub fleet card's "modules active" list). */
export const MODULE_LABELS = {
	firewall: __( 'Firewall', 'loyal-security' ),
	hardening: __( 'Hardening', 'loyal-security' ),
	scanner: __( 'Scanner', 'loyal-security' ),
	integrity: __( 'Integrity', 'loyal-security' ),
	incident: __( 'Incident', 'loyal-security' ),
	auth: __( 'Identity & Access', 'loyal-security' ),
	audit: __( 'Audit Log', 'loyal-security' ),
	notifications: __( 'Notifications', 'loyal-security' ),
	backup: __( 'Backup & Recovery', 'loyal-security' ),
	threatintel: __( 'Threat Intelligence', 'loyal-security' ),
	traffic: __( 'Live Traffic', 'loyal-security' ),
	csp: __( 'Content Security Policy', 'loyal-security' ),
	telemetry: __( 'Bypass Telemetry', 'loyal-security' ),
};

/** Settings rendered as a dropdown with fixed choices. */
const ENUMS = {
	'firewall.geo_mode': [ 'off', 'allow', 'block' ],
	'firewall.checkout_guard_mode': [ 'off', 'shadow', 'on' ],
	'firewall.login_stuffing_mode': [ 'off', 'shadow', 'on' ],
	'auth.captcha_provider': [ 'none', 'turnstile', 'recaptcha_v3' ],
	'hardening.author_archives': [ 'allow', 'home', 'page', '404' ],
	'notifications.digest_frequency': [ 'hourly', '6hours', 'daily', 'weekly' ],
	'notifications.followup': [ 'normal', 'less', 'none' ],
	'notifications.activity_mode': [ 'separate', 'digest' ],
};

/**
 * Displayed names of the ENUMS choices; the values themselves are what gets saved. A `module.key:value` entry names a
 * value that means something else for that one setting.
 */
const ENUM_LABELS = {
	normal: __( 'Normal', 'loyal-security' ),
	less: __( 'Less often', 'loyal-security' ),
	'notifications.followup:none': __( 'None: count them in the summary', 'loyal-security' ),
	separate: __( 'In their own email', 'loyal-security' ),
	digest: __( 'In the summary email', 'loyal-security' ),
	off: __( 'Off', 'loyal-security' ),
	allow: __( 'Allow only the listed countries', 'loyal-security' ),
	block: __( 'Block the listed countries', 'loyal-security' ),
	none: __( 'None', 'loyal-security' ),
	shadow: __( 'Watch only', 'loyal-security' ),
	on: __( 'On', 'loyal-security' ),
	turnstile: 'Cloudflare Turnstile',
	recaptcha_v3: 'Google reCAPTCHA v3',
	allow: __( 'Leave author archives as they are', 'loyal-security' ),
	home: __( 'Redirect to the home page', 'loyal-security' ),
	page: __( 'Redirect to the page set below', 'loyal-security' ),
	'404': __( 'Show "not found"', 'loyal-security' ),
	hourly: __( 'Every hour', 'loyal-security' ),
	'6hours': __( 'Every 6 hours', 'loyal-security' ),
	daily: __( 'Once a day', 'loyal-security' ),
	weekly: __( 'Once a week', 'loyal-security' ),
};

/** Secret fields rendered as password inputs. */
const SECRETS = [ 'captcha_secret_key', 'safe_browsing_api_key' ];

/** Read-only fields rendered as plain text (derived/computed values). */
const READONLY = [ 'channel' ];

/**
 * Internal bookkeeping fields the plugin persists inside the settings option but that are not
 * user-editable (maps/lists maintained by the code, not the operator). Hidden from the generic
 * form so they don't render as "[object Object]" or get clobbered on save. `license_key` is the
 * feed-subscription key, which the separate Pro plugin stores when its licence is activated.
 */
// `retention_days` is the audit module's legacy key, superseded by `log_retention_days` (it is
// only a fallback when that key is missing, which the defaults rule out); no other module uses it.
const HIDDEN = [ 'auto_whitelist_ips', 'feed_versions', 'patch_gap_notified', 'last_sync', 'license_key', 'retention_days' ];

/**
 * Settings that another screen edits: they are neither shown nor saved here. A save merges on the server, so a key that
 * is not sent keeps its value, and a copy of the list loaded earlier cannot undo a change made on the other screen.
 * `levels` is not a setting yet (the planned level tree of the Notifications screen).
 */
const ELSEWHERE = {
	notifications: [ 'recipients', 'main_levels', 'main_categories', 'main_language', 'email_categories', 'muted_events', 'summary_events', 'routing_rules', 'levels' ],
};

/** Whether this screen shows a module's setting. */
function isListed( mod, key ) {
	return ! HIDDEN.includes( key ) && ! ( ELSEWHERE[ mod ] || [] ).includes( key );
}

/** A module's draft as this screen saves it. */
function payload( mod, draft ) {
	const out = { ...draft };
	( ELSEWHERE[ mod ] || [] ).forEach( ( key ) => delete out[ key ] );
	return out;
}

const same = ( a, b ) => JSON.stringify( a ) === JSON.stringify( b );

/**
 * What a save of the notification settings would silence, safety alerts included: one sentence each. Those saves ask
 * first (the same is asked on the Notifications screen).
 */
function quieter( before, after ) {
	const out = [];
	if ( before.enabled && false === after.enabled ) {
		out.push( __( 'Notifications are switched off: nothing is sent, safety alerts included.', 'loyal-security' ) );
	}
	if ( before.email_enabled && false === after.email_enabled ) {
		out.push( __( 'Email alerts are switched off: no alert emails are sent, safety alerts included.', 'loyal-security' ) );
	}
	if ( before.email_min_severity < 40 && after.email_min_severity >= 40 ) {
		out.push( __( 'Only critical alerts are emailed: warnings and some safety alerts stop.', 'loyal-security' ) );
	}
	if ( before.surge_threshold > 0 && after.surge_threshold <= 0 ) {
		out.push( __( 'The attack surge alert is switched off.', 'loyal-security' ) );
	}
	return out;
}

/** True when the module's draft may be saved. */
async function mayQuieten( mod, before, after ) {
	const was = before || {};
	// Without the Audit Log, WordPress changes are not recorded, so there is nothing to send an alert about.
	if ( 'audit' === mod && was.enabled && false === after.enabled ) {
		return confirmAction( __( 'The Audit Log is switched off: WordPress changes, such as a new administrator or a deactivated plugin, are no longer recorded, so no alert is sent about them.', 'loyal-security' ), {
			title: __( 'Stop some alerts?', 'loyal-security' ),
			confirmLabel: __( 'Save anyway', 'loyal-security' ),
		} );
	}
	if ( 'notifications' !== mod ) {
		return true;
	}
	const off = quieter( was, after );
	const weaker = weakened( was, after );
	const lines = [ ...off, ...weaker.factor, ...weaker.surge ];
	if ( ! lines.length ) {
		return true;
	}
	// Who is emailed about it, only while alerts are being emailed at all.
	let told = '';
	if ( was.enabled && was.email_enabled ) {
		told = false === after.enabled || false === after.email_enabled
			? __( 'The people who get alerts now are told once by email.', 'loyal-security' )
			: __( 'The main recipient is told about this by email.', 'loyal-security' );
	}
	return confirmAction( lines.join( ' ' ), {
		title: off.length ? __( 'Stop some alerts?', 'loyal-security' ) : __( 'Weaken a safety alert?', 'loyal-security' ),
		consequence: [ __( 'Security events are still recorded in the Audit Log.', 'loyal-security' ), told ].filter( Boolean ).join( ' ' ),
		confirmLabel: __( 'Save anyway', 'loyal-security' ),
	} );
}

/**
 * Read `?highlight=module.key` off the current hash, e.g. `#/settings?highlight=firewall.enabled`
 * (mirrors the `paramFromHash` convention already used by LogTable.js). Lets other panels —
 * chiefly the Dashboard's Recommendations list — deep-link straight to a specific field instead
 * of just landing on the generic Settings page.
 */
function highlightFromHash() {
	try {
		const hash = window.location.hash || '';
		const query = hash.split( '?' )[ 1 ] || '';
		return new URLSearchParams( query ).get( 'highlight' ) || '';
	} catch ( _ ) {
		return '';
	}
}

export function SettingsForm() {
	const store = useStore();
	const advanced = useIsAdvancedView();
	const [ all, setAll ] = useState( null );
	const [ active, setActive ] = useState( null );
	const [ drafts, setDrafts ] = useState( {} ); // mod -> draft object
	const [ open, setOpen ] = useState( {} ); // mod -> bool (which <details> are expanded)
	const [ busy, setBusy ] = useState( '' ); // mod id currently saving, or ''
	// Modules with a write under way, from the first press on. `busy` turns the button off only once nothing is left to
	// ask (an off button loses the keyboard focus), so it cannot keep out a second press.
	const writing = useRef( new Set() );
	const [ query, setQuery ] = useState( '' );
	const [ highlight, setHighlight ] = useState( '' );
	const [ globalDraft, setGlobalDraft ] = useState( { delete_on_uninstall: false } );
	const [ globalBusy, setGlobalBusy ] = useState( false );

	useEffect( () => {
		api.get( '/settings' ).then( ( data ) => {
			setAll( data );
			// Seed a draft for every module.
			const seeded = {};
			Object.keys( data ).forEach( ( m ) => { seeded[ m ] = { ...data[ m ] }; } );
			setDrafts( seeded );

			// A deep-link (`?highlight=module.key`) opens straight to that module + field;
			// otherwise fall back to expanding just the first module, as before.
			const hl  = highlightFromHash();
			const dot = hl.indexOf( '.' );
			if ( dot > 0 && data[ hl.slice( 0, dot ) ] ) {
				const mod = hl.slice( 0, dot );
				setActive( mod );
				setOpen( { [ mod ]: true } );
				setHighlight( hl.slice( dot + 1 ) );
			} else {
				const first = Object.keys( data )[ 0 ];
				setActive( first );
				setOpen( { [ first ]: true } );
			}
		} ).catch( ( e ) => store.toast( e.message, 'error' ) );

		api.get( '/settings/global' ).then( ( g ) => setGlobalDraft( g ) ).catch( () => {} );
	}, [] );

	// Scroll the highlighted field into view once its <details> section has opened and
	// rendered — a raw setState from jumpTo() isn't enough on its own, since the field the
	// user searched for is often well below the fold inside a long, just-expanded module.
	// Declared here (with the other hooks, before the loading early-return below) rather than
	// further down where it was first written — a hook after a conditional return violates
	// the Rules of Hooks (it's skipped entirely on the first, `!all` render), which threw a
	// real "React error #310" in production.
	useEffect( () => {
		if ( ! highlight ) return undefined;
		const id = window.requestAnimationFrame( () => {
			const el = document.getElementById( active + '.' + highlight );
			if ( el ) el.scrollIntoView( { behavior: 'smooth', block: 'center' } );
		} );
		return () => window.cancelAnimationFrame( id );
	}, [ highlight, active ] );

	const selectModule = ( mod ) => {
		setActive( mod );
		setOpen( ( o ) => ( { ...o, [ mod ]: true } ) );
	};

	const setDraft = ( mod, next ) => setDrafts( ( d ) => ( { ...d, [ mod ]: next } ) );

	/**
	 * Writes the notification settings: only what was changed here, so that choices made since this screen was loaded
	 * (on the Notifications screen, say) are not put back, and judged against what is stored now.
	 *
	 * @param {Object} extra A change that is not in the draft yet (the section's switch).
	 * @return {Promise<?Object>} What is stored after the write; null when nothing was written.
	 */
	const writeNotifications = async ( extra = {} ) => {
		const loaded = all.notifications;
		const typed = drafts.notifications;
		const wanted = { ...typed, ...extra };
		const mine = Object.keys( payload( 'notifications', wanted ) ).filter( ( key ) => ! same( wanted[ key ], loaded[ key ] ) );
		// Read before the settings, so that a change between the two reads is refused and not written over.
		const rev = mine.includes( 'email_to' ) ? ( await api.get( '/notifications/status' ) ).recipients_rev : '';
		const fresh = ( await api.get( '/settings' ) ).notifications;
		const onTop = ( from ) => ( { ...fresh, ...Object.fromEntries( mine.filter( ( key ) => ! same( from[ key ], loaded[ key ] ) ).map( ( key ) => [ key, from[ key ] ] ) ) } );
		// The screen now shows what is stored, with what was typed here on top.
		setAll( ( a ) => ( { ...a, notifications: fresh } ) );
		setDraft( 'notifications', onTop( typed ) );

		const moved = mine.filter( ( key ) => ! same( fresh[ key ], loaded[ key ] ) && ! same( fresh[ key ], wanted[ key ] ) );
		if ( moved.length ) {
			store.toast( sprintf(
				/* translators: %s: names of settings. */
				__( 'Nothing was saved: these were changed somewhere else since you opened this screen: %s. What you typed is still here. Press Save again to replace them.', 'loyal-security' ),
				moved.map( settingLabel ).join( ', ' )
			), 'error' );
			return null;
		}
		if ( ! mine.length ) {
			store.toast( __( 'Nothing to save: no setting was changed.', 'loyal-security' ), 'info' );
			return null;
		}
		if ( ! await mayQuieten( 'notifications', fresh, onTop( wanted ) ) ) {
			return null;
		}
		const patch = Object.fromEntries( mine.map( ( key ) => [ key, wanted[ key ] ] ) );
		// Only now: a button that goes off before the question is asked loses the keyboard focus.
		setBusy( 'notifications' );
		return api.post( '/settings/notifications', rev ? { ...patch, recipients_rev: rev } : patch );
	};

	/** One module's write. `extra` is the section's switch. Returns what was stored, or null. */
	const write = async ( mod, extra = {} ) => {
		if ( 'notifications' === mod ) {
			return writeNotifications( extra );
		}
		const next = { ...( drafts[ mod ] || {} ), ...extra };
		// The switch saves the whole draft, so whatever else was typed is judged with it.
		if ( ! await mayQuieten( mod, all[ mod ], next ) ) {
			return null;
		}
		setDraft( mod, next );
		setBusy( mod );
		return api.post( '/settings/' + mod, payload( mod, next ) );
	};

	const save = async ( mod ) => {
		if ( writing.current.has( mod ) ) {
			return;
		}
		writing.current.add( mod );
		try {
			const saved = await write( mod );
			if ( ! saved ) {
				return;
			}
			setAll( ( a ) => ( { ...a, [ mod ]: saved } ) );
			setDraft( mod, { ...saved } );
			store.toast( __( 'Settings saved.', 'loyal-security' ), 'success' );
			window.dispatchEvent( new Event( 'loyalsec:setup-changed' ) );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			writing.current.delete( mod );
			setBusy( '' );
		}
	};

	// Toggle a module's top-level `enabled` flag from the section header and persist immediately.
	const toggleEnabled = async ( mod, value ) => {
		if ( writing.current.has( mod ) ) {
			return;
		}
		writing.current.add( mod );
		try {
			const saved = await write( mod, { enabled: value } );
			if ( ! saved ) {
				return;
			}
			setAll( ( a ) => ( { ...a, [ mod ]: saved } ) );
			setDraft( mod, { ...saved } );
			store.toast( value ? __( 'Module enabled.', 'loyal-security' ) : __( 'Module disabled.', 'loyal-security' ), 'success' );
			window.dispatchEvent( new Event( 'loyalsec:setup-changed' ) );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			writing.current.delete( mod );
			setBusy( '' );
		}
	};

	const saveGlobal = async () => {
		setGlobalBusy( true );
		try {
			const saved = await api.post( '/settings/global', globalDraft );
			setGlobalDraft( saved );
			store.toast( __( 'Settings saved.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setGlobalBusy( false );
		}
	};

	if ( ! all || ! active ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	const modules = Object.keys( all );
	const humanize = settingLabel;

	// Cross-module setting finder: match the query against module id/label, the setting key,
	// its humanized label, and its help text so any setting in the plugin is locatable.
	const q = query.trim().toLowerCase();
	const results = q ? modules.flatMap( ( mod ) =>
		Object.keys( all[ mod ] ).filter( ( key ) => {
			if ( ! isListed( mod, key ) ) {
				return false;
			}
			let help = '';
			try { help = JSON.stringify( settingHelp( mod, key ) || '' ); } catch ( e ) { help = ''; }
			return `${ mod } ${ MODULE_LABELS[ mod ] || '' } ${ key } ${ humanize( key ) } ${ help }`.toLowerCase().includes( q );
		} ).map( ( key ) => ( { mod, key } ) )
	) : [];

	const jumpTo = ( mod, key ) => {
		selectModule( mod );
		setHighlight( key );
		setQuery( '' );
	};

	// A module is "dirty" when its draft has diverged from the last-saved snapshot in `all`
	// — drives both the small indicator on the collapsed section header and the floating
	// save bar below, so "you changed something, go save it" is visible without having to
	// scroll all the way to the bottom of a (possibly long) expanded section to find the
	// button that was already there.
	const isDirty = ( mod ) => !! drafts[ mod ] && !! all[ mod ] && JSON.stringify( drafts[ mod ] ) !== JSON.stringify( all[ mod ] );
	const dirtyModules = modules.filter( isDirty );

	return h(
		'div',
		{ className: 'ts-settings' },
		h( 'div', { className: 'ts-settings__search', style: { position: 'relative', marginBottom: '12px' } },
			h( 'span', { style: { position: 'absolute', left: '10px', top: '50%', transform: 'translateY(-50%)', opacity: '0.6' } }, '🔍' ),
			h( 'input', {
				id: 'ts-settings-search',
				name: 'settings_search',
				type: 'search',
				value: query,
				placeholder: __( 'Search all settings…', 'loyal-security' ),
				onChange: ( e ) => setQuery( e.target.value ),
				style: { width: '100%', padding: '8px 10px 8px 32px', boxSizing: 'border-box' },
			} ),
			q && h( 'div', {
				className: 'ts-settings__results',
				style: { position: 'absolute', zIndex: '10', left: '0', right: '0', background: '#fff', border: '1px solid #dcdcde', borderRadius: '4px', marginTop: '2px', maxHeight: '320px', overflow: 'auto', boxShadow: '0 6px 24px rgba(0,0,0,0.12)' },
			},
				results.length
					? results.slice( 0, 50 ).map( ( r ) => h( 'button', {
							key: r.mod + '.' + r.key,
							type: 'button',
							onClick: () => jumpTo( r.mod, r.key ),
							style: { display: 'flex', width: '100%', justifyContent: 'space-between', gap: '12px', padding: '8px 12px', border: '0', borderBottom: '1px solid #f0f0f1', background: 'transparent', cursor: 'pointer', textAlign: 'left' },
						},
							h( 'span', null, humanize( r.key ) ),
							h( 'span', { style: { opacity: '0.6', fontSize: '12px' } }, MODULE_LABELS[ r.mod ] || r.mod )
						) )
					: h( 'div', { style: { padding: '10px 12px', opacity: '0.7' } }, __( 'No matching settings.', 'loyal-security' ) )
			)
		),
		// One collapsible <details> per module. The module's `enabled` toggle lives in the
		// summary so on/off state is visible at a glance without expanding the section.
		h( ScrollPanel, { maxHeight: 'none', className: 'ts-scroll-panel--flush' },
		h( 'div', { className: 'ts-settings-groups' },
			modules.map( ( mod ) => {
				const draft = drafts[ mod ] || {};
				const hasEnabled = typeof draft.enabled === 'boolean';
				return h( 'details', {
					key: mod,
					className: 'ts-settings-group',
					open: !! open[ mod ],
				},
					h( 'summary', {
						className: 'ts-settings-group__summary',
						onClick: ( e ) => {
							e.preventDefault();
							setOpen( ( o ) => ( { ...o, [ mod ]: ! o[ mod ] } ) );
							setActive( mod );
						},
					},
						h( 'span', { className: 'ts-settings-group__title' }, MODULE_LABELS[ mod ] || mod ),
						isDirty( mod ) && h( Badge, { tone: 'warning' }, __( 'Unsaved', 'loyal-security' ) ),
						hasEnabled && h( 'span', {
							className: 'ts-settings-group__toggle',
							// Stop the click from toggling the <details> open/closed state.
							onClick: ( e ) => e.stopPropagation(),
						},
							h( Toggle, {
								id: mod + '.enabled',
								checked: !! draft.enabled,
								disabled: busy === mod,
								label: draft.enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ),
								onChange: ( v ) => toggleEnabled( mod, v ),
							} )
						)
					),
					h( 'div', { className: 'ts-settings-group__body' },
						'notifications' === mod && h( 'p', { className: 'ts-hint' },
							interpolate(
								/* translators: <a> is a link to the Notifications screen. */
								__( 'Recipients, muted alerts and your own rules are set on the <a>Notifications screen</a>.', 'loyal-security' ),
								{ a: h( 'a', { href: '#/notifications' } ) }
							)
						),
						Object.keys( draft )
							// `enabled` is surfaced in the summary toggle; don't repeat it in the body.
							// HIDDEN fields are internal bookkeeping, not operator-editable.
							.filter( ( key ) => key !== 'enabled' && isListed( mod, key ) )
							.map( ( key ) => renderField( mod, key, draft[ key ] ) ),
						active === mod && h( 'div', { className: 'ts-actions-row', style: { marginTop: '12px' } },
							h( Button, { variant: 'primary', disabled: busy === mod, onClick: () => save( mod ) }, busy === mod ? __( 'Saving…', 'loyal-security' ) : __( 'Save changes', 'loyal-security' ) )
						)
					)
				);
			} )
		),
		),

		// Floating save bar: stays pinned to the bottom of the viewport whenever any module
		// has unsaved changes, so the Save button is reachable without hunting for it inside
		// a possibly-long expanded section — the problem with the in-section button alone.
		dirtyModules.length > 0 && h( 'div', { className: 'ts-settings-savebar' },
			dirtyModules.map( ( mod ) => h( 'div', { key: mod, className: 'ts-settings-savebar__row' },
				h( 'span', { className: 'ts-settings-savebar__label' },
					interpolate(
						/* translators: <module /> is the name of a settings section, e.g. Firewall. */
						__( 'Unsaved changes in <module />', 'loyal-security' ),
						{ module: h( 'strong', null, MODULE_LABELS[ mod ] || mod ) }
					)
				),
				h( Button, { variant: 'primary', disabled: busy === mod, onClick: () => save( mod ) }, busy === mod ? __( 'Saving…', 'loyal-security' ) : __( 'Save changes', 'loyal-security' ) )
			) )
		),

		h(
			Card,
			{
				title: __( 'Danger Zone', 'loyal-security' ),
				className: 'ts-card--danger',
				actions: h( Button, { variant: 'primary', disabled: globalBusy, onClick: saveGlobal }, globalBusy ? __( 'Saving…', 'loyal-security' ) : __( 'Save changes', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-hint', style: { color: 'var(--ts-bad-text)' } },
				__( 'These actions affect plugin data globally and may be irreversible.', 'loyal-security' )
			),
			h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' },
						h( 'strong', null, __( 'Delete All Data On Uninstall', 'loyal-security' ) )
					)
				),
				h( 'div', { className: 'ts-row__control' },
					h( Toggle, {
						checked: !! globalDraft.delete_on_uninstall,
						onChange: ( v ) => setGlobalDraft( { ...globalDraft, delete_on_uninstall: v } ),
					} )
				)
			),
			!! globalDraft.delete_on_uninstall && h( 'p', {
				className: 'ts-hint',
				style: { color: 'var(--ts-bad-text)', marginTop: '8px' },
			},
				__( '⚠ When the plugin is deleted, all settings, firewall rules, security logs, scan history, and backups will be permanently erased.', 'loyal-security' )
			)
		)
	);

	function renderField( mod, key, value ) {
		const id = mod + '.' + key;
		const label = settingLabel( key );
		const draft = drafts[ mod ] || {};
		const update = ( v ) => setDraft( mod, { ...draft, [ key ]: v } );

		let control;
		const isSwitch = ! READONLY.includes( key ) && typeof value === 'boolean';
		if ( READONLY.includes( key ) ) {
			control = h( 'span', { style: { padding: '4px 8px', background: '#f6f7f7', borderRadius: '4px' } }, 'channel' === key ? ( 'pro' === value ? __( 'Pro', 'loyal-security' ) : __( 'Free', 'loyal-security' ) ) : String( value ?? '' ) );
		} else if ( typeof value === 'boolean' ) {
			control = h( Toggle, { id, name: id, checked: value, labelledBy: id + '-name', onChange: ( v ) => update( v ) } );
		} else if ( ENUMS[ id ] ) {
			control = h( 'select', { id, name: id, value, onChange: ( e ) => update( e.target.value ) },
				ENUMS[ id ].map( ( opt ) => h( 'option', { key: opt, value: opt }, ENUM_LABELS[ id + ':' + opt ] || ENUM_LABELS[ opt ] || opt ) )
			);
		} else if ( typeof value === 'number' ) {
			control = h( 'input', { id, name: id, type: 'number', value, onChange: ( e ) => update( Number( e.target.value ) ) } );
		} else if ( Array.isArray( value ) ) {
			control = h( ListField, { value, onCommit: update, id } );
			// The addresses allowed automatically at login are not part of this list (KAN-160): shown below it, read only, with a Remove.
			if ( 'firewall.ip_whitelist' === id ) {
				control = h( 'div', null, control, h( AutoWhitelistSettings, { store } ) );
			}
			// A domain that real visitors keep arriving under, offered as an alias; the list below follows when it is added.
			if ( 'hardening.domain_aliases' === id ) {
				control = h( 'div', null, h( DomainAliasSuggestion, {
					store,
					onAdded: ( saved ) => {
						const list = saved && Array.isArray( saved.domain_aliases ) ? saved.domain_aliases : null;
						if ( ! list ) return;
						setAll( ( a ) => ( { ...a, hardening: { ...a.hardening, domain_aliases: list } } ) );
						setDrafts( ( d ) => ( { ...d, hardening: { ...d.hardening, domain_aliases: mergeAliases( d.hardening && d.hardening.domain_aliases, list ) } } ) );
					},
				} ), control );
			}
		} else {
			control = h( 'input', {
				id, name: id,
				type: SECRETS.includes( key ) ? 'password' : 'text',
				value: value == null ? '' : value,
				onChange: ( e ) => update( e.target.value ),
			} );
		}

		const isHit = key === highlight;
		return h( 'div', {
			key,
			className: 'ts-row' + ( isHit ? ' is-highlight' : '' ),
			style: isHit ? { outline: '2px solid #2271b1', outlineOffset: '2px', borderRadius: '4px' } : null,
		},
			h( 'div', { className: 'ts-row__label' },
				// A switch is named by its row title but never toggled by a click on it (see RowName).
				h( RowName, { id, toggle: isSwitch, title: label }, h( InfoTip, { help: settingHelp( mod, key ), label } ) ),
				advanced && h( 'span', null, id )
			),
			h( 'div', { className: 'ts-row__control' }, control )
		);
	}
}

/**
 * Multi-line list editor for array-valued settings (IP allowlists, path lists, …). The raw
 * textarea text is kept in local state and only parsed into an array on blur — parsing on every
 * keystroke (split+filter(Boolean)) stripped the newline the instant it was typed, making it
 * impossible to add a second line by typing. Re-syncs when the committed value changes elsewhere
 * (e.g. a reset), but not while focused, so typing is never interrupted.
 */
function ListField( { value, onCommit, id } ) {
	const [ text, setText ] = useState( ( value || [] ).join( '\n' ) );
	const [ focused, setFocused ] = useState( false );

	useEffect( () => {
		if ( ! focused ) {
			setText( ( value || [] ).join( '\n' ) );
		}
	}, [ value, focused ] );

	const commit = () => {
		setFocused( false );
		onCommit( text.split( /\n+/ ).map( ( s ) => s.trim() ).filter( Boolean ) );
	};

	return h( 'textarea', {
		id, name: id,
		rows: 3,
		value: text,
		placeholder: __( 'One per line', 'loyal-security' ),
		onFocus: () => setFocused( true ),
		onChange: ( e ) => setText( e.target.value ),
		onBlur: commit,
	} );
}
