/**
 * Notifications, What to send tab: three presets, the tree of category, group and alert with a level on every line, the
 * two older filters (least serious severity, category boxes) and the mute list.
 *
 * Data: GET /notifications/levels. Nothing is sent until "Save choices"; what was changed and not saved is kept by the
 * shell (`draft`), so it outlives a change of tab. A save holds only what differs from what is stored, and asks first
 * when a safety alert would stop being emailed.
 */
import { h, useState, useEffect, useRef, Fragment, cx } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, EmptyState, Spinner, LoadError, confirmAction } from './ui.js';
import { eventTypeMeta } from '../events.js';
import { __, _n, sprintf } from '../i18n.js';

const LEVELS = [
	[ 'urgent',    __( 'Urgent', 'loyal-security' ) ],
	[ 'summary',   __( 'Summary', 'loyal-security' ) ],
	[ 'dashboard', __( 'Dashboard only', 'loyal-security' ) ],
];
const levelName = ( level ) => ( LEVELS.find( ( [ id ] ) => id === level ) || [ '', '' ] )[ 1 ];

/** A preset is a severity with nothing set in the tree and no category box ticked. */
const PRESETS = [
	[ 'quiet', __( 'Quiet', 'loyal-security' ), __( 'Only the most important safety alerts and critical problems. No summary of warnings.', 'loyal-security' ), 40 ],
	[ 'balanced', __( 'Balanced', 'loyal-security' ), __( 'Recommended. Urgent alerts at once, the rest that is worth knowing in your summary.', 'loyal-security' ), 30 ],
	[ 'everything', __( 'Everything', 'loyal-security' ), __( 'Also lists the small things, such as successful sign-ins, in your summary.', 'loyal-security' ), 10 ],
];

/** The older category boxes (Registry::CHECKBOXES). */
const CATEGORIES = [
	[ 'waf',           __( 'Firewall / WAF', 'loyal-security' ) ],
	[ 'auth',          __( 'Authentication', 'loyal-security' ) ],
	[ 'scan',          __( 'Scanner', 'loyal-security' ) ],
	[ 'integrity',     __( 'Integrity (FIM)', 'loyal-security' ) ],
	[ 'incident',      __( 'Incident response', 'loyal-security' ) ],
	[ 'hardening',     __( 'Hardening', 'loyal-security' ) ],
	[ 'settings',      __( 'Settings changes', 'loyal-security' ) ],
	[ 'wp',            __( 'WordPress lifecycle', 'loyal-security' ) ],
];

const SEVERITY_OPTIONS = [
	[ 10, __( 'Everything, including information', 'loyal-security' ) ],
	[ 20, __( 'Notices and more serious', 'loyal-security' ) ],
	[ 30, __( 'Warnings and more serious', 'loyal-security' ) ],
	[ 40, __( 'Critical only', 'loyal-security' ) ],
];
const CRITICAL = 40;

/**
 * Alerts the server counts as safety alerts without the registry's `safety` flag (Registry::is_safety): an older filter
 * (an unticked box, "Critical only") can switch these off, the flagged ones it cannot.
 */
const NOT_FLAGGED = new Set( [ 'wp.app_password.created', 'auth.2fa.failed', 'wp.user.role', 'wp.plugin.deactivated' ] );

/** Names listed in a confirmation before "and N more". */
const NAMED = 6;

/* ---------------------------------------------------------------- what would be sent */

const catKey = ( category ) => 'cat:' + category.id;
const groupKey = ( category, group ) => 'grp:' + category.id + '/' + group.id;
const typeKey = ( type ) => 'type:' + type.id;
const lineId = ( key ) => 'ts-ws-' + key.replace( /[^a-zA-Z0-9_-]/g, '-' );

/** What is stored, out of the server's answer. An empty map arrives as a list from PHP. */
const storedOf = ( data ) => ( {
	levels: data.levels && ! Array.isArray( data.levels ) ? data.levels : {},
	min: Number( data.min_severity ) || 30,
	cats: Array.isArray( data.email_categories ) ? data.email_categories : [],
} );
const sorted = ( list ) => [ ...list ].sort();
const signature = ( state ) => JSON.stringify( [ sorted( Object.keys( state.levels ) ).map( ( k ) => [ k, state.levels[ k ] ] ), state.min, sorted( state.cats ) ] );

/** Center::unticked(). */
function unticked( type, cats ) {
	if ( ! cats.length || ( type.safety && ! NOT_FLAGGED.has( type.id ) ) ) {
		return false;
	}
	const starts = ( list ) => list.some( ( cat ) => 0 === type.id.indexOf( cat ) );
	return ! starts( cats ) && starts( CATEGORIES.map( ( [ id ] ) => id ) );
}

/**
 * The level an alert has with nothing chosen anywhere. The server's `default` says it; without it, it is read from what
 * the server worked out, and null when that does not tell.
 */
function defaultOf( { type, group, category }, stored ) {
	if ( type.default ) {
		return type.default;
	}
	if ( 'default' === type.source ) {
		return type.level;
	}
	if ( type.muted || unticked( type, stored.cats ) ) {
		return null;
	}
	const one = ( level ) => ( level && 'mixed' !== level ? level : null );
	if ( ! stored.levels[ groupKey( category, group ) ] && ! stored.levels[ catKey( category ) ] && one( type.inherited ) ) {
		return type.inherited;
	}
	return one( category.inherited );
}

/** Registry::delivery(), for choices that are not saved yet. `ignore` = keys to treat as not set. */
function resolve( entry, state, stored, ignore = [] ) {
	const { type, group, category } = entry;
	const set = ( key ) => ( ignore.includes( key ) ? null : state.levels[ key ] );
	if ( set( typeKey( type ) ) ) {
		return { level: set( typeKey( type ) ), source: 'type' };
	}
	if ( type.muted ) {
		return { level: 'dashboard', source: 'muted' };
	}
	if ( set( groupKey( category, group ) ) ) {
		return { level: set( groupKey( category, group ) ), source: 'group' };
	}
	if ( set( catKey( category ) ) ) {
		return { level: set( catKey( category ) ), source: 'category' };
	}
	if ( unticked( type, state.cats ) ) {
		return { level: 'dashboard', source: 'unticked' };
	}
	return { level: defaultOf( entry, stored ), source: 'default' };
}

/** Whether a safety alert is emailed. None of them is "Dashboard only" by default. */
function emailed( entry, state, stored ) {
	const found = resolve( entry, state, stored );
	if ( 'default' === found.source ) {
		return ! ( state.min >= CRITICAL && NOT_FLAGGED.has( entry.type.id ) );
	}
	return 'dashboard' !== found.level;
}

/** The first choice of a line: what it gets when nothing is chosen on it. */
function inheritedText( entries, state, stored, ignore ) {
	const found = entries.map( ( entry ) => resolve( entry, state, stored, ignore ) );
	const levels = [ ...new Set( found.map( ( f ) => f.level ) ) ];
	const sources = [ ...new Set( found.map( ( f ) => f.source ) ) ];
	const level = levels.length > 1 ? __( 'differs by alert', 'loyal-security' ) : levelName( levels[ 0 ] );
	if ( 1 === sources.length && 'muted' === sources[ 0 ] ) {
		return sprintf( /* translators: %s: Dashboard only. */ __( 'Muted: %s', 'loyal-security' ), level );
	}
	if ( 1 === sources.length && 'group' === sources[ 0 ] ) {
		return sprintf( /* translators: %s: Urgent, Summary or Dashboard only. */ __( 'As its group: %s', 'loyal-security' ), level );
	}
	if ( sources.includes( 'category' ) && ignore.every( ( key ) => 0 !== key.indexOf( 'cat:' ) ) ) {
		return sprintf( /* translators: %s: Urgent, Summary, Dashboard only or "differs by alert". */ __( 'As its category: %s', 'loyal-security' ), level );
	}
	if ( 1 === sources.length && 'unticked' === sources[ 0 ] ) {
		return sprintf( /* translators: %s: Dashboard only. */ __( 'Switched off below: %s', 'loyal-security' ), level );
	}
	// An unknown level (null) is not guessed.
	return levels.includes( null ) ? __( 'Default', 'loyal-security' ) : sprintf( /* translators: %s: Urgent, Summary, Dashboard only or "differs by alert". */ __( 'Default: %s', 'loyal-security' ), level );
}

function namesOf( entries ) {
	const names = entries.slice( 0, NAMED ).map( ( e ) => e.type.label ).join( ', ' );
	const more = entries.length - NAMED;
	return more > 0
		? sprintf( /* translators: 1: names of alerts, 2: number of further alerts. */ _n( '%1$s and %2$s more', '%1$s and %2$s more', more, 'loyal-security' ), names, more )
		: names;
}

/** Asks before a save that silences safety alerts or switches to "Critical only". True when the save may go on. */
function askQuieter( silenced, critical, told ) {
	if ( ! silenced.length && ! critical ) {
		return Promise.resolve( true );
	}
	const message = [
		critical ? __( '“Critical only” stops the emails about warnings, blocked attacks included.', 'loyal-security' ) : '',
		silenced.length ? sprintf( /* translators: %s: names of alerts. */ __( 'These safety alerts will no longer be emailed: %s.', 'loyal-security' ), namesOf( silenced ) ) : '',
		silenced.length ? __( 'They are still recorded in the Audit Log, but you get no email for them unless one of your own rules asks for it.', 'loyal-security' ) : '',
	].filter( Boolean ).join( ' ' );

	return confirmAction( message, {
		title: silenced.length ? __( 'Stop emailing safety alerts?', 'loyal-security' ) : __( 'Email critical alerts only?', 'loyal-security' ),
		consequence: told ? __( 'The main recipient is told about this by email.', 'loyal-security' ) : undefined,
		confirmLabel: __( 'Save anyway', 'loyal-security' ),
	} );
}

/* ---------------------------------------------------------------- the tree */

/** A button that can be off without losing the keyboard focus. */
function SoftButton( { variant, off, onClick, children } ) {
	return h(
		'button',
		{
			type: 'button',
			className: cx( 'ts-btn', 'ts-btn--' + variant, { 'is-disabled': off } ),
			'aria-disabled': off ? 'true' : 'false',
			onClick: () => {
				if ( ! off ) {
					onClick();
				}
			},
		},
		children
	);
}

function Line( { lineKey, label, open, onToggle, own, inherited, onChoose, safety, notes, warning, children } ) {
	const id = lineId( lineKey );
	return h(
		'li',
		{ className: 'ts-ws-item' },
		h(
			'div',
			{ className: 'ts-ws-row', id: id + '-line' },
			h(
				'div',
				{ className: 'ts-ws-name' },
				onToggle
					? h( 'button', { type: 'button', className: 'ts-ws-expand', 'aria-expanded': open ? 'true' : 'false', 'aria-controls': open ? id + '-list' : undefined, onClick: onToggle }, label )
					: h( 'span', { className: 'ts-ws-label' }, label ),
				safety && h( Badge, { tone: 'info' }, __( 'Safety alert', 'loyal-security' ) )
			),
			h(
				'select',
				{
					id,
					name: id,
					className: 'ts-select ts-ws-level',
					'aria-label': sprintf( /* translators: %s: name of a category, group or alert. */ __( 'How to send: %s', 'loyal-security' ), label ),
					value: own || '',
					onChange: ( e ) => onChoose( lineKey, e.target.value ),
				},
				h( 'option', { key: '', value: '' }, inherited ),
				LEVELS.map( ( [ value, name ] ) => h( 'option', { key: value, value }, name ) )
			),
			( notes || [] ).filter( Boolean ).map( ( note ) => h( 'p', { key: note, className: 'ts-ws-note' }, note ) ),
			warning && h( 'div', { className: 'ts-notice ts-notice--warning ts-ws-warning', role: 'status' }, warning )
		),
		open && children && h( 'ul', { className: 'ts-ws-list', id: id + '-list' }, children )
	);
}

/** The categories, groups and alerts that match, or everything when nothing is searched. */
function filterTree( categories, query ) {
	if ( ! query ) {
		return categories;
	}
	const hit = ( text ) => String( text ).toLowerCase().includes( query );
	return categories.map( ( category ) => ( {
		...category,
		shown: category.groups.map( ( group ) => ( {
			...group,
			shown: hit( category.label ) || hit( group.label ) ? group.types : group.types.filter( ( t ) => hit( t.label ) || hit( t.id ) ),
		} ) ).filter( ( group ) => group.shown.length ),
	} ) ).filter( ( category ) => category.shown.length );
}

function Tree( { categories, state, stored, entriesOf, onChoose } ) {
	const [ open, setOpen ] = useState( {} );
	const [ typed, setTyped ] = useState( '' );
	const query = typed.trim().toLowerCase();
	const shown = filterTree( categories, query );
	const found = query ? shown.reduce( ( n, c ) => n + c.shown.reduce( ( m, g ) => m + g.shown.length, 0 ), 0 ) : 0;

	const toggle = ( key ) => () => setOpen( ( o ) => ( { ...o, [ key ]: ! o[ key ] } ) );
	const ownBelow = ( keys ) => {
		const count = keys.filter( ( key ) => state.levels[ key ] ).length;
		return count > 0 && sprintf( /* translators: %s: number of lines. */ _n( '%s line below has its own choice and keeps it.', '%s lines below have their own choice and keep it.', count, 'loyal-security' ), count );
	};

	const typeLine = ( entry ) => {
		const key = typeKey( entry.type );
		const now = resolve( entry, state, stored );
		const flagged = entry.type.safety && ! NOT_FLAGGED.has( entry.type.id );
		return h( Line, {
			key,
			lineKey: key,
			label: entry.type.label,
			own: state.levels[ key ],
			inherited: inheritedText( [ entry ], state, stored, [ key ] ),
			onChoose,
			safety: entry.type.safety,
			notes: [ state.min >= CRITICAL && 'default' === now.source && 'dashboard' !== now.level && ! flagged && __( 'With “Critical only”, sent only when critical.', 'loyal-security' ) ],
		} );
	};

	const groupLine = ( category, group ) => {
		const key = groupKey( category, group );
		const types = group.types.map( typeKey );
		return h( Line, {
			key,
			lineKey: key,
			label: group.label,
			open: query ? true : !! open[ key ],
			onToggle: query ? null : toggle( key ),
			own: state.levels[ key ],
			inherited: inheritedText( entriesOf( category, group ), state, stored, [ key, ...types ] ),
			onChoose,
			notes: [ ownBelow( types ) ],
			children: ( group.shown || group.types ).map( ( type ) => typeLine( { type, group, category } ) ),
		} );
	};

	const categoryLine = ( category ) => {
		const key = catKey( category );
		const below = category.groups.flatMap( ( group ) => [ groupKey( category, group ), ...group.types.map( typeKey ) ] );
		return h( Line, {
			key,
			lineKey: key,
			label: category.label,
			open: query ? true : !! open[ key ],
			onToggle: query ? null : toggle( key ),
			own: state.levels[ key ],
			inherited: inheritedText( category.groups.flatMap( ( group ) => entriesOf( category, group ) ), state, stored, [ key, ...below ] ),
			onChoose,
			notes: [ ownBelow( below ) ],
			warning: 'urgent' === state.levels[ key ] && __( 'Every alert in this category will be emailed the moment it happens. This can include every sign-in, so expect a lot of email.', 'loyal-security' ),
			children: ( category.shown || category.groups ).map( ( group ) => groupLine( category, group ) ),
		} );
	};

	return h(
		Card,
		{ title: __( 'Alert by alert', 'loyal-security' ) },
		h( 'p', { className: 'ts-notif-intro' }, __( 'Choose for a whole category, then open it where one group or one alert should differ. The closest choice wins.', 'loyal-security' ) ),
		h( 'div', { className: 'ts-ws-search' },
			h( 'label', { htmlFor: 'ts-ws-search' }, __( 'Find an alert', 'loyal-security' ) ),
			h( 'input', { id: 'ts-ws-search', name: 'ts_ws_search', type: 'search', className: 'ts-input', value: typed, onChange: ( e ) => setTyped( e.target.value ) } )
		),
		h( 'p', { className: 'ts-ws-note', role: 'status' }, query && found > 0 && sprintf( /* translators: %s: number of alerts found. */ _n( '%s alert found. A choice on its category or group also covers the alerts the search hides.', '%s alerts found. A choice on a category or group also covers the alerts the search hides.', found, 'loyal-security' ), found ) ),
		shown.length
			? h( 'ul', { className: 'ts-ws-tree' }, shown.map( categoryLine ) )
			: h( 'p', { className: 'ts-notif-intro' }, __( 'No alert matches your search.', 'loyal-security' ) )
	);
}

/* ---------------------------------------------------------------- the tab */

export function WhatToSendTab( { store, settings, muted, onUnmute, draft, setDraft, commit } ) {
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( '' );
	const [ saving, setSaving ] = useState( false );
	// The floating save bar stays where it is while the focus is still on the button just used.
	const [ held, setHeld ] = useState( false );
	const latest = useRef( 0 );
	const busy = useRef( false );

	const fetchLevels = async () => {
		const res = await api.get( '/notifications/levels' );
		// An answer without the tree must not read as "nothing to choose".
		if ( ! res || ! Array.isArray( res.categories ) ) {
			throw new Error( __( 'The alert choices could not be read.', 'loyal-security' ) );
		}
		return res;
	};

	const load = async () => {
		const mine = ++latest.current;
		setError( '' );
		try {
			const res = await fetchLevels();
			if ( mine === latest.current ) {
				setData( res );
			}
		} catch ( e ) {
			if ( mine === latest.current ) {
				setData( null );
				setError( e.message );
			}
		}
	};

	// A mute or un-mute changes what the lines get.
	useEffect( () => {
		load();
	}, [ JSON.stringify( muted ) ] );

	const mutedCard = h( MutedList, { muted, onUnmute } );

	if ( error || ! data ) {
		return h(
			Fragment,
			null,
			error ? h( LoadError, { message: error, onRetry: load } ) : h( 'div', { className: 'ts-loading' }, h( Spinner, null ) ),
			mutedCard
		);
	}

	const categories = data.categories.filter( ( c ) => ! c.hidden );
	const entriesOf = ( category, group ) => group.types.map( ( type ) => ( { type, group, category } ) );
	const entries = categories.flatMap( ( category ) => category.groups.flatMap( ( group ) => entriesOf( category, group ) ) );
	const lineKeys = new Set( categories.flatMap( ( category ) => [ catKey( category ), ...category.groups.flatMap( ( group ) => [ groupKey( category, group ), ...group.types.map( typeKey ) ] ) ] ) );

	const stored = storedOf( data );
	const state = draft || stored;
	const changed = !! draft && signature( draft ) !== signature( stored );

	const edit = ( patch ) => {
		const next = { levels: state.levels, min: state.min, cats: state.cats, ...patch };
		setDraft( signature( next ) === signature( stored ) ? null : { ...next, base: changed ? draft.base : signature( stored ) } );
	};

	const choose = ( key, level ) => {
		const levels = { ...state.levels };
		if ( level ) {
			levels[ key ] = level;
		} else {
			delete levels[ key ];
		}
		edit( { levels } );
	};

	// Lines of absent features and of add-ons that are off are not on this screen, so a preset leaves them.
	const offScreen = () => Object.fromEntries( Object.entries( state.levels ).filter( ( [ key ] ) => ! lineKeys.has( key ) ) );
	// A mute wins over a preset and a preset leaves it, so with one on this screen no preset describes what is sent.
	const hasMuted = entries.some( ( entry ) => entry.type.muted );
	const plain = ! hasMuted && ! state.cats.length && ! Object.keys( state.levels ).some( ( key ) => lineKeys.has( key ) );
	const current = PRESETS.find( ( p ) => plain && p[ 3 ] === state.min );

	const toggleCategory = ( category, on ) => edit( { cats: on ? [ ...state.cats, category ] : state.cats.filter( ( c ) => c !== category ) } );

	const save = async () => {
		if ( busy.current || ! changed ) {
			return;
		}
		busy.current = true;
		setSaving( true );
		const snapshot = draft;
		try {
			// The levels are written as one map: choices made elsewhere since must not be written over.
			if ( signature( storedOf( await fetchLevels() ) ) !== snapshot.base ) {
				store.toast( __( 'Nothing was saved: these choices were changed somewhere else since you started. Press “Discard changes” to see them, then make your change again.', 'loyal-security' ), 'error' );
				return;
			}
			const silenced = entries.filter( ( entry ) => entry.type.safety && emailed( entry, stored, stored ) && ! emailed( entry, snapshot, stored ) );
			if ( ! await askQuieter( silenced, stored.min < CRITICAL && snapshot.min >= CRITICAL, !! settings.enabled && !! settings.email_enabled ) ) {
				return;
			}
			const patch = {};
			const only = ( levels ) => signature( { levels, min: 0, cats: [] } );
			if ( only( snapshot.levels ) !== only( stored.levels ) ) {
				patch.levels = snapshot.levels;
			}
			if ( snapshot.min !== stored.min ) {
				patch.email_min_severity = snapshot.min;
			}
			if ( JSON.stringify( sorted( snapshot.cats ) ) !== JSON.stringify( sorted( stored.cats ) ) ) {
				patch.email_categories = snapshot.cats;
			}
			if ( await commit( patch, __( 'Your choices are saved.', 'loyal-security' ) ) ) {
				setHeld( true );
				await load();
				// What was chosen while the save was on its way stays.
				setDraft( ( d ) => ( d === snapshot || ! d ? null : { ...d, base: signature( snapshot ) } ) );
			}
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			busy.current = false;
			setSaving( false );
		}
	};

	const discard = () => {
		setHeld( true );
		setDraft( null );
		load();
	};

	return h(
		Fragment,
		null,

		h(
			Card,
			{ title: __( 'What to send', 'loyal-security' ) },
			! settings.enabled && h( 'div', { className: 'ts-notice ts-notice--warning' }, __( 'Notifications are off: nothing is emailed until you turn them on in the Overview tab.', 'loyal-security' ) ),
			settings.enabled && ! settings.email_enabled && h( 'div', { className: 'ts-notice ts-notice--warning' }, __( 'Email alerts are off: nothing is emailed until you turn email on in the Delivery tab.', 'loyal-security' ) ),
			h( 'p', { className: 'ts-notif-intro' }, __( 'These levels are about email. Other channels, such as webhooks, are not set here. Rules you made in My rules come first.', 'loyal-security' ) ),
			h( 'dl', { className: 'ts-ws-legend' },
				h( 'dt', null, __( 'Urgent', 'loyal-security' ) ), h( 'dd', null, __( 'Emailed at once.', 'loyal-security' ) ),
				h( 'dt', null, __( 'Summary', 'loyal-security' ) ), h( 'dd', null, __( 'Collected into your summary email.', 'loyal-security' ) ),
				h( 'dt', null, __( 'Dashboard only', 'loyal-security' ) ), h( 'dd', null, __( 'Recorded here, never emailed.', 'loyal-security' ) )
			),
			h( 'h3', { className: 'ts-ws-heading', id: 'ts-ws-presets' }, __( 'Quick choice', 'loyal-security' ) ),
			h( 'div', { className: 'ts-ws-presets', role: 'group', 'aria-labelledby': 'ts-ws-presets' },
				PRESETS.map( ( [ id, name, description, min ] ) => h(
					'button',
					{
						key: id,
						type: 'button',
						className: 'ts-ws-preset',
						'aria-label': name,
						'aria-describedby': 'ts-ws-preset-' + id,
						'aria-pressed': current && current[ 0 ] === id ? 'true' : 'false',
						onClick: () => edit( { levels: offScreen(), min, cats: [] } ),
					},
					h( 'strong', null, name ),
					h( 'span', { id: 'ts-ws-preset-' + id }, description )
				) )
			),
			h( 'p', { className: 'ts-ws-note', role: 'status' }, hasMuted
				? __( 'Muted alerts, listed at the bottom, stay muted whatever you choose here. A quick choice replaces your other choices. Nothing changes until you save.', 'loyal-security' )
				: current
					? __( 'A quick choice replaces what you set below. Nothing changes until you save.', 'loyal-security' )
					: __( 'You have your own mix. A quick choice would replace it.', 'loyal-security' ) ),
			state.min >= CRITICAL && h( 'div', { className: 'ts-notice ts-notice--warning' }, __( 'With “Critical only”, lines you have not set send no warnings. The most important safety alerts, such as a new administrator, still arrive.', 'loyal-security' ) ),
			state.min < 30 && h( 'div', { className: 'ts-notice ts-notice--info' }, __( 'Alerts that are “Dashboard only” by default are also listed in your summary when they are serious enough for your choice below.', 'loyal-security' ) )
		),

		h( Tree, { categories, state, stored, entriesOf, onChoose: choose } ),

		h(
			Card,
			{ title: __( 'More choices', 'loyal-security' ) },
			h( 'div', { className: 'ts-ws-field' },
				h( 'label', { htmlFor: 'ts-notif-email-sev' }, __( 'Least serious alert to email', 'loyal-security' ) ),
				h( 'span', { className: 'ts-ws-note' }, __( 'Applies to the lines you have not set yourself.', 'loyal-security' ) ),
				h(
					'select',
					{ id: 'ts-notif-email-sev', name: 'email_min_severity', className: 'ts-select', value: state.min, onChange: ( e ) => edit( { min: Number( e.target.value ) } ) },
					SEVERITY_OPTIONS.map( ( [ value, label ] ) => h( 'option', { key: value, value }, label ) )
				)
			),
			h( 'fieldset', { className: 'ts-ws-boxes' },
				h( 'legend', null, __( 'Older category switches', 'loyal-security' ) ),
				h( 'p', { className: 'ts-ws-note' }, __( 'Tick none to get everything. Once you tick some, alerts of the others stay in the dashboard, though the most important safety alerts are still sent. A choice you made above wins over these.', 'loyal-security' ) ),
				h( 'div', { className: 'ts-notif-cats' },
					CATEGORIES.map( ( [ category, label ] ) => h(
						'label',
						{ key: category, className: 'ts-notif-cat', htmlFor: 'ts-notif-email-cat-' + category },
						h( 'input', {
							id: 'ts-notif-email-cat-' + category,
							name: 'email_cat_' + category,
							type: 'checkbox',
							checked: state.cats.includes( category ),
							onChange: ( e ) => toggleCategory( category, e.target.checked ),
						} ),
						' ',
						label
					) )
				)
			)
		),

		h( 'div',
			{
				className: cx( 'ts-ws-savebar', { 'is-floating': changed || held } ),
				onBlur: ( e ) => {
					if ( held && ! e.currentTarget.contains( e.relatedTarget ) ) {
						setHeld( false );
					}
				},
			},
			h( SoftButton, { variant: 'primary', off: ! changed || saving, onClick: save }, saving ? __( 'Saving…', 'loyal-security' ) : __( 'Save choices', 'loyal-security' ) ),
			h( SoftButton, { variant: 'secondary', off: ! changed || saving, onClick: discard }, __( 'Discard changes', 'loyal-security' ) ),
			h( 'span', { role: 'status' }, changed && h( Badge, { tone: 'warning' }, __( 'Not saved', 'loyal-security' ) ) )
		),

		mutedCard
	);
}

function MutedList( { muted, onUnmute } ) {
	const title = __( 'Muted alert types', 'loyal-security' );

	if ( ! muted.length ) {
		return h(
			Card,
			{ title },
			h( EmptyState, {
				icon: '🔕',
				title: __( 'Nothing muted', 'loyal-security' ),
				hint: __( 'When an alert is too noisy, set it to “Dashboard only” above, or use “Mute this alert type” in the History tab. Muted alerts are still recorded in the Audit Log.', 'loyal-security' ),
			} )
		);
	}

	return h(
		Card,
		{ title },
		h( 'p', { className: 'ts-notif-intro' },
			__( 'You get no email for these alerts unless one of your own rules asks for them. They are still recorded in the Audit Log. Un-mute takes effect at once.', 'loyal-security' )
		),
		h( 'ul', { className: 'ts-muted-list' },
			muted.map( ( type ) => {
				const m = eventTypeMeta( type );
				return h( 'li', { key: type, className: 'ts-muted-item' },
					h( 'span', { className: 'ts-muted-item__icon', 'aria-hidden': 'true' }, m.icon ),
					h( 'span', { className: 'ts-muted-item__text' },
						h( 'span', { className: 'ts-muted-item__label' }, m.label )
					),
					h( Button, { variant: 'ghost', onClick: () => onUnmute( type ) }, __( 'Un-mute', 'loyal-security' ) )
				);
			} )
		)
	);
}
