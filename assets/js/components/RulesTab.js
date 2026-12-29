/**
 * "My rules": the owner's own notification rules, read from top to bottom.
 *
 * Every change is saved at once with the version the list was loaded as, so a screen that was open
 * for a while cannot overwrite what was changed elsewhere since (the server answers 409 and the list
 * is loaded again).
 */
import { h, useState, useEffect, useRef, Fragment } from '../el.js';
import { api, saveFile } from '../api.js';
import { Card, Button, Badge, Spinner, Toggle, EmptyState, Modal, LoadError, confirmAction } from './ui.js';
import { __, sprintf } from '../i18n.js';

const ACTION_OPTIONS = [
	[ 'urgent', __( 'Email it right away', 'loyal-security' ) ],
	[ 'summary', __( 'Put it in a summary', 'loyal-security' ) ],
	[ 'dashboard', __( 'Do not email it', 'loyal-security' ) ],
	[ 'none', __( 'Do not send it anywhere (no email, no other channel)', 'loyal-security' ) ],
];

const SCHEDULE_OPTIONS = [
	[ '', __( 'With the normal summary', 'loyal-security' ) ],
	[ 'hourly', __( 'Every hour', 'loyal-security' ) ],
	[ '6hours', __( 'Every 6 hours', 'loyal-security' ) ],
	[ 'daily', __( 'Once a day', 'loyal-security' ) ],
	[ 'weekly', __( 'Once a week', 'loyal-security' ) ],
];

const GROUP_OPTIONS = [
	[ 'auto', __( 'As usual', 'loyal-security' ) ],
	[ 'ip', __( 'One email for each IP address', 'loyal-security' ) ],
	[ 'user', __( 'One email for each account', 'loyal-security' ) ],
	[ 'rule', __( 'One email for the whole rule', 'loyal-security' ) ],
];

const DAYS = [
	__( 'Mon', 'loyal-security' ),
	__( 'Tue', 'loyal-security' ),
	__( 'Wed', 'loyal-security' ),
	__( 'Thu', 'loyal-security' ),
	__( 'Fri', 'loyal-security' ),
	__( 'Sat', 'loyal-security' ),
	__( 'Sun', 'loyal-security' ),
];

const EXPORT_FORMAT = 'loyal-security-notification-rules';

/** An empty rule as the form holds it: lists that are typed are kept as text. */
function blank() {
	return {
		id: '',
		name: '',
		on: true,
		when: [],
		if: { severity: 0, count: null, address: null, country: null, account: null, match: null, blocked: '', time: null },
		then: { level: 'urgent', to: [ 'main' ], also: false, schedule: null, group: 'auto', max_per_day: 0, subject: '', note: '' },
	};
}

/** A stored rule in the form's shape. */
function toDraft( rule ) {
	const base = blank();
	const cond = rule.if || {};
	const text = ( c, sep ) => c && { op: c.op, text: ( c.list || [] ).join( sep ) };
	return {
		id: rule.id || '',
		name: rule.name || '',
		on: false !== rule.on,
		when: [ ...( rule.when || [] ) ],
		if: {
			severity: cond.severity || 0,
			count: cond.count ? { ...cond.count } : null,
			address: text( cond.address, '\n' ) || null,
			country: text( cond.country, ', ' ) || null,
			account: cond.account ? { op: cond.account.op, text: ( cond.account.users || [] ).join( ', ' ), roles: [ ...( cond.account.roles || [] ) ] } : null,
			match: text( cond.match, '\n' ) || null,
			blocked: cond.blocked || '',
			time: cond.time ? { ...cond.time, days: [ ...( cond.time.days || [] ) ] } : null,
		},
		then: { ...base.then, ...( rule.then || {} ), to: [ ...( ( rule.then && rule.then.to ) || [] ) ] },
	};
}

const split = ( text, pattern ) => String( text || '' ).split( pattern ).map( ( s ) => s.trim() ).filter( Boolean );

/** The form's rule as the server takes it. A condition that was ticked and left empty is sent, so the server says so. */
function toRule( draft ) {
	const c = draft.if;
	const list = ( cond, pattern ) => cond && { op: cond.op, list: split( cond.text, pattern ) };
	const sends = 'urgent' === draft.then.level || 'summary' === draft.then.level;
	return {
		id: draft.id,
		name: draft.name,
		on: draft.on,
		when: draft.when,
		if: {
			severity: c.severity,
			count: c.count,
			address: list( c.address, /[\s,]+/ ),
			country: list( c.country, /[\s,]+/ ),
			account: c.account && { op: c.account.op, users: split( c.account.text, /[,\n]+/ ), roles: c.account.roles },
			match: list( c.match, /\n+/ ),
			blocked: c.blocked,
			time: c.time,
		},
		then: { ...draft.then, also: sends && !! draft.then.also },
	};
}

/**
 * The four examples to start from. Only those this site can use are offered. Each is an extra message ("also"), so
 * starting from one never takes anything away from what is sent now. The count of failed sign-ins stays below the
 * lockout, or it could never be reached; the country is the reader's own when the site can tell it.
 */
function templates( data ) {
	const has = ( id ) => data.tree.some( ( c ) => c.id === id );
	const make = ( name, when, cond, then ) => ( { ...blank(), name, when, if: { ...blank().if, ...cond }, then: { ...blank().then, also: true, ...then } } );
	const times = Math.max( 1, Math.min( 3, ( data.lockout || 5 ) - 2 ) );
	const out = [
		make(
			__( 'Several failed sign-ins on an administrator account', 'loyal-security' ),
			[ 'type:auth.login.failed' ],
			{ count: { n: times, minutes: 10, per: 'user' }, account: { op: 'is', text: '', roles: [ 'administrator' ] } },
			{}
		),
		make(
			__( 'A plugin change outside office hours', 'loyal-security' ),
			[ 'grp:changes/plugins' ],
			{ time: { op: 'out', days: [ 1, 2, 3, 4, 5, 6, 7 ], from: '09:00', to: '18:00' } },
			{}
		),
		make(
			__( 'An administrator signing in from another country', 'loyal-security' ),
			[ 'type:auth.login.success' ],
			{ country: { op: 'not', text: data.country || '' }, account: { op: 'is', text: '', roles: [ 'administrator' ] } },
			{}
		),
	];
	if ( has( 'shop' ) ) {
		out.push( make(
			__( 'Everything about the shop, once a day', 'loyal-security' ),
			[ 'cat:shop' ],
			{},
			{ level: 'summary', to: [], schedule: { every: 'daily', time: '08:00', day: 1 } }
		) );
	}
	return out;
}

/** Names of what a rule is about. */
function selectorNames( tree ) {
	const names = {};
	tree.forEach( ( category ) => {
		names[ 'cat:' + category.id ] = category.label;
		category.groups.forEach( ( group ) => {
			names[ 'grp:' + category.id + '/' + group.id ] = category.label + ': ' + group.label;
			group.types.forEach( ( type ) => {
				names[ 'type:' + type.id ] = type.label;
			} );
		} );
	} );
	return names;
}

/** Whether what a rule is about holds an alert that passes `test`. */
function touches( tree, when, test ) {
	return tree.some( ( category ) => category.groups.some( ( group ) => group.types.some( ( type ) => test( type ) && (
		when.includes( 'cat:' + category.id ) || when.includes( 'grp:' + category.id + '/' + group.id ) || when.includes( 'type:' + type.id )
	) ) ) );
}

/** An urgent safety alert: a rule can only add people to it. */
const isSafety = ( type ) => type.protected;
/** Emailed right away today, and a rule may change that. */
const isUrgentOnly = ( type ) => type.urgent && ! type.protected;

/** The conditions and the action of a stored rule, in words. */
function describe( rule, data ) {
	const c = rule.if || {};
	const parts = [];
	const not = ( cond ) => ( 'not' === cond.op ? __( 'is not', 'loyal-security' ) : __( 'is', 'loyal-security' ) );
	if ( c.severity >= 40 ) parts.push( __( 'critical only', 'loyal-security' ) );
	else if ( c.severity >= 30 ) parts.push( __( 'warnings and above', 'loyal-security' ) );
	else if ( c.severity >= 20 ) parts.push( __( 'notices and above', 'loyal-security' ) );
	if ( c.count ) {
		parts.push( sprintf( /* translators: 1: number of times, 2: minutes. */ __( 'more than %1$d times in %2$d minutes', 'loyal-security' ), c.count.n, c.count.minutes ) );
	}
	if ( c.address ) parts.push( sprintf( /* translators: 1: "is" or "is not", 2: IP addresses. */ __( 'the IP address %1$s %2$s', 'loyal-security' ), not( c.address ), c.address.list.join( ', ' ) ) );
	if ( c.country ) parts.push( sprintf( /* translators: 1: "is" or "is not", 2: country codes. */ __( 'the country %1$s %2$s', 'loyal-security' ), not( c.country ), c.country.list.join( ', ' ) ) );
	if ( c.account ) {
		const roles = ( c.account.roles || [] ).map( ( id ) => ( data.roles.find( ( r ) => r.id === id ) || { label: id } ).label );
		parts.push( sprintf( /* translators: 1: "is" or "is not", 2: user names and roles. */ __( 'the account %1$s %2$s', 'loyal-security' ), not( c.account ), [ ...( c.account.users || [] ), ...roles ].join( ', ' ) ) );
	}
	if ( c.match ) parts.push( sprintf( /* translators: 1: "is" or "is not", 2: file, plugin or theme names. */ __( 'the file, plugin or theme %1$s %2$s', 'loyal-security' ), not( c.match ), c.match.list.join( ', ' ) ) );
	if ( 'yes' === c.blocked ) parts.push( __( 'it was stopped', 'loyal-security' ) );
	if ( 'no' === c.blocked ) parts.push( __( 'it was not stopped', 'loyal-security' ) );
	if ( c.time ) {
		const days = c.time.days.length === 7 ? __( 'every day', 'loyal-security' ) : c.time.days.map( ( d ) => DAYS[ d - 1 ] ).join( ', ' );
		const range = days + ' ' + c.time.from + ' - ' + c.time.to;
		parts.push( 'out' === c.time.op
			? sprintf( /* translators: %s: days and hours. */ __( 'outside %s', 'loyal-security' ), range )
			: sprintf( /* translators: %s: days and hours. */ __( 'during %s', 'loyal-security' ), range ) );
	}

	const then = rule.then || {};
	let action = ( ACTION_OPTIONS.find( ( o ) => o[ 0 ] === then.level ) || [ '', then.level ] )[ 1 ];
	if ( 'summary' === then.level && then.schedule ) {
		action += ' (' + ( SCHEDULE_OPTIONS.find( ( o ) => o[ 0 ] === then.schedule.every ) || [ '', '' ] )[ 1 ] + ')';
	}
	if ( 'urgent' === then.level || 'summary' === then.level ) {
		const people = ( then.to || [] ).map( ( id ) => ( data.recipients.find( ( r ) => r.id === id ) || {} ).email ).filter( Boolean );
		action += ': ' + ( people.length ? people.join( ', ' ) : __( 'whoever gets it now', 'loyal-security' ) );
		if ( then.also ) action += ' ' + __( '(extra, then carry on)', 'loyal-security' );
	}
	return { parts, action };
}

export function RulesTab( { store } ) {
	const [ data, setData ] = useState( null );
	const [ error, setError ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ editing, setEditing ] = useState( null ); // { draft, original, index } while the editor is open.
	const fileRef = useRef( null );

	const load = async () => {
		try {
			const res = await api.get( '/notifications/rules' );
			setData( res );
			setError( '' );
			return res;
		} catch ( e ) {
			setError( e.message );
			return null;
		}
	};

	useEffect( () => {
		load();
	}, [] );

	if ( ! data ) {
		return error
			? h( LoadError, { message: error, onRetry: load } )
			: h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	const rules = data.rules;

	/** Save a whole list made from the loaded version. Returns whether it was stored. */
	const save = async ( list, message ) => {
		setBusy( true );
		try {
			const res = await api.post( '/notifications/rules', { rev: data.rev, rules: list } );
			setData( ( d ) => ( { ...d, rev: res.rev, rules: res.rules } ) );
			store.toast( message || __( 'Rules saved.', 'loyal-security' ), 'success' );
			if ( res.told && res.told.length ) {
				store.toast( sprintf( /* translators: %s: email addresses. */ __( 'Told by email that they now get less: %s', 'loyal-security' ), res.told.join( ', ' ) ), 'success' );
			}
			return true;
		} catch ( e ) {
			if ( 409 === e.status ) {
				await load();
				store.toast( __( 'The rules were changed elsewhere, so nothing was saved. The list is up to date now: make your change again.', 'loyal-security' ), 'error' );
			} else {
				store.toast( e.message, 'error' );
			}
			return false;
		} finally {
			setBusy( false );
		}
	};

	// `stored` is the rule as it was saved when the editor was opened on it.
	const open = ( draft, index ) => setEditing( { draft, original: JSON.stringify( draft ), index, stored: draft.id ? JSON.stringify( rules[ index ] ) : '' } );
	// Changed or gone since then: somebody else saved it, and saving this draft would undo that.
	const stale = !! ( editing && editing.stored && JSON.stringify( rules.find( ( r ) => r.id === editing.draft.id ) ) !== editing.stored );

	const move = ( index, by ) => {
		const list = [ ...rules ];
		const [ rule ] = list.splice( index, 1 );
		list.splice( index + by, 0, rule );
		save( list );
	};

	const copy = ( index ) => {
		const rule = rules[ index ];
		const list = [ ...rules ];
		list.splice( index + 1, 0, { ...rule, id: '', on: false, name: sprintf( /* translators: %s: rule name. */ __( 'Copy of %s', 'loyal-security' ), rule.name ) } );
		save( list, __( 'Copied. The copy is switched off.', 'loyal-security' ) );
	};

	const remove = async ( index ) => {
		const yes = await confirmAction(
			sprintf( /* translators: %s: rule name. */ __( 'Delete the rule "%s"?', 'loyal-security' ), rules[ index ].name ),
			{ confirmLabel: __( 'Delete', 'loyal-security' ) }
		);
		if ( yes ) {
			save( rules.filter( ( r, i ) => i !== index ), __( 'Rule deleted.', 'loyal-security' ) );
		}
	};

	const exportRules = () => {
		const email = ( id ) => ( 'main' === id ? 'main' : ( data.recipients.find( ( r ) => r.id === id ) || {} ).email );
		const out = rules.map( ( rule ) => ( { ...rule, then: { ...rule.then, to: rule.then.to.map( email ).filter( Boolean ) } } ) );
		saveFile( 'notification-rules.json', JSON.stringify( { format: EXPORT_FORMAT, rules: out }, null, 2 ), 'application/json' );
	};

	const importRules = async ( file ) => {
		if ( ! file ) return;
		let parsed = null;
		try {
			parsed = file.size <= 200000 ? JSON.parse( await file.text() ) : null;
		} catch ( e ) {
			parsed = null;
		}
		if ( ! parsed || EXPORT_FORMAT !== parsed.format || ! Array.isArray( parsed.rules ) ) {
			store.toast( __( 'This is not a rules file from this plugin.', 'loyal-security' ), 'error' );
			return;
		}
		const readable = ( rule ) => rule && 'object' === typeof rule && ( ! rule.then || ! rule.then.to || Array.isArray( rule.then.to ) );
		if ( ! parsed.rules.every( readable ) ) {
			store.toast( __( 'This rules file is damaged, so nothing was imported.', 'loyal-security' ), 'error' );
			return;
		}
		if ( rules.length + parsed.rules.length > data.max ) {
			store.toast( sprintf( /* translators: %d: the most rules. */ __( 'At most %d rules can be set. Delete some first.', 'loyal-security' ), data.max ), 'error' );
			return;
		}
		const unknown = [];
		const id = ( value ) => {
			if ( 'main' === value ) return 'main';
			const found = data.recipients.find( ( r ) => r.email.toLowerCase() === String( value ).toLowerCase() );
			if ( ! found ) unknown.push( String( value ) );
			return found ? found.id : '';
		};
		// Added switched off, below the existing ones: nothing changes until they have been looked at.
		const added = parsed.rules.map( ( rule ) => ( {
			...( rule || {} ),
			id: '',
			on: false,
			then: { ...( ( rule && rule.then ) || {} ), to: ( ( rule && rule.then && rule.then.to ) || [] ).map( id ).filter( Boolean ) },
		} ) );
		const stored = await save( [ ...rules, ...added ], __( 'Imported, switched off. Check each rule, then switch it on.', 'loyal-security' ) );
		if ( stored && unknown.length ) {
			store.toast( sprintf( /* translators: %s: email addresses. */ __( 'Left out, not recipients here: %s', 'loyal-security' ), Array.from( new Set( unknown ) ).join( ', ' ) ), 'error' );
		}
	};

	const names = selectorNames( data.tree );
	const full = rules.length >= data.max;

	return h(
		Fragment,
		null,
		h(
			Card,
			{
				title: __( 'My notification rules', 'loyal-security' ),
				actions: h( Button, { variant: 'primary', disabled: full || busy, onClick: () => open( blank(), rules.length ) }, __( 'New rule', 'loyal-security' ) ),
			},
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Say what you want to hear about, how, and who gets it. Rules are read from top to bottom and the first one that matches decides. What no rule matches is sent as set on the What to send and Delivery tabs.', 'loyal-security' )
			),
			h( 'p', { className: 'ts-notif-intro' },
				__( 'A rule cannot hold back an urgent safety alert: it can only add people to it. Quiet hours apply to rule emails too. Their hourly limit is counted apart, so they never hold back a safety alert.', 'loyal-security' )
			),

			! rules.length && h( EmptyState, {
				icon: '📐',
				title: __( 'No rules yet', 'loyal-security' ),
				hint: __( 'Everything is sent as set on the What to send and Delivery tabs. Start from an example below, or make your own.', 'loyal-security' ),
			} ),

			h( 'ol', { className: 'ts-rules' }, rules.map( ( rule, i ) => {
				const d = describe( rule, data );
				return h( 'li', { key: rule.id, className: 'ts-rule' + ( rule.on ? '' : ' ts-rule--off' ) },
					h( 'div', { className: 'ts-rule__head' },
						h( 'span', { className: 'ts-rule__name' }, ( i + 1 ) + '. ' + rule.name ),
						! rule.on && h( Badge, { tone: 'neutral' }, __( 'Off', 'loyal-security' ) ),
						h( Toggle, {
							checked: rule.on,
							disabled: busy,
							ariaLabel: sprintf( /* translators: %s: rule name. */ __( 'Rule "%s" is on', 'loyal-security' ), rule.name ),
							onChange: ( on ) => save( rules.map( ( r, n ) => ( n === i ? { ...r, on } : r ) ) ),
						} )
					),
					h( 'p', { className: 'ts-rule__line' }, h( 'strong', null, __( 'When', 'loyal-security' ) ), ' ', rule.when.map( ( w ) => names[ w ] || w.split( ':' )[ 1 ] ).join( ', ' ) ),
					d.parts.length > 0 && h( 'p', { className: 'ts-rule__line' }, h( 'strong', null, __( 'Only if', 'loyal-security' ) ), ' ', d.parts.join( '; ' ) ),
					h( 'p', { className: 'ts-rule__line' }, h( 'strong', null, __( 'Then', 'loyal-security' ) ), ' ', d.action ),
					h( 'div', { className: 'ts-rule__actions' },
						h( Button, { variant: 'secondary', disabled: busy, onClick: () => open( toDraft( rule ), i ) }, __( 'Edit', 'loyal-security' ) ),
						h( Button, { variant: 'ghost', disabled: busy || full, onClick: () => copy( i ) }, __( 'Copy', 'loyal-security' ) ),
						h( Button, { variant: 'ghost', disabled: busy || 0 === i, onClick: () => move( i, -1 ) }, __( 'Move up', 'loyal-security' ) ),
						h( Button, { variant: 'ghost', disabled: busy || i === rules.length - 1, onClick: () => move( i, 1 ) }, __( 'Move down', 'loyal-security' ) ),
						h( Button, { variant: 'ghost', disabled: busy, onClick: () => remove( i ) }, __( 'Delete', 'loyal-security' ) )
					)
				);
			} ) ),

			! full && h( 'div', { className: 'ts-rule-examples' },
				h( 'strong', null, __( 'Start from an example', 'loyal-security' ) ),
				h( 'div', { className: 'ts-rule__actions' },
					templates( data ).map( ( t ) => h( Button, { key: t.name, variant: 'secondary', disabled: busy, onClick: () => open( t, rules.length ) }, t.name ) )
				)
			),

			h( 'div', { className: 'ts-card__footer ts-rule__actions' },
				h( Button, { variant: 'ghost', disabled: ! rules.length, onClick: exportRules }, __( 'Export rules', 'loyal-security' ) ),
				h( Button, { variant: 'ghost', disabled: busy || full, onClick: () => fileRef.current && fileRef.current.click() }, __( 'Import rules', 'loyal-security' ) ),
				h( 'input', {
					ref: fileRef,
					type: 'file',
					accept: '.json,application/json',
					style: { display: 'none' },
					onChange: ( e ) => {
						importRules( e.target.files && e.target.files[ 0 ] );
						e.target.value = '';
					},
				} )
			)
		),

		editing && h( RuleEditor, {
			key: editing.original,
			data,
			state: editing,
			busy,
			stale,
			onChange: ( draft ) => setEditing( ( s ) => ( { ...s, draft } ) ),
			onClose: async () => {
				if ( JSON.stringify( editing.draft ) !== editing.original ) {
					const yes = await confirmAction( __( 'Close without saving this rule?', 'loyal-security' ), { confirmLabel: __( 'Close', 'loyal-security' ) } );
					if ( ! yes ) return;
				}
				setEditing( null );
			},
			onSave: async ( list ) => {
				if ( await save( list ) ) {
					setEditing( null );
				}
			},
		} )
	);
}

/** The whole list with the rule in the editor in its place, and where that place is. */
function withDraft( rules, state ) {
	const rule = toRule( state.draft );
	const found = state.draft.id ? rules.findIndex( ( r ) => r.id === state.draft.id ) : -1;
	const list = [ ...rules ];
	const index = found >= 0 ? found : list.length;
	list[ index ] = rule;
	return { list, index };
}

function RuleEditor( { data, state, busy, stale, onChange, onClose, onSave } ) {
	const { draft } = state;
	const [ preview, setPreview ] = useState( null );
	const [ trying, setTrying ] = useState( false );
	const [ days, setDays ] = useState( 30 );
	const [ problem, setProblem ] = useState( '' );

	const set = ( patch ) => {
		setPreview( null );
		setProblem( '' );
		onChange( { ...draft, ...patch } );
	};
	const setIf = ( patch ) => set( { if: { ...draft.if, ...patch } } );
	const setThen = ( patch ) => set( { then: { ...draft.then, ...patch } } );

	const tryIt = async () => {
		const { list, index } = withDraft( data.rules, state );
		// A rule can be tried before it has a name.
		list[ index ] = { ...list[ index ], name: list[ index ].name.trim() || __( 'New rule', 'loyal-security' ) };
		setTrying( true );
		setProblem( '' );
		try {
			setPreview( await api.post( '/notifications/rules/preview', { rules: list, index, days } ) );
		} catch ( e ) {
			setPreview( null );
			setProblem( e.message );
		} finally {
			setTrying( false );
		}
	};

	const submit = () => {
		if ( stale ) {
			return;
		}
		if ( ! draft.name.trim() ) {
			setProblem( __( 'Give the rule a name.', 'loyal-security' ) );
			return;
		}
		if ( ! draft.when.length ) {
			setProblem( __( 'Choose what the rule is about.', 'loyal-security' ) );
			return;
		}
		onSave( withDraft( data.rules, state ).list );
	};

	const level = draft.then.level;
	const sends = 'urgent' === level || 'summary' === level;
	const safety = touches( data.tree, draft.when, isSafety );
	// "Also continue" leaves what is sent now as it is, so nothing is held back.
	const holdsBack = 'urgent' !== level && ! draft.then.also && touches( data.tree, draft.when, isUrgentOnly );

	return h(
		Modal,
		{ open: true, onClose, title: draft.id ? __( 'Edit rule', 'loyal-security' ) : __( 'New rule', 'loyal-security' ), size: 'lg' },
		h( 'div', { className: 'ts-rule-editor' },
			h( 'div', { className: 'ts-notif-field' },
				h( 'label', { className: 'ts-notif-field__label', htmlFor: 'ts-rule-name' }, __( 'Name', 'loyal-security' ) ),
				h( 'input', { id: 'ts-rule-name', className: 'ts-input', type: 'text', maxLength: 60, value: draft.name, 'data-autofocus': true, onChange: ( e ) => set( { name: e.target.value } ) } )
			),

			h( 'h4', { className: 'ts-rule-editor__step' }, __( 'When this happens', 'loyal-security' ) ),
			h( WhenTree, { tree: data.tree, when: draft.when, onChange: ( when ) => set( { when } ) } ),

			h( 'h4', { className: 'ts-rule-editor__step' }, __( 'Only if (all that you tick must be true)', 'loyal-security' ) ),
			h( Conditions, { cond: draft.if, roles: data.roles, onChange: setIf } ),

			h( 'h4', { className: 'ts-rule-editor__step' }, __( 'Then', 'loyal-security' ) ),
			h( Action, { then: draft.then, recipients: data.recipients, onChange: setThen } ),

			holdsBack && h( 'div', { className: 'ts-notice ts-notice--warning' },
				'summary' === level
					? __( 'Some of these are normally emailed right away. With this rule they wait for the summary. You can still save it.', 'loyal-security' )
					: __( 'Some of these are normally emailed right away. With this rule they are not emailed. You can still save it.', 'loyal-security' )
			),
			safety && h( 'div', { className: 'ts-notice ts-notice--warning' },
				'urgent' === level
					? __( 'Some of these are urgent safety alerts. A rule can only add people to them: whoever gets them now still does.', 'loyal-security' )
					: __( 'Some of these are urgent safety alerts. This rule cannot hold them back: they are still emailed right away.', 'loyal-security' )
			),
			! sends && h( 'div', { className: 'ts-notice ts-notice--info' }, __( 'What matches is still recorded in the Audit Log.', 'loyal-security' ) ),

			h( 'h4', { className: 'ts-rule-editor__step' }, __( 'Try it', 'loyal-security' ) ),
			h( 'p', { className: 'ts-notif-intro' }, __( 'See what this rule would have done with what already happened on this site. Nothing is sent.', 'loyal-security' ) ),
			h( 'div', { className: 'ts-rule__actions' },
				h( 'select', { className: 'ts-select', value: days, 'aria-label': __( 'Period to try', 'loyal-security' ), onChange: ( e ) => { setDays( Number( e.target.value ) ); setPreview( null ); } },
					h( 'option', { value: 1 }, __( 'Last 24 hours', 'loyal-security' ) ),
					h( 'option', { value: 7 }, __( 'Last 7 days', 'loyal-security' ) ),
					h( 'option', { value: 30 }, __( 'Last 30 days', 'loyal-security' ) )
				),
				h( Button, { variant: 'secondary', disabled: trying, onClick: tryIt }, trying ? h( Spinner, null ) : __( 'Try it', 'loyal-security' ) )
			),
			preview && h( Preview, { preview } ),

			problem && h( 'div', { className: 'ts-notice ts-notice--error', role: 'alert' }, problem ),
			stale && h( 'div', { className: 'ts-notice ts-notice--error', role: 'alert' },
				__( 'This rule was changed elsewhere after you opened it. What you typed is still here to copy, but it cannot be saved over the newer version. Close this and open the rule again.', 'loyal-security' )
			),

			h( 'div', { className: 'ts-card__footer ts-rule__actions' },
				h( Button, { variant: 'primary', disabled: busy || stale, onClick: submit }, busy ? h( Spinner, null ) : __( 'Save rule', 'loyal-security' ) ),
				h( Button, { variant: 'ghost', disabled: busy, onClick: onClose }, __( 'Cancel', 'loyal-security' ) )
			)
		)
	);
}

function Check( { id, checked, disabled, onChange, children } ) {
	return h(
		'label',
		{ className: 'ts-notif-cat', htmlFor: id },
		h( 'input', { id, type: 'checkbox', checked, disabled: !! disabled, onChange: ( e ) => onChange( e.target.checked ) } ),
		h( 'span', null, children )
	);
}

/** Categories, their groups and single alerts. Ticking a whole one covers everything in it, later additions too. */
function WhenTree( { tree, when, onChange } ) {
	const safety = h( 'span', { className: 'ts-rule-tree__safety' }, __( 'safety', 'loyal-security' ) );
	const toggle = ( key, on, covered ) => onChange(
		on ? [ ...when.filter( ( w ) => ! covered.includes( w ) ), key ] : when.filter( ( w ) => w !== key )
	);

	return h(
		'div',
		{ className: 'ts-rule-tree' },
		tree.map( ( category ) => {
			const catKey = 'cat:' + category.id;
			const whole = when.includes( catKey );
			const inside = category.groups.reduce( ( out, g ) => out.concat( 'grp:' + category.id + '/' + g.id, g.types.map( ( t ) => 'type:' + t.id ) ), [] );
			const some = inside.filter( ( key ) => when.includes( key ) ).length;
			return h( 'details', { key: category.id, className: 'ts-rule-tree__cat' },
				h( 'summary', null,
					category.label,
					whole && h( Badge, { tone: 'info' }, __( 'All', 'loyal-security' ) ),
					! whole && some > 0 && h( Badge, { tone: 'info' }, some )
				),
				h( Check, { id: 'ts-when-' + category.id, checked: whole, onChange: ( on ) => toggle( catKey, on, inside ) },
					h( 'strong', null, sprintf( /* translators: %s: category name. */ __( 'Everything in %s', 'loyal-security' ), category.label ) )
				),
				! whole && category.groups.map( ( group ) => {
					const grpKey = 'grp:' + category.id + '/' + group.id;
					const all = when.includes( grpKey );
					const typeKeys = group.types.map( ( t ) => 'type:' + t.id );
					return h( 'fieldset', { key: group.id, className: 'ts-rule-tree__group' },
						h( 'legend', null,
							h( Check, { id: 'ts-when-' + category.id + '-' + group.id, checked: all, onChange: ( on ) => toggle( grpKey, on, typeKeys ) }, h( 'strong', null, group.label ) )
						),
						h( 'div', { className: 'ts-notif-cats' }, group.types.map( ( type ) => h( Check, {
							key: type.id,
							id: 'ts-when-type-' + type.id,
							checked: all || when.includes( 'type:' + type.id ),
							disabled: all,
							onChange: ( on ) => toggle( 'type:' + type.id, on, [] ),
						}, type.label, type.protected && safety ) ) )
					);
				} )
			);
		} )
	);
}

/** One optional condition: a tick box, and its fields while ticked. */
function Condition( { id, label, on, onToggle, children } ) {
	return h(
		'div',
		{ className: 'ts-rule-cond' },
		h( Check, { id, checked: on, onChange: onToggle }, label ),
		on && h( 'div', { className: 'ts-rule-cond__fields' }, children )
	);
}

function Conditions( { cond, roles, onChange } ) {
	const isNot = ( key ) => h(
		'select',
		{ className: 'ts-select', value: cond[ key ].op, 'aria-label': __( 'Is or is not', 'loyal-security' ), onChange: ( e ) => onChange( { [ key ]: { ...cond[ key ], op: e.target.value } } ) },
		h( 'option', { value: 'is' }, __( 'is', 'loyal-security' ) ),
		h( 'option', { value: 'not' }, __( 'is not', 'loyal-security' ) )
	);
	const sub = ( key, patch ) => onChange( { [ key ]: { ...cond[ key ], ...patch } } );
	const number = ( label, value, max, onValue ) => h( 'input', { type: 'number', className: 'ts-input ts-input--short', min: 1, max, value, 'aria-label': label, onChange: ( e ) => onValue( e.target.value ) } );

	return h(
		Fragment,
		null,
		h( 'div', { className: 'ts-rule-cond' },
			h( 'label', { className: 'ts-rule-cond__fields', htmlFor: 'ts-rule-severity' },
				__( 'How serious', 'loyal-security' ),
				h( 'select', { id: 'ts-rule-severity', className: 'ts-select', value: cond.severity, onChange: ( e ) => onChange( { severity: Number( e.target.value ) } ) },
					h( 'option', { value: 0 }, __( 'Any', 'loyal-security' ) ),
					h( 'option', { value: 20 }, __( 'Notice and above', 'loyal-security' ) ),
					h( 'option', { value: 30 }, __( 'Warning and above', 'loyal-security' ) ),
					h( 'option', { value: 40 }, __( 'Critical only', 'loyal-security' ) )
				)
			)
		),
		h( Condition, { id: 'ts-rule-count', label: __( 'It happens often', 'loyal-security' ), on: !! cond.count, onToggle: ( on ) => onChange( { count: on ? { n: 10, minutes: 10, per: 'ip' } : null } ) },
			cond.count && h( Fragment, null,
				h( 'span', null, __( 'More than', 'loyal-security' ) ),
				number( __( 'Number of times', 'loyal-security' ), cond.count.n, 10000, ( n ) => sub( 'count', { n } ) ),
				h( 'span', null, __( 'times within', 'loyal-security' ) ),
				number( __( 'Minutes', 'loyal-security' ), cond.count.minutes, 1440, ( minutes ) => sub( 'count', { minutes } ) ),
				h( 'span', null, __( 'minutes, counted', 'loyal-security' ) ),
				h( 'select', { className: 'ts-select', value: cond.count.per, 'aria-label': __( 'Counted', 'loyal-security' ), onChange: ( e ) => sub( 'count', { per: e.target.value } ) },
					h( 'option', { value: 'ip' }, __( 'per IP address', 'loyal-security' ) ),
					h( 'option', { value: 'user' }, __( 'per account', 'loyal-security' ) ),
					h( 'option', { value: 'total' }, __( 'all together', 'loyal-security' ) )
				)
			)
		),
		h( Condition, { id: 'ts-rule-account', label: __( 'A certain account or role', 'loyal-security' ), on: !! cond.account, onToggle: ( on ) => onChange( { account: on ? { op: 'is', text: '', roles: [] } : null } ) },
			cond.account && h( Fragment, null,
				h( 'span', null, __( 'The account', 'loyal-security' ) ),
				isNot( 'account' ),
				h( 'input', { type: 'text', className: 'ts-input', value: cond.account.text, placeholder: __( 'User names, separated by commas', 'loyal-security' ), 'aria-label': __( 'User names', 'loyal-security' ), onChange: ( e ) => sub( 'account', { text: e.target.value } ) } ),
				h( 'div', { className: 'ts-notif-cats ts-rule-cond__wide' }, roles.map( ( role ) => h( Check, {
					key: role.id,
					id: 'ts-rule-role-' + role.id,
					checked: cond.account.roles.includes( role.id ),
					onChange: ( on ) => sub( 'account', { roles: on ? [ ...cond.account.roles, role.id ] : cond.account.roles.filter( ( r ) => r !== role.id ) } ),
				}, role.label ) ) )
			)
		),
		h( Condition, { id: 'ts-rule-address', label: __( 'From certain IP addresses', 'loyal-security' ), on: !! cond.address, onToggle: ( on ) => onChange( { address: on ? { op: 'is', text: '' } : null } ) },
			cond.address && h( Fragment, null,
				h( 'span', null, __( 'The IP address', 'loyal-security' ) ),
				isNot( 'address' ),
				h( 'textarea', { className: 'ts-input ts-rule-cond__wide', rows: 2, value: cond.address.text, placeholder: '203.0.113.5, 198.51.100.0/24', 'aria-label': __( 'IP addresses or ranges', 'loyal-security' ), onChange: ( e ) => sub( 'address', { text: e.target.value } ) } )
			)
		),
		h( Condition, { id: 'ts-rule-country', label: __( 'From certain countries', 'loyal-security' ), on: !! cond.country, onToggle: ( on ) => onChange( { country: on ? { op: 'is', text: '' } : null } ) },
			cond.country && h( Fragment, null,
				h( 'span', null, __( 'The country', 'loyal-security' ) ),
				isNot( 'country' ),
				h( 'input', { type: 'text', className: 'ts-input', value: cond.country.text, placeholder: 'GR, CY', 'aria-label': __( 'Two-letter country codes', 'loyal-security' ), onChange: ( e ) => sub( 'country', { text: e.target.value } ) } ),
				h( 'span', { className: 'ts-notif-field__hint ts-rule-cond__wide' }, __( 'Two-letter codes. When the country cannot be told, the rule does not match.', 'loyal-security' ) )
			)
		),
		h( Condition, { id: 'ts-rule-match', label: __( 'About a certain file, plugin or theme', 'loyal-security' ), on: !! cond.match, onToggle: ( on ) => onChange( { match: on ? { op: 'is', text: '' } : null } ) },
			cond.match && h( Fragment, null,
				h( 'span', null, __( 'Its name', 'loyal-security' ) ),
				isNot( 'match' ),
				h( 'textarea', { className: 'ts-input ts-rule-cond__wide', rows: 2, value: cond.match.text, placeholder: 'woocommerce/*', 'aria-label': __( 'File paths, plugin or theme names, one per line', 'loyal-security' ), onChange: ( e ) => sub( 'match', { text: e.target.value } ) } ),
				h( 'span', { className: 'ts-notif-field__hint ts-rule-cond__wide' }, __( 'One per line. A * stands for any text.', 'loyal-security' ) )
			)
		),
		h( Condition, { id: 'ts-rule-blocked', label: __( 'Stopped or not', 'loyal-security' ), on: !! cond.blocked, onToggle: ( on ) => onChange( { blocked: on ? 'no' : '' } ) },
			h( 'select', { className: 'ts-select', value: cond.blocked, 'aria-label': __( 'Stopped or not', 'loyal-security' ), onChange: ( e ) => onChange( { blocked: e.target.value } ) },
				h( 'option', { value: 'no' }, __( 'It was not stopped', 'loyal-security' ) ),
				h( 'option', { value: 'yes' }, __( 'It was stopped by the plugin', 'loyal-security' ) )
			)
		),
		h( Condition, { id: 'ts-rule-time', label: __( 'At certain days and hours', 'loyal-security' ), on: !! cond.time, onToggle: ( on ) => onChange( { time: on ? { op: 'out', days: [ 1, 2, 3, 4, 5 ], from: '09:00', to: '18:00' } : null } ) },
			cond.time && h( Fragment, null,
				h( 'select', { className: 'ts-select', value: cond.time.op, 'aria-label': __( 'During or outside', 'loyal-security' ), onChange: ( e ) => sub( 'time', { op: e.target.value } ) },
					h( 'option', { value: 'in' }, __( 'During', 'loyal-security' ) ),
					h( 'option', { value: 'out' }, __( 'Outside', 'loyal-security' ) )
				),
				h( 'input', { type: 'time', className: 'ts-input ts-input--short', value: cond.time.from, 'aria-label': __( 'From', 'loyal-security' ), onChange: ( e ) => sub( 'time', { from: e.target.value } ) } ),
				h( 'input', { type: 'time', className: 'ts-input ts-input--short', value: cond.time.to, 'aria-label': __( 'To', 'loyal-security' ), onChange: ( e ) => sub( 'time', { to: e.target.value } ) } ),
				h( 'div', { className: 'ts-rule-cond__days ts-rule-cond__wide' }, DAYS.map( ( label, i ) => h( Check, {
					key: i,
					id: 'ts-rule-day-' + i,
					checked: cond.time.days.includes( i + 1 ),
					onChange: ( on ) => sub( 'time', { days: on ? [ ...cond.time.days, i + 1 ].sort() : cond.time.days.filter( ( d ) => d !== i + 1 ) } ),
				}, label ) ) ),
				h( 'span', { className: 'ts-notif-field__hint ts-rule-cond__wide' }, __( 'In the time zone of the site.', 'loyal-security' ) )
			)
		)
	);
}

function Action( { then, recipients, onChange } ) {
	const sends = 'urgent' === then.level || 'summary' === then.level;
	const schedule = then.schedule || { every: '', time: '08:00', day: 1 };
	const field = ( id, label, control, hint ) => h(
		'div',
		{ className: 'ts-notif-field' },
		h( 'label', { className: 'ts-notif-field__label', htmlFor: id }, label ),
		control,
		hint && h( 'span', { className: 'ts-notif-field__hint' }, hint )
	);
	const select = ( id, value, options, onValue ) => h(
		'select',
		{ id, className: 'ts-select', value, onChange: ( e ) => onValue( e.target.value ) },
		options.map( ( [ key, label ] ) => h( 'option', { key, value: key }, label ) )
	);

	return h(
		Fragment,
		null,
		field( 'ts-rule-level', __( 'How it is sent', 'loyal-security' ), select( 'ts-rule-level', then.level, ACTION_OPTIONS, ( level ) => onChange( { level } ) ) ),
		sends && h( Fragment, null,
			h( 'fieldset', { className: 'ts-notif-choices' },
				h( 'legend', null, __( 'Send it to', 'loyal-security' ) ),
				h( 'div', { className: 'ts-notif-cats' }, recipients.map( ( r ) => h( Check, {
					key: r.id,
					id: 'ts-rule-to-' + r.id,
					checked: then.to.includes( r.id ),
					onChange: ( on ) => onChange( { to: on ? [ ...then.to, r.id ] : then.to.filter( ( id ) => id !== r.id ) } ),
				}, r.email ) ) ),
				h( 'span', { className: 'ts-notif-field__hint' }, __( 'With nobody ticked it goes to whoever gets it now. Add people on the Delivery tab under Recipients.', 'loyal-security' ) )
			),
			h( 'div', { className: 'ts-rule-cond' },
				h( Check, { id: 'ts-rule-also', checked: !! then.also, onChange: ( also ) => onChange( { also } ) },
					__( 'Extra message: send this, then carry on with the rules below and the normal settings', 'loyal-security' )
				)
			),
			'summary' === then.level && field( 'ts-rule-every', __( 'When the summary is sent', 'loyal-security' ),
				h( 'div', { className: 'ts-rule__actions' },
					select( 'ts-rule-every', schedule.every, SCHEDULE_OPTIONS, ( every ) => onChange( { schedule: every ? { ...schedule, every } : null } ) ),
					( 'daily' === schedule.every || 'weekly' === schedule.every ) && h( 'input', { type: 'time', className: 'ts-input ts-input--short', value: schedule.time, 'aria-label': __( 'Time', 'loyal-security' ), onChange: ( e ) => onChange( { schedule: { ...schedule, time: e.target.value } } ) } ),
					'weekly' === schedule.every && h( 'select', { className: 'ts-select', value: schedule.day, 'aria-label': __( 'Day', 'loyal-security' ), onChange: ( e ) => onChange( { schedule: { ...schedule, day: Number( e.target.value ) } } ) },
						DAYS.map( ( label, i ) => h( 'option', { key: i, value: i + 1 }, label ) )
					)
				)
			),
			'urgent' === then.level && field( 'ts-rule-group', __( 'Grouping', 'loyal-security' ),
				select( 'ts-rule-group', then.group, GROUP_OPTIONS, ( group ) => onChange( { group } ) ),
				__( 'Repeats within a few hours are gathered into one follow-up email.', 'loyal-security' )
			),
			'urgent' === then.level && field( 'ts-rule-max', __( 'Most emails a day', 'loyal-security' ),
				h( 'input', { id: 'ts-rule-max', type: 'number', className: 'ts-input ts-input--short', min: 0, max: 100, value: then.max_per_day, onChange: ( e ) => onChange( { max_per_day: e.target.value } ) } ),
				__( '0 = no limit of its own. More than this goes into the summary.', 'loyal-security' )
			),
			'urgent' === then.level && field( 'ts-rule-subject', __( 'Your own subject (optional)', 'loyal-security' ),
				h( 'input', { id: 'ts-rule-subject', type: 'text', className: 'ts-input', maxLength: 150, value: then.subject, onChange: ( e ) => onChange( { subject: e.target.value } ) } ),
				__( 'You can use {site}, {user}, {ip} and {count}. Safety alerts keep their own subject.', 'loyal-security' )
			),
			field( 'ts-rule-note', __( 'Note to the reader (optional)', 'loyal-security' ),
				h( 'textarea', { id: 'ts-rule-note', className: 'ts-input', rows: 2, maxLength: 500, value: then.note, onChange: ( e ) => onChange( { note: e.target.value } ) } ),
				__( 'Added to the email, for example who to call.', 'loyal-security' )
			)
		)
	);
}

function Preview( { preview } ) {
	const total = preview.emails.reduce( ( sum, e ) => sum + e.about, 0 );
	return h(
		'div',
		{ className: 'ts-rule-preview', 'aria-live': 'polite' },
		h( 'p', null,
			sprintf( /* translators: 1: number of events, 2: number of emails. */ __( 'Matching events: %1$d. Emails this rule would have sent: %2$d.', 'loyal-security' ), preview.matched, total )
		),
		preview.protected > 0 && h( 'p', { className: 'ts-notif-field__hint' },
			sprintf( /* translators: %d: number of events. */ __( 'Of these, urgent safety alerts that are sent whatever the rule says: %d.', 'loyal-security' ), preview.protected )
		),
		preview.truncated && h( 'p', { className: 'ts-notif-field__hint' }, __( 'This site has too many events to read them all, so only the newest were tried.', 'loyal-security' ) ),
		preview.emails.length > 0 && h( 'ul', null, preview.emails.map( ( e ) => h( 'li', { key: e.to }, e.to + ': ' + e.about ) ) ),
		preview.sample.length > 0 && h( Fragment, null,
			h( 'strong', null, __( 'Newest matches', 'loyal-security' ) ),
			h( 'ul', null, preview.sample.map( ( s, i ) => h( 'li', { key: i }, [ s.when, s.title, s.user, s.ip ].filter( Boolean ).join( ' · ' ) ) ) )
		),
		preview.warnings.length > 0 && h( 'div', { className: 'ts-notice ts-notice--warning' },
			h( 'strong', null, __( 'Saving this gives some people less. They are told by email.', 'loyal-security' ) ),
			h( 'ul', null, preview.warnings.map( ( w ) => h( 'li', { key: w.email }, w.email + ': ' + w.categories.join( ', ' ) ) ) )
		)
	);
}
