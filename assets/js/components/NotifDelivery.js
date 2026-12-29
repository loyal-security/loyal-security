/**
 * Notifications, Delivery tab: email channel, recipients and their language, summary, follow-ups, own changes, quiet
 * hours, wrong two-factor codes, surge alert, hourly limit, Pro channels.
 *
 * Nothing on this tab is sent until the card's Save button is pressed, and a save holds only the keys that differ from
 * what is stored. What was changed but not saved is kept by the shell (`drafts`), so it outlives a change of tab. One
 * entry is `{ value, base, moved }`: what the field shows, what was stored when the editing began, and whether a save
 * found the stored value changed elsewhere (the card then shows what is stored before it can be replaced).
 *
 * A save of the recipients names the revision of the settings on screen (`recipients_rev`); the server refuses a stale
 * one with a 409. Switching email or the surge alert off silences safety alerts, and a higher or slower two-factor or
 * surge number weakens one, so those saves ask first.
 */
import { h, useState, useRef, Fragment, cx } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Toggle, confirmAction } from './ui.js';
import { ProGate } from './ProGate.js';
import { FieldRow, weakened } from './NotifShared.js';
import { __, sprintf } from '../i18n.js';

const DIGEST_OPTIONS = [
	[ 'hourly', __( 'Every hour', 'loyal-security' ) ],
	[ '6hours', __( 'Every 6 hours', 'loyal-security' ) ],
	[ 'daily',  __( 'Once a day', 'loyal-security' ) ],
	[ 'weekly', __( 'Once a week', 'loyal-security' ) ],
];

const WEEKDAYS = [
	__( 'Monday', 'loyal-security' ),
	__( 'Tuesday', 'loyal-security' ),
	__( 'Wednesday', 'loyal-security' ),
	__( 'Thursday', 'loyal-security' ),
	__( 'Friday', 'loyal-security' ),
	__( 'Saturday', 'loyal-security' ),
	__( 'Sunday', 'loyal-security' ),
];

/** What a recipient can take (Recipients::LEVELS). */
const LEVEL_OPTIONS = [
	[ 'critical', __( 'Critical alerts', 'loyal-security' ) ],
	[ 'warning',  __( 'Warnings', 'loyal-security' ) ],
	[ 'summary',  __( 'Summaries and activity', 'loyal-security' ) ],
];
const ALL_LEVELS = LEVEL_OPTIONS.map( ( [ id ] ) => id );
/** Center::CHOICES, the default first. */
const FOLLOWUPS = [
	[ 'normal', __( 'Normal', 'loyal-security' ), __( 'After 15 minutes, 1 hour and 6 hours, then every 6 hours. Default: Normal.', 'loyal-security' ) ],
	[ 'less', __( 'Less often', 'loyal-security' ), __( 'After 1 hour, 6 hours and 24 hours, then every 24 hours. Default: Normal.', 'loyal-security' ) ],
	[ 'none', __( 'None: count them in the summary', 'loyal-security' ), __( 'No follow-up emails. Repeats in the next 6 hours are listed in the summary email, and after that the same thing is emailed at once again. Default: Normal.', 'loyal-security' ) ],
];
const ACTIVITY_MODES = [
	[ 'separate', __( 'In their own email', 'loyal-security' ) ],
	[ 'digest', __( 'In the summary email', 'loyal-security' ) ],
];

/** Recipients in total, the main one included (Recipients::MAX). */
const MAX_RECIPIENTS = 10;

/* ---- The settings of this tab ------------------------------------------ */

const flag = () => ( { read: ( v ) => !! v } );
const text = ( fallback ) => ( { read: ( v ) => v || fallback } );
const list = ( fallback ) => ( { read: ( v ) => ( Array.isArray( v ) ? v : fallback ) } );
const choice = ( options ) => ( { read: ( v ) => ( options.some( ( [ id ] ) => id === v ) ? v : options[ 0 ][ 0 ] ) } );
/** `min`, `max` are in the unit the field shows; `unit` is how many stored units that is. */
const number = ( fallback, min, max, unit = 1 ) => ( {
	unit,
	read: ( v ) => Number( v ?? fallback ) / unit,
	send: ( typed ) => Math.max( min, Math.min( max, Math.round( Number( typed ) ) || 0 ) ) * unit,
} );

/** A number the server reads as its default when what is stored is not one inside the bounds. */
const bounded = ( fallback, min, max ) => ( {
	...number( fallback, min, max ),
	read: ( v ) => {
		const n = null === v || '' === v ? NaN : Number( v );
		return n >= min && n <= max ? Math.trunc( n ) : fallback;
	},
} );

const FIELDS = {
	email_enabled: flag(),
	email_to: { read: ( v ) => v || '', send: ( typed ) => typed.trim() },
	main_levels: list( ALL_LEVELS ),
	main_categories: list( [] ),
	main_language: { read: ( v ) => ( 'string' === typeof v ? v : '' ) },
	recipients: list( [] ),
	digest_frequency: text( 'daily' ),
	digest_time: text( '08:00' ),
	digest_day: { read: ( v ) => Number( v ?? 1 ) },
	scan_clear_email: flag(),
	quiet_hours_enabled: flag(),
	quiet_start: text( '23:00' ),
	quiet_end: text( '07:00' ),
	followup: choice( FOLLOWUPS ),
	activity_mode: choice( ACTIVITY_MODES ),
	activity_wait: bounded( 10, 5, 60 ),
	factor_tries: bounded( 5, 3, 50 ),
	factor_minutes: bounded( 15, 5, 60 ),
	surge_threshold: bounded( 100, 0, 100000 ),
	surge_minutes: bounded( 60, 5, 1440 ),
	throttle_max: number( 10, 0, 1000 ),
	// Stored in seconds, shown in minutes.
	throttle_window: number( 3600, 1, 1440, 60 ),
};

/** The keys each Save button writes. */
const CARD_KEYS = {
	email: [ 'email_enabled' ],
	recipients: [ 'email_to', 'main_levels', 'main_categories', 'main_language', 'recipients' ],
	summary: [ 'digest_frequency', 'digest_time', 'digest_day', 'scan_clear_email' ],
	followup: [ 'followup' ],
	activity: [ 'activity_mode', 'activity_wait' ],
	quiet: [ 'quiet_hours_enabled', 'quiet_start', 'quiet_end' ],
	factor: [ 'factor_tries', 'factor_minutes' ],
	surge: [ 'surge_threshold', 'surge_minutes' ],
	limit: [ 'throttle_max', 'throttle_window' ],
};

/** For comparing: the order in which boxes were ticked does not matter, and "Automatic" is no language stored. */
const comparable = ( value ) => JSON.stringify( value, ( key, v ) => {
	if ( 'language' === key && '' === v ) {
		return undefined;
	}
	return Array.isArray( v ) && v.every( ( item ) => 'string' === typeof item ) ? [ ...v ].sort() : v;
} );

/** The values of the tab, what differs from the stored ones, and saving them. */
function useDrafts( { store, settings, drafts, setDrafts, commit, rev, load } ) {
	const [ saving, setSaving ] = useState( '' );
	// Set from the first press on: `saving` comes only after the questions, which keeps the button and its focus.
	const pressed = useRef( false );

	const stored = ( key, from = settings ) => FIELDS[ key ].read( from[ key ] );
	const value = ( key ) => ( drafts[ key ] ? drafts[ key ].value : stored( key ) );
	const toSend = ( key ) => ( FIELDS[ key ].send ? FIELDS[ key ].send( drafts[ key ].value ) : drafts[ key ].value );
	const isChanged = ( key ) => {
		const draft = drafts[ key ];
		// An emptied number or time field is not a value; an emptied address is one (the admin address).
		if ( ! draft || ( '' === draft.value && 'email_to' !== key ) ) {
			return false;
		}
		const sent = toSend( key );
		const unit = FIELDS[ key ].unit;
		return comparable( unit ? sent / unit : sent ) !== comparable( stored( key ) );
	};
	const changed = ( card ) => CARD_KEYS[ card ].some( isChanged );

	const drop = ( key ) => setDrafts( ( all ) => {
		const rest = { ...all };
		delete rest[ key ];
		return rest;
	} );
	const edit = ( key, next ) => {
		// Put back to what is stored: forgotten, so that it cannot turn into a change when the stored value moves on.
		const numeric = 'number' === typeof stored( key );
		if ( ! ( numeric && '' === next ) && comparable( numeric ? Number( next ) : next ) === comparable( stored( key ) ) ) {
			drop( key );
			return;
		}
		setDrafts( ( all ) => ( { ...all, [ key ]: { base: comparable( stored( key ) ), ...all[ key ], value: next } } ) );
	};

	/** A save that was refused: said in plain words. What was typed stays. */
	const refused = ( e ) => {
		store.toast( 'loyalsec_settings_busy' === e.code
			? __( 'Nothing was saved: someone else was saving these settings at the same moment. What you typed is still here. Press Save again in a moment.', 'loyal-security' )
			: e.message, 'error' );
	};

	/**
	 * The recipients, never over a change the person has not seen. A conflict about something this save does not send
	 * is settled by reading again and sending once more; one about what it sends is shown in the card first.
	 */
	const saveRecipients = async ( keys, patch ) => {
		let from = settings;
		let named = rev;
		for ( let attempt = 0; attempt < 2; attempt++ ) {
			const moved = keys.filter( ( key ) => comparable( stored( key, from ) ) !== drafts[ key ].base );
			if ( moved.length ) {
				const seen = from;
				setDrafts( ( all ) => {
					const next = { ...all };
					moved.filter( ( key ) => next[ key ] ).forEach( ( key ) => {
						next[ key ] = { ...next[ key ], base: comparable( stored( key, seen ) ), moved: true };
					} );
					return next;
				} );
				store.toast( __( 'Nothing was saved: the recipients were changed somewhere else since you started. What you typed is still here. The Recipients card shows what is saved now.', 'loyal-security' ), 'error' );
				return null;
			}
			let conflict = false;
			const res = await commit( named ? { ...patch, recipients_rev: named } : patch, __( 'Recipients saved.', 'loyal-security' ), ( e ) => {
				conflict = 'loyalsec_recipients_conflict' === e.code;
				if ( ! conflict ) {
					refused( e );
				}
			} );
			if ( ! conflict ) {
				return res;
			}
			try {
				( { settings: from, rev: named } = await load() );
			} catch ( e ) {
				store.toast( e.message, 'error' );
				return null;
			}
		}
		store.toast( __( 'Nothing was saved: the recipients are being changed somewhere else. What you typed is still here. Try again in a moment.', 'loyal-security' ), 'error' );
		return null;
	};

	/** Alerts are emailed about such a change only while they are being emailed at all. */
	const mailing = () => !! ( settings.enabled && settings.email_enabled );

	const saveCard = async ( card ) => {
		const keys = CARD_KEYS[ card ].filter( isChanged );
		if ( saving || ! keys.length ) {
			return;
		}
		const snapshot = drafts;
		const patch = Object.fromEntries( keys.map( ( key ) => [ key, toSend( key ) ] ) );
		if ( false === patch.email_enabled && ! await confirmAction(
			__( 'No alert emails will be sent, safety alerts included, such as a new administrator or malware. Security events are still recorded in the Audit Log.', 'loyal-security' ),
			{ title: __( 'Turn email alerts off?', 'loyal-security' ), consequence: mailing() ? __( 'The people who get alerts now are told once by email.', 'loyal-security' ) : undefined, confirmLabel: __( 'Turn off', 'loyal-security' ) }
		) ) {
			return;
		}
		const told = mailing() ? __( 'The main recipient is told about this by email.', 'loyal-security' ) : undefined;
		if ( 0 === patch.surge_threshold && ! await confirmAction(
			__( 'You will no longer get the attack surge alert, the email that says many attacks were blocked in a short time. Single blocked attacks are still listed in the summary.', 'loyal-security' ),
			{ title: __( 'Turn the attack surge alert off?', 'loyal-security' ), consequence: told, confirmLabel: __( 'Turn off', 'loyal-security' ) }
		) ) {
			return;
		}
		if ( 'factor' === card || ( 'surge' === card && 0 !== patch.surge_threshold ) ) {
			// Judged against what is stored now: the screen may be older than a change made elsewhere.
			let now;
			try {
				now = ( await api.get( '/settings' ) ).notifications || {};
			} catch ( e ) {
				store.toast( e.message, 'error' );
				return;
			}
			const lines = weakened( now, { ...now, ...patch } )[ card ];
			if ( lines.length && ! await confirmAction( lines.join( ' ' ), {
				title: __( 'Weaken a safety alert?', 'loyal-security' ),
				consequence: told,
				confirmLabel: __( 'Save anyway', 'loyal-security' ),
			} ) ) {
				return;
			}
		}
		setSaving( card );
		const res = 'recipients' === card
			? await saveRecipients( keys, patch )
			: await commit( patch, __( 'Notification settings saved.', 'loyal-security' ), refused );
		setSaving( '' );
		if ( res ) {
			// What was typed while the save was on its way stays, and now counts from what was just stored.
			const now = { ...settings, ...res };
			setDrafts( ( all ) => Object.fromEntries( Object.entries( all )
				.filter( ( [ key, draft ] ) => ! CARD_KEYS[ card ].includes( key ) || draft !== snapshot[ key ] )
				.map( ( [ key, draft ] ) => [ key, CARD_KEYS[ card ].includes( key ) ? { ...draft, base: comparable( stored( key, now ) ) } : draft ] ) ) );
		}
	};

	const save = async ( card ) => {
		if ( pressed.current ) {
			return;
		}
		pressed.current = true;
		try {
			await saveCard( card );
		} finally {
			pressed.current = false;
		}
	};

	/** Whether a save found the card's stored values changed elsewhere. */
	const moved = ( card ) => CARD_KEYS[ card ].some( ( key ) => isChanged( key ) && drafts[ key ].moved );
	const discard = ( card ) => CARD_KEYS[ card ].forEach( drop );

	return { value, edit, drop, isChanged, changed, save, saving, moved, discard, mailing };
}

/* ---- Small parts ------------------------------------------------------- */

/**
 * A button that can be off without losing the keyboard focus: a natively disabled button drops it, and these go off
 * right after being pressed.
 */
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

function SaveBar( { card, form, label, children } ) {
	const changed = form.changed( card );
	return h(
		'div',
		{ className: 'ts-card__footer ts-notif-savebar' },
		children,
		h( SoftButton, { variant: 'primary', off: ! changed || !! form.saving, onClick: () => form.save( card ) },
			card === form.saving ? __( 'Saving…', 'loyal-security' ) : label
		),
		h( 'span', { role: 'status' }, changed && h( Badge, { tone: 'warning' }, __( 'Not saved', 'loyal-security' ) ) )
	);
}

/** A number or time field. Left empty, it shows the stored value again. */
function Field( { form, name, ...attributes } ) {
	return h( 'input', {
		name,
		className: 'ts-input ts-input--short',
		value: form.value( name ),
		onChange: ( e ) => form.edit( name, e.target.value ),
		onBlur: ( e ) => {
			if ( '' === e.target.value ) {
				form.drop( name );
			}
		},
		...attributes,
	} );
}

function Select( { form, name, id, options } ) {
	return h(
		'select',
		{ id, name, className: 'ts-select', value: form.value( name ), onChange: ( e ) => form.edit( name, e.target.value ) },
		options.map( ( [ value, label ] ) => h( 'option', { key: value, value }, label ) )
	);
}

const onOff = ( on ) => ( on ? __( 'On', 'loyal-security' ) : __( 'Off', 'loyal-security' ) );

/* ---- The tab ----------------------------------------------------------- */

export function NotifDelivery( { store, settings, status, busy, drafts, setDrafts, commit, rev, load, testEmail, testRecipient } ) {
	const form = useDrafts( { store, settings, drafts, setDrafts, commit, rev, load } );

	const emailOn = form.value( 'email_enabled' );
	const quietOn = form.value( 'quiet_hours_enabled' );
	const frequency = form.value( 'digest_frequency' );
	const followup = form.value( 'followup' );
	const ownInSummary = 'digest' === form.value( 'activity_mode' );

	return h(
		Fragment,
		null,

		/* ---- Email channel --------------------------------------------- */
		h(
			Card,
			{
				title: __( 'Email alerts', 'loyal-security' ),
				actions: h( Toggle, {
					id: 'ts-notif-email-enabled',
					ariaLabel: __( 'Email alerts', 'loyal-security' ),
					checked: emailOn,
					onChange: ( v ) => form.edit( 'email_enabled', v ),
					label: onOff( emailOn ),
				} ),
			},
			h( 'p', { className: 'ts-notif-intro' },
				emailOn
					? __( 'Alerts and summaries are emailed to the recipients below.', 'loyal-security' )
					: __( 'No alerts are emailed.', 'loyal-security' ),
				! emailOn && form.isChanged( 'email_enabled' ) && form.mailing() && ' ' + __( 'When you save this, the people who get them now are told once by email.', 'loyal-security' )
			),
			h( SaveBar, { card: 'email', form, label: __( 'Save email setting', 'loyal-security' ) } )
		),

		/* ---- Recipients ------------------------------------------------ */
		h( RecipientsCard, { form, settings, status, busy, testEmail, testRecipient } ),

		/* ---- Summary email --------------------------------------------- */
		h(
			Card,
			{ title: __( 'Summary email', 'loyal-security' ) },
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Things that need no action right now, such as blocked attacks, are sent together. Urgent alerts are still emailed at once. Nothing to report means no summary.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'How often', 'loyal-security' ), id: 'ts-notif-digest-frequency' },
				h(
					'select',
					{
						id: 'ts-notif-digest-frequency',
						name: 'digest_frequency',
						className: 'ts-select',
						value: frequency,
						onChange: ( e ) => form.edit( 'digest_frequency', e.target.value ),
					},
					DIGEST_OPTIONS.map( ( [ value, label ] ) => h( 'option', { key: value, value }, label ) )
				)
			),

			'hourly' !== frequency && h(
				FieldRow,
				{ label: __( 'Summary time', 'loyal-security' ), hint: __( 'Site time.', 'loyal-security' ), id: 'ts-notif-digest-time' },
				h( Field, { form, name: 'digest_time', type: 'time', id: 'ts-notif-digest-time' } )
			),

			'weekly' === frequency && h(
				FieldRow,
				{ label: __( 'Summary day', 'loyal-security' ), id: 'ts-notif-digest-day' },
				h(
					'select',
					{
						id: 'ts-notif-digest-day',
						name: 'digest_day',
						className: 'ts-select',
						value: form.value( 'digest_day' ),
						onChange: ( e ) => form.edit( 'digest_day', Number( e.target.value ) ),
					},
					WEEKDAYS.map( ( label, i ) => h( 'option', { key: i + 1, value: i + 1 }, label ) )
				)
			),

			status && status.scheduled_scans && h(
				FieldRow,
				{
					label: __( 'Email me when a scan finds nothing', 'loyal-security' ),
					hint: __( 'When off, a scheduled scan with no new and no open findings is one line in the summary email. With "Critical only" it is left out of the summary and is only in History. Needs Loyal Security Pro 1.12.0 or later.', 'loyal-security' ),
					id: 'ts-notif-scan-clear',
				},
				h( 'input', {
					id: 'ts-notif-scan-clear',
					name: 'scan_clear_email',
					type: 'checkbox',
					checked: form.value( 'scan_clear_email' ),
					onChange: ( e ) => form.edit( 'scan_clear_email', e.target.checked ),
				} )
			),

			h( SaveBar, { card: 'summary', form, label: __( 'Save summary settings', 'loyal-security' ) } )
		),

		/* ---- Repeats of urgent alerts ----------------------------------- */
		h(
			Card,
			{ title: __( 'Repeat follow-ups', 'loyal-security' ) },
			h( 'p', { className: 'ts-notif-intro' },
				__( 'An urgent alert is emailed at once. When the same thing keeps happening, follow-up emails say so.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'Follow-ups', 'loyal-security' ), hint: FOLLOWUPS.find( ( [ id ] ) => id === followup )[ 2 ], id: 'ts-notif-followup' },
				h( Select, { form, name: 'followup', id: 'ts-notif-followup', options: FOLLOWUPS } )
			),
			h( SaveBar, { card: 'followup', form, label: __( 'Save follow-ups', 'loyal-security' ) } )
		),

		/* ---- Administrators' own changes -------------------------------- */
		h(
			Card,
			{ title: __( 'Your own changes', 'loyal-security' ) },
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Changes that you or another administrator make, such as activating a plugin, are reported together.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'Where they are reported', 'loyal-security' ), hint: __( 'Default: their own email.', 'loyal-security' ), id: 'ts-notif-activity-mode' },
				h( Select, { form, name: 'activity_mode', id: 'ts-notif-activity-mode', options: ACTIVITY_MODES } )
			),
			h(
				FieldRow,
				{
					label: __( 'Minutes to wait after the last change', 'loyal-security' ),
					hint: ownInSummary
						? __( 'Not used while these changes go into the summary email. Default 10.', 'loyal-security' )
						: __( 'Default 10. 5 to 60. The email never waits more than 60 minutes after the first change.', 'loyal-security' ),
					id: 'ts-notif-activity-wait',
				},
				h( Field, { form, name: 'activity_wait', type: 'number', id: 'ts-notif-activity-wait', min: 5, max: 60, disabled: ownInSummary } )
			),
			h( SaveBar, { card: 'activity', form, label: __( 'Save own changes', 'loyal-security' ) } )
		),

		/* ---- Quiet hours ----------------------------------------------- */
		h(
			Card,
			{
				title: __( 'Quiet hours', 'loyal-security' ),
				actions: h( Toggle, {
					id: 'ts-notif-quiet-enabled',
					ariaLabel: __( 'Quiet hours', 'loyal-security' ),
					checked: quietOn,
					onChange: ( v ) => form.edit( 'quiet_hours_enabled', v ),
					label: onOff( quietOn ),
				} ),
			},
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Alerts that are not critical wait until quiet hours end, then arrive together. Critical alerts do not wait for quiet hours.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'Quiet from', 'loyal-security' ), hint: __( 'Site time.', 'loyal-security' ), id: 'ts-notif-quiet-start' },
				h( Field, { form, name: 'quiet_start', type: 'time', id: 'ts-notif-quiet-start' } )
			),
			h(
				FieldRow,
				{ label: __( 'Until', 'loyal-security' ), hint: __( 'Site time.', 'loyal-security' ), id: 'ts-notif-quiet-end' },
				h( Field, { form, name: 'quiet_end', type: 'time', id: 'ts-notif-quiet-end' } )
			),
			h( SaveBar, { card: 'quiet', form, label: __( 'Save quiet hours', 'loyal-security' ) } )
		),

		/* ---- Wrong two-factor codes ------------------------------------- */
		h(
			Card,
			{ title: __( 'Wrong two-factor codes', 'loyal-security' ) },
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Several wrong two-factor codes for one account in a short time send an urgent alert.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'Wrong codes before the alert', 'loyal-security' ), hint: __( 'Default 5. 3 to 50. If you raise this number, the main recipient is told by email.', 'loyal-security' ), id: 'ts-notif-factor-tries' },
				h( Field, { form, name: 'factor_tries', type: 'number', id: 'ts-notif-factor-tries', min: 3, max: 50 } )
			),
			h(
				FieldRow,
				{ label: __( 'Counted over, in minutes', 'loyal-security' ), hint: __( 'Default 15. 5 to 60. If you shorten it, the main recipient is told by email.', 'loyal-security' ), id: 'ts-notif-factor-minutes' },
				h( Field, { form, name: 'factor_minutes', type: 'number', id: 'ts-notif-factor-minutes', min: 5, max: 60 } )
			),
			h( SaveBar, { card: 'factor', form, label: __( 'Save two-factor alert', 'loyal-security' ) } )
		),

		/* ---- Attack surge ---------------------------------------------- */
		h(
			Card,
			{ title: __( 'Attack surge alert', 'loyal-security' ) },
			h( 'p', { className: 'ts-notif-intro' },
				__( 'One email at once when many attacks are blocked in a short time.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'Blocked attacks that set it off', 'loyal-security' ), hint: __( 'Default 100. 0 = off.', 'loyal-security' ), id: 'ts-notif-surge' },
				h( Field, { form, name: 'surge_threshold', type: 'number', id: 'ts-notif-surge', min: 0, max: 100000 } )
			),
			h(
				FieldRow,
				{ label: __( 'Counted over, in minutes', 'loyal-security' ), hint: __( 'Default 60. 5 to 1440.', 'loyal-security' ), id: 'ts-notif-surge-minutes' },
				h( Field, { form, name: 'surge_minutes', type: 'number', id: 'ts-notif-surge-minutes', min: 5, max: 1440 } )
			),
			h( SaveBar, { card: 'surge', form, label: __( 'Save surge alert', 'loyal-security' ) } )
		),

		/* ---- Hourly limit ---------------------------------------------- */
		h(
			Card,
			{ title: __( 'Hourly email limit', 'loyal-security' ) },
			h( 'p', { className: 'ts-notif-intro' },
				__( 'The most alert emails one address gets in the period below. Alerts over the limit are not lost: they are held and sent together later. Critical alerts count too.', 'loyal-security' )
			),
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Some places within the limit are kept for critical alerts, so other alert emails stop earlier: 3 places, or half the limit (rounded down) if that is less.', 'loyal-security' )
			),
			h( 'p', { className: 'ts-notif-intro' },
				__( 'Emails caused by your own rules are counted separately, so with your own rules one address can get up to twice the limit.', 'loyal-security' )
			),
			h(
				FieldRow,
				{ label: __( 'Emails per address', 'loyal-security' ), hint: __( '0 = no limit.', 'loyal-security' ), id: 'ts-notif-throttle-max' },
				h( Field, { form, name: 'throttle_max', type: 'number', id: 'ts-notif-throttle-max', min: 0, max: 1000 } )
			),
			h(
				FieldRow,
				{ label: __( 'Period, in minutes', 'loyal-security' ), hint: __( '60 = one hour.', 'loyal-security' ), id: 'ts-notif-throttle-window' },
				h( Field, { form, name: 'throttle_window', type: 'number', id: 'ts-notif-throttle-window', min: 1, max: 1440 } )
			),
			h( SaveBar, { card: 'limit', form, label: __( 'Save limit', 'loyal-security' ) } )
		),

		/* ---- Webhook / incident-routing channels (Loyal Security Pro) ---- */
		h( ProGate, {
			feature: 'notifications.webhook',
			title: __( 'Webhook & incident-routing alerts', 'loyal-security' ),
			bullets: [
				__( 'Slack, Discord or any HTTPS webhook', 'loyal-security' ),
				__( 'PagerDuty (Events API v2) and OpsGenie incident routing', 'loyal-security' ),
				__( 'Per-channel minimum severity', 'loyal-security' ),
			],
		} )
	);
}

/* ==================================================================== *
 * Recipients: who gets which alerts
 * ==================================================================== */

/**
 * The main recipient and the additional ones. Saved together by "Save recipients", so an address that loses alerts is
 * told once and not after every tick.
 */
function RecipientsCard( { form, settings, status, busy, testEmail, testRecipient } ) {
	const mainLevels = form.value( 'main_levels' );
	const mainCategories = form.value( 'main_categories' );
	const recipients = form.value( 'recipients' );

	const categories = status && Array.isArray( status.categories ) ? status.categories : [];
	const failing = ( status && status.failing ) || {};
	const languages = ( status && Array.isArray( status.languages ) ? status.languages : [] ).map( ( l ) => [ l.id, l.label ] );
	const mainAddress = settings.email_to || ( status ? status.admin_email || status.email_to : '' );
	const savedAddresses = FIELDS.recipients.read( settings.recipients ).map( ( r ) => String( r.email ).toLowerCase() );

	const changeList = ( next ) => form.edit( 'recipients', next );
	const changeOne = ( index, patch ) => changeList( recipients.map( ( r, i ) => ( i === index ? { ...r, ...patch } : r ) ) );

	const failNote = ( email ) => {
		const count = Number( failing[ String( email ).toLowerCase() ] || 0 );
		return count > 0 && h( Badge, { tone: 'warning' }, sprintf( /* translators: %s: number of failed emails. */ __( '%s emails to this address failed', 'loyal-security' ), count ) );
	};

	const language = ( id, value, onChange, hint ) => languages.length > 0 && h(
		FieldRow,
		{ label: __( 'Email language', 'loyal-security' ), hint, id },
		h(
			'select',
			{ id, className: 'ts-select', value, onChange: ( e ) => onChange( e.target.value ) },
			languages.map( ( [ code, label ] ) => h( 'option', { key: code, value: code }, label ) )
		)
	);

	const total = 1 + recipients.length;
	const sending = 'email' === busy;

	return h(
		Card,
		{ title: __( 'Recipients', 'loyal-security' ) },
		h( 'p', { className: 'ts-notif-intro' },
			__( 'Send different alerts to different people. An alert that no recipient takes always goes to the main recipient. If email to another recipient keeps failing, critical alerts and warnings are sent to the main recipient instead. When an address stops getting alerts, or gets fewer, it is told by email.', 'loyal-security' )
		),

		h( 'div', { className: 'ts-notif-recipient' },
			h( 'div', { className: 'ts-notif-recipient__head' },
				h( 'strong', { className: 'ts-notif-recipient__title' }, __( 'Main recipient', 'loyal-security' ) ),
				h( 'span', { className: 'ts-notif-recipient__address' }, mainAddress ),
				failNote( mainAddress )
			),
			h(
				FieldRow,
				{ label: __( 'Main recipient email', 'loyal-security' ), hint: __( 'Leave blank to use the admin email address.', 'loyal-security' ), id: 'ts-notif-email-to' },
				h( 'input', {
					id: 'ts-notif-email-to',
					name: 'email_to',
					type: 'email',
					className: 'ts-input',
					value: form.value( 'email_to' ),
					placeholder: status ? status.admin_email || status.email_to : 'admin@example.com',
					onChange: ( e ) => form.edit( 'email_to', e.target.value ),
				} )
			),
			h( 'div', { className: 'ts-notif-recipient__actions ts-notif-test' },
				h( SoftButton, { variant: 'secondary', off: sending, onClick: testEmail },
					h( 'span', { 'aria-hidden': 'true' }, '📤 ' ),
					sending ? __( 'Sending…', 'loyal-security' ) : __( 'Send test email', 'loyal-security' )
				),
				form.isChanged( 'email_to' ) && h( 'span', { className: 'ts-notif-field__hint' }, __( 'The test email goes to the saved address. Save the recipients first to test the new one.', 'loyal-security' ) )
			),
			language(
				'ts-notif-main-language',
				form.value( 'main_language' ),
				( v ) => form.edit( 'main_language', v ),
				__( 'Default: Automatic, which is the person’s WordPress profile language, or else the site’s language.', 'loyal-security' )
			),
			h( RecipientChoices, {
				idBase: 'ts-notif-main',
				levels: mainLevels,
				selected: mainCategories,
				categories,
				onLevels: ( v ) => form.edit( 'main_levels', v ),
				onCategories: ( v ) => form.edit( 'main_categories', v ),
			} )
		),

		recipients.map( ( recipient, i ) => {
			const id = 'ts-notif-recipient-' + ( recipient.id || 'new-' + i );
			const saved = savedAddresses.includes( String( recipient.email ).trim().toLowerCase() );
			return h( 'div', { key: recipient.id || recipient.key, className: 'ts-notif-recipient' },
				h( 'div', { className: 'ts-notif-recipient__head' },
					h( 'input', {
						id,
						type: 'email',
						className: 'ts-input',
						value: recipient.email,
						placeholder: 'name@example.com',
						'aria-label': __( 'Recipient email', 'loyal-security' ),
						onChange: ( e ) => changeOne( i, { email: e.target.value } ),
					} ),
					failNote( recipient.email )
				),
				language( id + '-language', recipient.language || '', ( v ) => changeOne( i, { language: v } ) ),
				h( RecipientChoices, {
					idBase: id,
					levels: recipient.levels || [],
					selected: recipient.categories || [],
					categories,
					onLevels: ( v ) => changeOne( i, { levels: v } ),
					onCategories: ( v ) => changeOne( i, { categories: v } ),
				} ),
				h( 'div', { className: 'ts-notif-recipient__actions' },
					h( Button, {
						variant: 'secondary',
						disabled: ! saved,
						title: saved ? '' : __( 'Save the recipients first.', 'loyal-security' ),
						onClick: () => testRecipient( String( recipient.email ).trim() ),
					}, __( 'Send test email', 'loyal-security' ) ),
					h( Button, {
						variant: 'ghost',
						onClick: () => changeList( recipients.filter( ( r, n ) => n !== i ) ),
					}, __( 'Remove', 'loyal-security' ) )
				)
			);
		} ),

		form.moved( 'recipients' ) && h( 'div', { className: 'ts-notif-moved', role: 'note' },
			h( 'p', null,
				sprintf(
					/* translators: 1: main recipient's address, 2: the other addresses, or "none". */
					__( 'Changed somewhere else. Saved now: main recipient %1$s; others: %2$s. Their alert choices and languages may differ from what you see here too.', 'loyal-security' ),
					mainAddress,
					FIELDS.recipients.read( settings.recipients ).map( ( r ) => r.email ).join( ', ' ) || __( 'none', 'loyal-security' )
				)
			),
			h( 'p', null, __( 'Press “Save recipients” to replace what is saved with what you changed here, or discard your changes.', 'loyal-security' ) ),
			h( Button, { variant: 'secondary', onClick: () => form.discard( 'recipients' ) }, __( 'Discard my changes', 'loyal-security' ) )
		),

		h( SaveBar, { card: 'recipients', form, label: __( 'Save recipients', 'loyal-security' ) },
			h( Button, {
				variant: 'secondary',
				disabled: total >= MAX_RECIPIENTS,
				onClick: () => changeList( [ ...recipients, { key: 'new-' + Date.now(), email: '', levels: [ 'critical' ], categories: [] } ] ),
			}, __( 'Add recipient', 'loyal-security' ) )
		)
	);
}

/** The levels and categories of one recipient. No categories stored means all of them. */
function RecipientChoices( { idBase, levels, selected, categories, onLevels, onCategories } ) {
	const all = ! selected.length;
	const toggle = ( chosen, value, on ) => ( on ? [ ...chosen, value ] : chosen.filter( ( v ) => v !== value ) );
	const box = ( key, checked, onChange, label ) => h(
		'label',
		{ key, className: 'ts-notif-cat', htmlFor: idBase + '-' + key },
		h( 'input', { id: idBase + '-' + key, type: 'checkbox', checked, onChange: ( e ) => onChange( e.target.checked ) } ),
		' ',
		label
	);

	return h(
		Fragment,
		null,
		h( 'fieldset', { className: 'ts-notif-choices' },
			h( 'legend', null, __( 'Gets', 'loyal-security' ) ),
			h( 'div', { className: 'ts-notif-cats' },
				LEVEL_OPTIONS.map( ( [ id, label ] ) => box( 'level-' + id, levels.includes( id ), ( on ) => onLevels( toggle( levels, id, on ) ), label ) )
			)
		),
		h( 'fieldset', { className: 'ts-notif-choices' },
			h( 'legend', null, __( 'About', 'loyal-security' ) ),
			h( 'div', { className: 'ts-notif-cats' },
				box( 'all', all, ( on ) => onCategories( on ? [] : categories.map( ( c ) => c.id ) ), __( 'All categories', 'loyal-security' ) ),
				! all && categories.map( ( c ) => box( 'cat-' + c.id, selected.includes( c.id ), ( on ) => onCategories( toggle( selected, c.id, on ) ), c.label ) )
			)
		)
	);
}
