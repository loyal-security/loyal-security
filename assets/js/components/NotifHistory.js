/**
 * Notifications history: the emails still waiting (with "Send now"), and what was sent, added up by kind of alert.
 * A kind opens into its emails, each with why it was sent and into guidance and actions.
 *
 * Addresses, subjects and details can hold text an attacker chose. They are only ever rendered as text, and set apart
 * with <bdi> so that direction marks in them cannot reorder the words around them.
 */
import { h, useState, useEffect, useRef, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, EmptyState, LoadError, severityTone, ConfirmDialog, confirmAction } from './ui.js';
import { relativeTime, severityLabel } from '../events.js';
import { __, _n, sprintf } from '../i18n.js';

/**
 * Kinds that ask before they are muted: the safety and protected types of Modules/Notifications/Registry.php. The server
 * says so itself (`safety`); this list is for an answer without it, from the earlier files during an update.
 */
const SAFETY_TYPES = new Set( [
	'attack.surge',
	'audit.log.cleared',
	'audit.option.critical',
	'audit.option.suspicious',
	'audit.tamper_detected',
	'auth.2fa.disabled',
	'auth.2fa.failed',
	'firewall.disabled',
	'hardening.login_url.disabled',
	'hardening.reverted',
	'integrity.changed',
	'intel.travel.detected',
	'monitoring.site.down',
	'monitoring.site.recovered',
	'scan.finding',
	'scanner.vuln_autoupdate_blocked',
	'sentinel.action.queued',
	'settings.protection_weakened',
	'threatintel.vuln.found',
	'under_attack.enabled',
	'wp.app_password.created',
	'wp.plugin.deactivated',
	'wp.user.admin_created',
	'wp.user.role',
] );

const CHANNEL_LABELS = {
	email:     __( 'Email', 'loyal-security' ),
	webhook:   __( 'Webhook', 'loyal-security' ),
	pagerduty: __( 'PagerDuty', 'loyal-security' ),
	opsgenie:  __( 'OpsGenie', 'loyal-security' ),
};

const STATUS_META = {
	sent:    { tone: 'success', label: __( 'Sent', 'loyal-security' ) },
	failed:  { tone: 'danger',  label: __( 'Failed', 'loyal-security' ) },
	skipped: { tone: 'neutral', label: __( 'Not emailed', 'loyal-security' ) },
};

const PERIODS = [
	[ 7,   __( 'Last 7 days', 'loyal-security' ) ],
	[ 30,  __( 'Last 30 days', 'loyal-security' ) ],
	[ 90,  __( 'Last 90 days', 'loyal-security' ) ],
	[ 365, __( 'Last 365 days', 'loyal-security' ) ],
];

const NO_FILTERS = { days: 30, status: '', category: '', recipient: '', channel: '', page: 1 };
const GROUPS_PER_PAGE = 25;
const ROWS_PER_PAGE = 10;
const WAITING_PER_PAGE = 20;

/* ---------------------------------------------------------------- small helpers */

/** A value from the server as text; anything that is not a string or a number is nothing. */
const str = ( value ) => ( 'string' === typeof value || 'number' === typeof value ? String( value ) : '' );

function num( value ) {
	const n = Number( value ) || 0;
	try {
		return n.toLocaleString( document.documentElement.lang || 'en-US' );
	} catch ( e ) {
		return String( n );
	}
}

/** Unix seconds as the UTC string that relativeTime() reads. */
const utc = ( at ) => ( Number( at ) > 0 ? new Date( Number( at ) * 1000 ).toISOString().slice( 0, 19 ).replace( 'T', ' ' ) : '' );

const idPart = ( value ) => String( value ).replace( /[^a-zA-Z0-9_-]/g, '-' );

/** Only the values that are set, in this order. */
function params( values ) {
	const out = {};
	Object.keys( values ).forEach( ( key ) => {
		if ( '' !== values[ key ] && undefined !== values[ key ] ) {
			out[ key ] = values[ key ];
		}
	} );
	return out;
}

/** A list from the server. A newer answer wins over an older one that arrives late; no list is an error, never "empty". */
function useList( path, query, version ) {
	const [ state, setState ] = useState( { data: null, error: '' } );
	const latest = useRef( 0 );

	const load = () => {
		const mine = ++latest.current;
		setState( ( s ) => ( { data: s.data, error: '' } ) );
		api.get( path, query ).then(
			( data ) => {
				if ( mine !== latest.current ) return;
				if ( data && Array.isArray( data.items ) ) {
					setState( { data, error: '' } );
				} else {
					setState( { data: null, error: __( 'The server’s answer could not be read.', 'loyal-security' ) } );
				}
			},
			( e ) => {
				if ( mine === latest.current ) setState( { data: null, error: e.message } );
			}
		);
	};

	useEffect( () => {
		load();
	}, [ JSON.stringify( query ), version ] );

	return { data: state.data, error: state.error, reload: load };
}

function Pager( { page, total, perPage, onPage } ) {
	const pages = Math.max( 1, Math.ceil( ( Number( total ) || 0 ) / perPage ) );
	if ( pages < 2 && page < 2 ) return null;
	return h( 'div', { className: 'ts-pager' },
		h( Button, { disabled: page <= 1, onClick: () => onPage( page - 1 ) }, __( '‹ Prev', 'loyal-security' ) ),
		h( 'span', null, sprintf( /* translators: 1: current page, 2: number of pages. */ __( 'Page %1$s / %2$s', 'loyal-security' ), page, pages ) ),
		h( Button, { disabled: page >= pages, onClick: () => onPage( page + 1 ) }, __( 'Next ›', 'loyal-security' ) )
	);
}

/** A button that opens and closes what `controls` names. */
function Expander( { open, controls, show, hide, subject, describedBy, onToggle } ) {
	return h(
		'button',
		{
			type: 'button',
			className: 'ts-btn ts-btn--default ts-nh-expand',
			'aria-expanded': open ? 'true' : 'false',
			'aria-controls': open ? controls : undefined,
			'aria-describedby': describedBy,
			'aria-label': `${ open ? hide : show }: ${ subject }`,
			onClick: onToggle,
		},
		open ? hide : show
	);
}

/* ---------------------------------------------------------------- why an alert was sent */

function collectedWhy( type ) {
	switch ( type ) {
		case 'notifications.summary':
			return __( 'Why: this is your summary: things that need no action, sent together.', 'loyal-security' );
		case 'notifications.activity':
			return __( 'Why: changes made by a signed-in administrator, sent as one email.', 'loyal-security' );
		case 'notifications.followup':
			return __( 'Why: repeats of an alert you already got, counted together.', 'loyal-security' );
		case 'notifications.held':
			return __( 'Why: these alerts had to wait, for the hourly email limit or after a failed send.', 'loyal-security' );
		case 'notifications.digest':
			return __( 'Why: these alerts waited for your quiet hours to end.', 'loyal-security' );
		case 'notifications.recipient_changed':
			return __( 'Why: alerts to this address were reduced or turned off, so it was told.', 'loyal-security' );
		case 'notifications.test':
			return __( 'Why: somebody sent a test email.', 'loyal-security' );
		default:
			return '';
	}
}

/**
 * The "why" line of an email, with a way to the rule that decided.
 *
 * @param {Object} props.item A history row, or the latest row of a group.
 */
function Why( { type, item, goToTab } ) {
	const rule = str( item.rule );
	if ( rule ) {
		return h( 'p', { className: 'ts-nh-why' },
			h( 'bdi', null, sprintf( /* translators: %s: name of the owner's notification rule. */ __( 'Why: your rule “%s” decided this.', 'loyal-security' ), rule ) ),
			' ',
			h( 'button', {
				type: 'button',
				className: 'ts-nh-link',
				'aria-label': `${ __( 'My rules', 'loyal-security' ) }: ${ rule }`,
				onClick: () => goToTab( 'rules' ),
			}, __( 'My rules', 'loyal-security' ) )
		);
	}
	let text = collectedWhy( type );
	if ( ! text && 'skipped' === item.status ) {
		text = str( item.summary )
			? sprintf( /* translators: %s: why it was not emailed. */ __( 'Why: %s', 'loyal-security' ), str( item.summary ) )
			: __( 'Why: it was not emailed.', 'loyal-security' );
	} else if ( ! text && item.channel && 'email' !== item.channel ) {
		text = __( 'Why: your channel settings send alerts like this one there.', 'loyal-security' );
	} else if ( ! text ) {
		text = __( 'Why: your alert settings send this kind of alert. None of your rules decided it.', 'loyal-security' );
	}
	return h( 'p', { className: 'ts-nh-why' }, text );
}

/* ==================================================================== *
 * Waiting to be sent
 * ==================================================================== */

function waitingTitle( item, current ) {
	switch ( item.kind ) {
		case 'followup': return __( 'Repeats of an earlier alert', 'loyal-security' );
		case 'activity': return __( 'Your recent changes', 'loyal-security' );
		case 'digest': return __( 'Next summary', 'loyal-security' );
		case 'rule_summary':
			return str( item.rule )
				? sprintf( /* translators: %s: name of the owner's notification rule. */ __( 'Summary of your rule “%s”', 'loyal-security' ), str( item.rule ) )
				: __( 'Summary of one of your rules', 'loyal-security' );
		case 'held': return __( 'Alerts held by the hourly limit', 'loyal-security' );
		case 'retry': return __( 'Alerts that could not be sent', 'loyal-security' );
		case 'quiet': return __( 'Alerts held during quiet hours', 'loyal-security' );
		case 'burst': return __( 'Protections switched back', 'loyal-security' );
		case 'scan': return __( 'Scan report', 'loyal-security' );
		// Somebody who is still a recipient (alerts switched off, say) is not an old address.
		case 'last': return current ? __( 'Notice about a change to the alerts', 'loyal-security' ) : __( 'Last alert to an old address', 'loyal-security' );
		default: return __( 'Waiting email', 'loyal-security' );
	}
}

function waitingReason( reason, current ) {
	switch ( reason ) {
		case 'followup': return __( 'Repeats are counted and sent together.', 'loyal-security' );
		case 'activity': return __( 'Goes shortly after your last change.', 'loyal-security' );
		case 'summary': return __( 'Waits for your summary time.', 'loyal-security' );
		case 'rule_summary': return __( 'Waits for the time set in the rule.', 'loyal-security' );
		case 'hourly_limit': return __( 'The hourly email limit was reached. Nothing is lost.', 'loyal-security' );
		case 'send_failed': return __( 'Sending failed. It is kept and tried again.', 'loyal-security' );
		case 'quiet_hours': return __( 'Waits for quiet hours to end.', 'loyal-security' );
		case 'burst': return __( 'Collected for a short while, then sent as one email.', 'loyal-security' );
		case 'scan': return __( 'Goes when the scan has finished.', 'loyal-security' );
		case 'last_alert': return current
			? __( 'Tells this address that its alerts were turned off or reduced.', 'loyal-security' )
			: __( 'Tells an old address that it no longer gets these alerts.', 'loyal-security' );
		default: return '';
	}
}

function whyNotNow( item ) {
	if ( item.can_send ) return '';
	if ( item.sending ) return __( 'It is being sent right now.', 'loyal-security' );
	if ( 'last' === item.bucket ) return __( 'This one goes by itself.', 'loyal-security' );
	return __( 'It cannot be sent while email notifications are switched off.', 'loyal-security' );
}

/** What the server says about a send-now: toast kind and message. */
function sendOutcome( answer ) {
	const next = str( answer && answer.retry_text );
	switch ( answer && answer.result ) {
		case 'sent':
			return [ 'success', __( 'The email was sent.', 'loyal-security' ) ];
		case 'failed':
			return [ 'error', __( 'The email could not be sent. It is kept and tried again.', 'loyal-security' ) ];
		case 'busy':
			return [ 'info', __( 'It is already being sent.', 'loyal-security' ) ];
		case 'nothing':
			return [ 'info', __( 'It had already gone. Nothing was waiting.', 'loyal-security' ) ];
		default:
			if ( 'quiet_hours' === ( answer && answer.reason ) ) {
				return [ 'info', sprintf( /* translators: %s: date and time. */ __( 'Not sent yet: quiet hours are on. Next try: %s. Nothing was lost.', 'loyal-security' ), next ) ];
			}
			return [ 'info', sprintf( /* translators: %s: date and time. */ __( 'Not sent yet: the hourly email limit is reached. Next try: %s. Nothing was lost.', 'loyal-security' ), next ) ];
	}
}

function WaitingItem( { item, current, sending, onSend } ) {
	const [ open, setOpen ] = useState( false );
	const title = waitingTitle( item, current );
	const to = str( item.recipient );
	const listId = 'ts-nh-lines-' + idPart( item.bucket + '-' + to );
	const entries = Array.isArray( item.entries ) ? item.entries : [];
	const blocked = ! item.can_send || sending;

	return h(
		'li',
		{ className: 'ts-nh-wait' },
		h( 'div', { className: 'ts-nh-main' },
			h( 'h3', { className: 'ts-nh-title' },
				h( 'span', null, title ),
				h( Badge, { tone: severityTone( item.severity ) }, severityLabel( item.severity ) )
			),
			h( 'div', { className: 'ts-nh-meta' },
				h( 'span', null, __( 'To:', 'loyal-security' ), ' ', h( 'bdi', null, to ) ),
				h( 'span', null, sprintf( /* translators: %s: number of alerts. */ _n( '%s alert', '%s alerts', item.events, 'loyal-security' ), num( item.events ) ) ),
				h( 'span', null, sprintf( /* translators: %s: date and time. */ __( 'Due: %s', 'loyal-security' ), str( item.due_text ) ) )
			),
			h( 'p', { className: 'ts-nh-why' },
				h( 'span', null, waitingReason( item.reason, current ) ),
				item.attempts > 0 && h( 'span', null, ' ' + sprintf( /* translators: %s: number of attempts. */ _n( '%s failed try so far.', '%s failed tries so far.', item.attempts, 'loyal-security' ), num( item.attempts ) ) ),
				! item.can_send && h( 'span', null, ' ' + whyNotNow( item ) )
			)
		),
		h( 'div', { className: 'ts-nh-actions' },
			// aria-disabled, not disabled: a disabled button drops the focus.
			h( 'button', {
				type: 'button',
				className: 'ts-btn ts-btn--secondary' + ( blocked ? ' is-disabled' : '' ),
				'aria-disabled': blocked ? 'true' : undefined,
				'aria-label': `${ __( 'Send now', 'loyal-security' ) }: ${ title }, ${ to }`,
				onClick: ( e ) => ! blocked && onSend( item, e.currentTarget ),
			}, sending ? __( 'Sending…', 'loyal-security' ) : __( 'Send now', 'loyal-security' ) ),
			h( Expander, {
				open,
				controls: listId,
				show: __( 'Show what is in it', 'loyal-security' ),
				hide: __( 'Hide the list', 'loyal-security' ),
				subject: `${ title }, ${ to }`,
				onToggle: () => setOpen( ! open ),
			} )
		),
		open && h( 'div', { className: 'ts-nh-panel', id: listId },
			h( 'ul', { className: 'ts-nh-lines' },
				entries.map( ( line, i ) => h( 'li', { key: i },
					h( 'strong', null, h( 'bdi', null, str( line.title ) ) ),
					line.hits > 1 && h( 'span', null, ' ' + sprintf( /* translators: %s: number of times. */ __( '× %s', 'loyal-security' ), num( line.hits ) ) ),
					str( line.detail ) && h( 'div', null, h( 'bdi', null, str( line.detail ) ) ),
					h( 'div', { className: 'ts-nh-meta' }, h( 'span', null, str( line.at_text ) ) )
				) )
			),
			item.more > 0 && h( 'p', { className: 'ts-nh-why' }, sprintf( /* translators: %s: number of further entries not listed. */ __( 'and %s more', 'loyal-security' ), num( item.more ) ) )
		)
	);
}

function WaitingCard( { store, settings, status, version, onChanged } ) {
	const [ page, setPage ] = useState( 1 );
	const [ sending, setSending ] = useState( '' );
	const [ notice, setNotice ] = useState( '' );
	const busy = useRef( false );
	const pressed = useRef( null );
	const { data, error, reload } = useList( '/notifications/waiting', { page, per_page: WAITING_PER_PAGE }, version );

	// The button that was pressed may be gone with its email; the focus then goes to the card instead of nowhere.
	useEffect( () => {
		const button = pressed.current;
		if ( ! button || ! data ) return;
		pressed.current = null;
		const card = document.getElementById( 'ts-notif-waiting' );
		if ( card && ! button.isConnected ) card.focus();
	}, [ data ] );

	// A page that emptied leads back to the first.
	useEffect( () => {
		if ( data && ! data.items.length && page > 1 ) setPage( 1 );
	}, [ data ] );

	const send = async ( item, button ) => {
		if ( busy.current ) return;
		busy.current = true;
		setSending( item.bucket + '|' + item.recipient );
		setNotice( '' );
		let outcome;
		try {
			outcome = sendOutcome( await api.post( '/notifications/send-now', { bucket: item.bucket, recipient: item.recipient } ) );
		} catch ( e ) {
			outcome = [ 'error', e.message ];
		}
		store.toast( outcome[ 1 ], outcome[ 0 ] );
		setNotice( outcome[ 1 ] );
		setSending( '' );
		busy.current = false;
		pressed.current = button;
		onChanged();
	};

	const off = false === settings.enabled || false === settings.email_enabled;
	// Each address of a list in the main setting is a recipient as much as the list is.
	const recipients = knownRecipients( settings, status ).flatMap( ( a ) => [ a, ...a.split( ',' ) ] ).map( ( a ) => a.trim().toLowerCase() );

	return h(
		Card,
		{ title: __( 'Waiting to be sent', 'loyal-security' ), id: 'ts-notif-waiting' },
		off && h( 'p', { className: 'ts-notif-intro' }, __( 'Email notifications are switched off, so nothing is emailed or recorded.', 'loyal-security' ) ),
		h( 'p', { className: 'screen-reader-text', role: 'status' }, notice ),
		error
			? h( LoadError, { message: error, onRetry: reload } )
			: ! data
				? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
				: ! data.items.length
					? h( 'p', { className: 'ts-notif-intro' }, __( 'Nothing is waiting to be sent.', 'loyal-security' ) )
					: h( Fragment, null,
						h( 'ul', { className: 'ts-nh-list' },
							data.items.map( ( item ) => h( WaitingItem, {
								key: item.bucket + '|' + item.recipient,
								item,
								current: recipients.includes( str( item.recipient ).trim().toLowerCase() ),
								sending: sending === item.bucket + '|' + item.recipient,
								onSend: send,
							} ) )
						),
						h( Pager, { page, total: data.total, perPage: WAITING_PER_PAGE, onPage: setPage } )
					)
	);
}

/* ==================================================================== *
 * One kind of alert, opened
 * ==================================================================== */

function HistoryRow( { row, store, goToTab } ) {
	const [ open, setOpen ] = useState( false );
	const guide = row.guide || {};
	const title = str( guide.title ) || str( row.subject ) || __( 'Alert', 'loyal-security' );
	const status = STATUS_META[ row.status ] || { tone: 'neutral', label: str( row.status ) };
	const channel = str( row.channel );
	const detailId = 'ts-nh-detail-' + idPart( row.id );
	const metaId = 'ts-nh-meta-' + idPart( row.id );

	return h(
		'li',
		{ className: 'ts-nh-row' },
		h( 'div', { className: 'ts-nh-head' },
			h( 'div', { className: 'ts-nh-main' },
				h( 'h4', { className: 'ts-nh-title' },
					guide.icon && h( 'span', { 'aria-hidden': 'true' }, str( guide.icon ) ),
					h( 'bdi', null, title ),
					h( Badge, { tone: status.tone }, status.label )
				),
				h( 'div', { className: 'ts-nh-meta', id: metaId },
					h( 'span', { title: str( row.created_at ) + ' UTC' }, relativeTime( row.created_at ) ),
					str( row.recipient ) && h( 'span', null, __( 'To:', 'loyal-security' ), ' ', h( 'bdi', null, str( row.recipient ) ) ),
					channel && 'email' !== channel && h( 'span', null, CHANNEL_LABELS[ channel ] || channel )
				),
				h( Why, { type: row.event_type, item: row, goToTab } )
			),
			h( Expander, {
				open,
				controls: detailId,
				show: __( 'Details', 'loyal-security' ),
				hide: __( 'Hide details', 'loyal-security' ),
				subject: title,
				describedBy: metaId,
				onToggle: () => setOpen( ! open ),
			} )
		),
		open && h( 'div', { id: detailId }, h( GuideDetail, { row, guide, store } ) )
	);
}

function GroupPanel( { id, group, filters, version, store, goToTab, muted, onMute, onUnmute } ) {
	const [ page, setPage ] = useState( 1 );
	const { data, error, reload } = useList( '/notifications/history', params( {
		type: str( group.type ),
		days: filters.days,
		page,
		per_page: ROWS_PER_PAGE,
		status: filters.status,
		recipient: filters.recipient,
		channel: filters.channel,
	} ), version );
	// Summaries, test emails and the like are not a kind of alert that can be muted.
	const mutable = 0 !== str( group.type ).indexOf( 'notifications.' );

	return h(
		'div',
		{ className: 'ts-nh-panel', id },
		mutable && h( 'div', { className: 'ts-nh-actions' },
			muted
				? h( Fragment, null,
					h( Button, { key: 'mute', onClick: onUnmute }, __( 'Un-mute this alert type', 'loyal-security' ) ),
					h( 'span', { key: 'note', className: 'ts-nh-why' }, __( 'Muted: you get no email for this kind of alert unless one of your own rules asks for it.', 'loyal-security' ) )
				)
				: h( Fragment, null,
					h( Button, { key: 'mute', onClick: onMute, title: __( 'No email or channel alert for this type, unless one of your own rules asks for it', 'loyal-security' ) }, __( 'Mute this alert type', 'loyal-security' ) )
				)
		),
		error
			? h( LoadError, { message: error, onRetry: reload } )
			: ! data
				? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
				: ! data.items.length
					? h( 'p', { className: 'ts-notif-intro' }, __( 'Nothing matches these filters', 'loyal-security' ) )
					: h( Fragment, null,
						h( 'ul', { className: 'ts-nh-list' },
							data.items.map( ( row ) => h( HistoryRow, { key: row.id, row, store, goToTab } ) )
						),
						h( Pager, { page, total: data.total, perPage: ROWS_PER_PAGE, onPage: setPage } )
					)
	);
}

function GroupItem( { group, open, onToggle, isMuted, panel, goToTab } ) {
	const title = str( group.title ) || __( 'Alert', 'loyal-security' );
	const latest = group.latest || {};
	const id = 'ts-nh-group-' + idPart( str( group.type ) );

	return h(
		'li',
		{ className: 'ts-nh-group' },
		h( 'div', { className: 'ts-nh-head' },
			h( 'div', { className: 'ts-nh-main' },
				h( 'h3', { className: 'ts-nh-title' },
					h( 'bdi', null, title ),
					group.count > 1 && h( 'span', { className: 'ts-nh-count' }, sprintf( /* translators: %s: number of times. */ __( '× %s', 'loyal-security' ), num( group.count ) ) ),
					h( Badge, { tone: severityTone( group.severity ) }, severityLabel( group.severity ) ),
					isMuted && h( Badge, { tone: 'neutral' }, __( 'Muted', 'loyal-security' ) ),
					group.failed > 0 && h( Badge, { tone: 'danger' }, sprintf( /* translators: %s: number of emails that failed. */ __( '%s failed', 'loyal-security' ), num( group.failed ) ) )
				),
				h( 'div', { className: 'ts-nh-meta' },
					h( 'span', null, str( group.category_label ) ),
					h( 'span', { title: str( group.last_text ) }, relativeTime( utc( group.last_at ) ) ),
					h( 'span', null, sprintf( /* translators: %s: number of emails. */ _n( '%s email', '%s emails', group.emails, 'loyal-security' ), num( group.emails ) ) ),
					str( latest.recipient ) && h( 'span', null, __( 'Latest to:', 'loyal-security' ), ' ', h( 'bdi', null, str( latest.recipient ) ) ),
					str( latest.channel ) && 'email' !== latest.channel && h( 'span', null, CHANNEL_LABELS[ latest.channel ] || str( latest.channel ) )
				),
				h( Why, { type: str( group.type ), item: latest, goToTab } )
			),
			h( Expander, {
				open,
				controls: id,
				show: __( 'Show', 'loyal-security' ),
				hide: __( 'Hide', 'loyal-security' ),
				subject: title,
				onToggle,
			} )
		),
		open && panel( id )
	);
}

/* ==================================================================== *
 * History tab
 * ==================================================================== */

function knownRecipients( settings, status ) {
	// A list in the main setting is one value in the history, so it is one choice here, exactly as stored.
	const main = str( settings.email_to ) || str( status && status.email_to );
	const others = Array.isArray( settings.recipients ) ? settings.recipients.map( ( r ) => str( r && r.email ).trim() ) : [];
	const seen = new Set();
	return [ main ].concat( others ).filter( ( a ) => {
		const key = a.toLowerCase();
		if ( ! a || seen.has( key ) ) return false;
		seen.add( key );
		return true;
	} );
}

function Filter( { id, label, value, options, onChange } ) {
	return h( 'div', null,
		h( 'label', { htmlFor: id }, label ),
		h( 'select', { id, name: id.replace( /-/g, '_' ), className: 'ts-select', value, onChange: ( e ) => onChange( e.target.value ) },
			options.map( ( [ optionValue, optionLabel ] ) => h( 'option', { key: optionValue, value: optionValue }, optionLabel ) )
		)
	);
}

export function HistoryTab( { store, settings, status, muted, onMute, onUnmute, goToTab, reloadStatus } ) {
	const [ filters, setFilters ] = useState( NO_FILTERS );
	const [ openType, setOpenType ] = useState( null );
	const [ version, setVersion ] = useState( 0 );
	const [ confirmClear, setConfirmClear ] = useState( false );
	const [ clearing, setClearing ] = useState( false );
	const [ confirmMute, setConfirmMute ] = useState( null );
	// Until the counters are read again (or if they cannot be), they still hold the old number.
	const [ cleared, setCleared ] = useState( false );
	const changed = () => setVersion( ( v ) => v + 1 );
	const { data, error, reload } = useList( '/notifications/history/groups', params( {
		days: filters.days,
		page: filters.page,
		per_page: GROUPS_PER_PAGE,
		status: filters.status,
		category: filters.category,
		recipient: filters.recipient,
		channel: filters.channel,
	} ), version );

	const setFilter = ( patch ) => {
		setOpenType( null );
		setFilters( { ...filters, page: 1, ...patch } );
	};

	const clearHistory = async () => {
		setClearing( true );
		try {
			await api.post( '/notifications/history/clear', {} );
			store.toast( __( 'Notification history cleared.', 'loyal-security' ), 'success' );
			setCleared( true );
			reloadStatus();
			setFilter( {} );
			changed();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setClearing( false );
			setConfirmClear( false );
		}
	};

	const askMute = ( group ) => {
		if ( 'boolean' === typeof group.safety ? group.safety : SAFETY_TYPES.has( group.type ) ) {
			setConfirmMute( group );
		} else {
			onMute( group.type );
		}
	};

	const counts = ( data && data.counts ) || {};
	const perCategory = counts.categories || {};
	const categories = status && Array.isArray( status.categories ) ? status.categories : [];
	const narrowed = !! ( filters.status || filters.category || filters.recipient || filters.channel );
	const hasHistory = ! cleared && !! ( status && status.history_count );

	const nothing = () => {
		if ( narrowed ) {
			return h( Fragment, null,
				h( EmptyState, { icon: '🔎', title: __( 'Nothing matches these filters', 'loyal-security' ) } ),
				h( 'div', { className: 'ts-nh-center' }, h( Button, { onClick: () => setFilter( NO_FILTERS ) }, __( 'Reset filters', 'loyal-security' ) ) )
			);
		}
		if ( hasHistory ) {
			return h( Fragment, null,
				h( EmptyState, { icon: '🔔', title: sprintf( /* translators: %s: number of days. */ __( 'Nothing in the last %s days', 'loyal-security' ), filters.days ) } ),
				filters.days < 365 && h( 'div', { className: 'ts-nh-center' }, h( Button, { onClick: () => setFilter( { days: 365 } ) }, __( 'Show the last 365 days', 'loyal-security' ) ) )
			);
		}
		return h( EmptyState, { icon: '🔔', title: __( 'No notifications yet', 'loyal-security' ), hint: __( 'Alerts you receive will be listed here so you can review and act on them.', 'loyal-security' ) } );
	};

	return h(
		Fragment,
		null,
		h( WaitingCard, { store, settings, status, version, onChanged: changed } ),
		h(
			Card,
			{
				title: __( 'Alert history', 'loyal-security' ),
				actions: hasHistory || ( data && data.total )
					? h( Button, { variant: 'ghost', disabled: clearing, onClick: () => setConfirmClear( true ) }, clearing ? h( Spinner, null ) : __( '🗑 Clear history', 'loyal-security' ) )
					: null,
			},
			h( 'p', { className: 'ts-notif-intro' }, sprintf(
				/* translators: %s: name of the plugin, or the white-label name. */
				__( 'What %s sent or tried to send, added up by kind of alert. Open a line to see each email, why you got it and what to do.', 'loyal-security' ),
				( window.LoyalSecurity && window.LoyalSecurity.brand_name ) || __( 'Loyal Security', 'loyal-security' )
			) ),
			false === settings.history_enabled && h( 'p', { className: 'ts-notif-intro' }, __( 'Notification history is switched off: new alerts are not recorded here.', 'loyal-security' ) ),
			h( 'div', { className: 'ts-nh-filters' },
				h( Filter, { id: 'ts-notif-hist-days', label: __( 'Period', 'loyal-security' ), value: filters.days, options: PERIODS, onChange: ( v ) => setFilter( { days: Number( v ) } ) } ),
				h( Filter, {
					id: 'ts-notif-hist-status',
					label: __( 'Status', 'loyal-security' ),
					value: filters.status,
					options: [ [ '', __( 'Any status', 'loyal-security' ) ] ].concat( Object.keys( STATUS_META ).map( ( s ) => [ s, STATUS_META[ s ].label ] ) ),
					onChange: ( v ) => setFilter( { status: v } ),
				} ),
				h( Filter, {
					id: 'ts-notif-hist-category',
					label: __( 'Category', 'loyal-security' ),
					value: filters.category,
					options: [ [ '', __( 'All categories', 'loyal-security' ) ] ].concat( categories.map( ( c ) => [ c.id, perCategory[ c.id ] ? `${ str( c.label ) } (${ num( perCategory[ c.id ] ) })` : str( c.label ) ] ) ),
					onChange: ( v ) => setFilter( { category: v } ),
				} ),
				h( Filter, {
					id: 'ts-notif-hist-recipient',
					label: __( 'Recipient', 'loyal-security' ),
					value: filters.recipient,
					options: [ [ '', __( 'All recipients', 'loyal-security' ) ] ].concat( knownRecipients( settings, status ).map( ( a ) => [ a, a ] ) ),
					onChange: ( v ) => setFilter( { recipient: v } ),
				} ),
				// Pro adds the other channels; without it there is only email.
				status && status.scheduled_scans && h( Filter, {
					id: 'ts-notif-hist-channel',
					label: __( 'Channel', 'loyal-security' ),
					value: filters.channel,
					options: [ [ '', __( 'All channels', 'loyal-security' ) ] ].concat( Object.keys( CHANNEL_LABELS ).map( ( c ) => [ c, CHANNEL_LABELS[ c ] ] ) ),
					onChange: ( v ) => setFilter( { channel: v } ),
				} )
			),
			error
				? h( LoadError, { message: error, onRetry: reload } )
				: ! data
					? h( 'div', { className: 'ts-loading' }, h( Spinner, null ) )
					: ! data.items.length
						? nothing()
						: h( Fragment, null,
							h( 'p', { className: 'ts-nh-why' }, sprintf(
								/* translators: 1: emails sent, 2: emails that failed, 3: alerts not emailed. */
								__( 'In this list: %1$s sent, %2$s failed, %3$s not emailed.', 'loyal-security' ),
								num( counts.sent ), num( counts.failed ), num( counts.skipped )
							) ),
							data.truncated && h( 'p', { className: 'ts-nh-why' }, sprintf( /* translators: %s: number of history entries. */ __( 'Only the newest %s entries are added up. Choose a shorter period to see all of it.', 'loyal-security' ), num( data.scanned ) ) ),
							h( 'ul', { className: 'ts-nh-list' },
								data.items.map( ( group ) => h( GroupItem, {
									key: group.type,
									group,
									goToTab,
									open: openType === group.type,
									onToggle: () => setOpenType( openType === group.type ? null : group.type ),
									isMuted: muted.includes( group.type ),
									panel: ( id ) => h( GroupPanel, {
										id,
										group,
										filters,
										version,
										store,
										goToTab,
										muted: muted.includes( group.type ),
										onMute: () => askMute( group ),
										onUnmute: () => onUnmute( group.type ),
									} ),
								} ) )
							),
							h( Pager, { page: filters.page, total: data.total, perPage: GROUPS_PER_PAGE, onPage: ( page ) => setFilter( { page } ) } )
						)
		),
		h( ConfirmDialog, {
			open: confirmClear,
			title: __( 'Clear notification history?', 'loyal-security' ),
			message: __( 'Permanently deletes every record in the history. Alerts still waiting to be sent are not affected. This cannot be undone.', 'loyal-security' ),
			confirmLabel: __( 'Clear History', 'loyal-security' ),
			busy: clearing,
			onCancel: () => setConfirmClear( false ),
			onConfirm: clearHistory,
		} ),
		h( ConfirmDialog, {
			open: !! confirmMute,
			title: __( 'Mute a safety alert?', 'loyal-security' ),
			message: confirmMute
				? sprintf( /* translators: %s: name of the alert. */ __( '“%s” warns you about something that can put your site at risk. If you mute it, you get no email for it, unless one of your own rules asks for it. It is still recorded in the Audit Log.', 'loyal-security' ), str( confirmMute.title ) )
				: '',
			// Muting a safety alert is reported to the main recipient, while alerts are being emailed.
			consequence: settings.enabled && settings.email_enabled ? __( 'The main recipient is told about this by email.', 'loyal-security' ) : undefined,
			confirmLabel: __( 'Mute anyway', 'loyal-security' ),
			onCancel: () => setConfirmMute( null ),
			onConfirm: () => {
				const type = confirmMute.type;
				setConfirmMute( null );
				onMute( type );
			},
		} )
	);
}

/* ==================================================================== *
 * Guidance of one email
 * ==================================================================== */

/**
 * Return the label for the false-positive whitelist button given an event type + raw context,
 * or null when no automated whitelist action is available for that type.
 */
function fpButtonLabel( eventType, context ) {
	const ctx = context || {};
	switch ( eventType ) {
		case 'http.ajax.nopriv':
			return ctx.action ? sprintf( /* translators: %s: AJAX action name. */ __( 'Whitelist AJAX action "%s"', 'loyal-security' ), ctx.action ) : null;
		case 'waf.block':
		case 'waf.bruteforce':
		case 'waf.ddos':
		case 'waf.ratelimit':
		case 'waf.bot.block':
			return ctx.ip ? sprintf( /* translators: %s: IP address. */ __( 'Whitelist IP %s', 'loyal-security' ), ctx.ip ) : null;
		default:
			return null;
	}
}

function fpWhitelistedLabel( fp ) {
	if ( ! fp ) return null;
	switch ( fp.action ) {
		case 'whitelisted_ajax_action':
			return sprintf( /* translators: %s: AJAX action name. */ __( '✅ AJAX action "%s" is whitelisted — future calls won’t trigger alerts.', 'loyal-security' ), fp.value );
		case 'whitelisted_ip':
			return sprintf( /* translators: %s: IP address. */ __( '✅ IP %s is whitelisted — it bypasses all firewall checks.', 'loyal-security' ), fp.value );
		default:
			return __( '✅ Whitelisted.', 'loyal-security' );
	}
}

/**
 * The expandable body for one history row: plain-language guidance + facts + actions.
 */
function GuideDetail( { row, guide, store } ) {
	const facts = Array.isArray( guide.facts ) ? guide.facts : [];
	const fixes = Array.isArray( guide.fix ) ? guide.fix : [];

	const [ fpResult,  setFpResult  ] = useState( row.false_positive || null );
	const [ fpBusy,    setFpBusy    ] = useState( false );

	const ctx    = row.context || {};
	const fpLabel = fpResult ? null : fpButtonLabel( row.event_type, ctx );

	const handleFalsePositive = async () => {
		// An allow-listed address is never stopped or reported again, so that one asks first. The other action is a plain
		// "do not report this AJAX call".
		if ( 'http.ajax.nopriv' !== row.event_type && ! await confirmAction(
			sprintf( /* translators: %s: IP address. */ __( '%s will bypass all firewall checks: attacks from it are no longer blocked or reported.', 'loyal-security' ), ctx.ip ),
			{ title: __( 'Whitelist this address?', 'loyal-security' ), confirmLabel: __( 'Whitelist anyway', 'loyal-security' ) }
		) ) {
			return;
		}
		setFpBusy( true );
		try {
			const res = await api.post( '/notifications/false-positive', {
				event_type: row.event_type,
				context:    ctx,
			} );
			setFpResult( res );
			if ( store ) {
				store.toast( res.description || __( 'Whitelisted.', 'loyal-security' ), 'success' );
			}
		} catch ( e ) {
			if ( store ) store.toast( e.message, 'error' );
		} finally {
			setFpBusy( false );
		}
	};

	return h(
		'div',
		{ className: 'ts-guide ts-nh-panel' },

		h( 'div', { className: 'ts-guide__sev' },
			h( Badge, { tone: severityTone( row.severity ) }, str( guide.severity_label ) || severityLabel( row.severity ) )
		),

		str( row.subject ) && h( 'div', { className: 'ts-guide__block' },
			h( 'h4', null, __( 'Email subject', 'loyal-security' ) ),
			h( 'p', null, h( 'bdi', null, str( row.subject ) ) )
		),

		guide.meaning && h( 'div', { className: 'ts-guide__block' },
			h( 'h4', null, __( 'What this means', 'loyal-security' ) ),
			h( 'p', null, str( guide.meaning ) )
		),

		guide.legit && h( 'div', { className: 'ts-guide__block' },
			h( 'h4', null, __( 'Is this normal, or a false positive?', 'loyal-security' ) ),
			h( 'p', null, str( guide.legit ) )
		),

		fixes.length ? h( 'div', { className: 'ts-guide__block' },
			h( 'h4', null, __( 'What to do', 'loyal-security' ) ),
			h( 'ol', { className: 'ts-guide__steps' }, fixes.map( ( s, i ) => h( 'li', { key: i }, str( s ) ) ) )
		) : null,

		facts.length ? h( 'div', { className: 'ts-guide__block' },
			h( 'h4', null, __( 'Details', 'loyal-security' ) ),
			h( 'dl', { className: 'ts-incident__grid' },
				facts.map( ( f, i ) => h( 'div', { key: i, className: 'ts-incident__pair' },
					h( 'dt', null, str( f.label ) ),
					h( 'dd', null, h( 'bdi', null, str( f.value ) ) )
				) )
			)
		) : null,

		h( 'div', { className: 'ts-guide__actions' },
			h( 'a', { href: '#/logs', className: 'ts-btn ts-btn--secondary' }, __( 'Open audit log', 'loyal-security' ) ),

			/* False-positive / whitelist action */
			fpResult
				? h( 'span', { className: 'ts-guide__fp-done' }, fpWhitelistedLabel( fpResult ) )
				: fpLabel
					? h( Button, {
						variant: 'secondary',
						disabled: fpBusy,
						onClick: handleFalsePositive,
						title: __( 'Mark as a false positive and whitelist in the firewall', 'loyal-security' ),
					}, fpBusy ? '…' : `✅ ${ fpLabel }` )
					: null
		)
	);
}
