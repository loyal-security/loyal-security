/**
 * Notifications, Overview tab: the module switch, one line that says how things stand, the urgent alerts this
 * administrator has not marked as seen, the next summary, and whether alerts are getting out.
 *
 * Data: GET /notifications/overview, POST /notifications/seen. Times come from the server in site time.
 */
import { h, useState, useEffect, useRef, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Badge, Toggle, Spinner, LoadError, severityTone, confirmAction } from './ui.js';
import { severityLabel, relativeTime } from '../events.js';
import { __, _n, sprintf } from '../i18n.js';

const UNSEEN_CARD = 'ts-notif-unseen';

const FREQUENCY = {
	hourly:   __( 'Every hour', 'loyal-security' ),
	'6hours': __( 'Every 6 hours', 'loyal-security' ),
	daily:    __( 'Once a day', 'loyal-security' ),
	weekly:   __( 'Once a week', 'loyal-security' ),
};

/** A real link to another tab of this screen; a plain click switches without leaving, a modified one is the browser's. */
function TabLink( { tab, goToTab, children } ) {
	return h(
		'a',
		{
			className: 'ts-notif-link',
			href: '#/notifications?tab=' + tab,
			onClick: ( e ) => {
				if ( e.altKey || e.ctrlKey || e.metaKey || e.shiftKey || e.button > 0 ) {
					return;
				}
				e.preventDefault();
				goToTab( tab );
			},
		},
		children
	);
}

/** The count of unseen alerts; the server stops counting at a point, and then says so. */
const countText = ( unseen ) => ( unseen.more
	? sprintf( /* translators: %s: a number that is a lower bound. */ __( '%s or more', 'loyal-security' ), unseen.count )
	: String( unseen.count ) );

/** The one line at the top: the most important thing first. Null when nothing can honestly be said. */
function stateLine( { enabled, emailEnabled, data, goToTab } ) {
	if ( ! enabled ) {
		return { tone: 'warning', text: __( 'Notifications are off: no alerts are sent. Security events are still recorded in the audit log.', 'loyal-security' ) };
	}
	if ( ! emailEnabled ) {
		return {
			tone: 'warning',
			text: __( 'Email alerts are off: no alert emails are sent, and new alerts are not listed here. Security events are still recorded in the audit log.', 'loyal-security' ),
			link: h( TabLink, { tab: 'delivery', goToTab }, __( 'Turn email on in Delivery', 'loyal-security' ) ),
		};
	}
	if ( ! data ) {
		return null;
	}
	const { unseen, health } = data;
	if ( 'problem' === health.state ) {
		return { tone: 'danger', text: __( 'Alerts are not getting through. See Delivery health below.', 'loyal-security' ) };
	}
	if ( unseen.count > 0 ) {
		return {
			tone: 'warning',
			text: unseen.more
				? sprintf( /* translators: %s: a number that is a lower bound. */ __( '%s or more urgent alerts you have not seen.', 'loyal-security' ), unseen.count )
				: sprintf( /* translators: %s: number of alerts. */ _n( '%s urgent alert you have not seen.', '%s urgent alerts you have not seen.', unseen.count, 'loyal-security' ), unseen.count ),
		};
	}
	if ( 'warning' === health.state ) {
		return { tone: 'warning', text: __( 'Some alerts are delayed or could not be sent. See Delivery health below.', 'loyal-security' ) };
	}
	if ( 'ok' === health.state ) {
		return { tone: 'success', text: __( 'All quiet. No unseen urgent alerts and no sending problems recorded.', 'loyal-security' ) };
	}
	return null;
}

function AlertItem( { item, goToTab } ) {
	const to = item.recipients.join( ', ' );
	const failed = 'failed' === item.status;

	return h(
		'li',
		{ className: 'ts-notif-alert' },
		h(
			'div',
			{ className: 'ts-notif-alert__head' },
			h( Badge, { tone: severityTone( item.severity ) }, severityLabel( item.severity ) ),
			h( 'strong', null, item.title ),
			failed && h( Badge, { tone: 'danger' }, __( 'Not delivered', 'loyal-security' ) )
		),
		// The subject is shown only when it says more than the title does.
		item.subject && ! item.subject.includes( item.title ) && h( 'div', { className: 'ts-notif-alert__subject' }, item.subject ),
		h(
			'div',
			{ className: 'ts-notif-alert__meta' },
			h( 'span', null, item.at_text ),
			h( 'span', null, failed
				? sprintf( /* translators: %s: email addresses. */ __( 'Could not be sent to %s', 'loyal-security' ), to )
				: sprintf( /* translators: %s: email addresses. */ __( 'Sent to %s', 'loyal-security' ), to ) ),
			item.rule && h( TabLink, { tab: 'rules', goToTab }, sprintf( /* translators: %s: name of a notification rule. */ __( 'Decided by your rule “%s”', 'loyal-security' ), item.rule ) )
		)
	);
}

function UnseenCard( { unseen, listed, marking, markSeen, goToTab } ) {
	const some = unseen.count > 0;
	let empty = __( 'No unseen urgent alerts in the last 30 days.', 'loyal-security' );
	if ( ! listed ) {
		empty = __( 'New alerts are not listed while alerts are switched off.', 'loyal-security' );
	}

	return h(
		Card,
		{
			id: UNSEEN_CARD,
			title: __( 'Urgent alerts you have not seen', 'loyal-security' ),
			// Not natively disabled while it works: that would drop the keyboard focus.
			actions: some && h(
				'button',
				{
					type: 'button',
					className: 'ts-btn ts-btn--primary' + ( marking ? ' is-disabled' : '' ),
					'aria-disabled': marking ? 'true' : 'false',
					onClick: markSeen,
				},
				__( 'Mark all as seen', 'loyal-security' )
			),
		},
		some
			? h(
				Fragment,
				null,
				h( 'ul', { className: 'ts-notif-alerts' }, unseen.items.map( ( item ) => h( AlertItem, { key: item.id, item, goToTab } ) ) ),
				h(
					'p',
					{ className: 'ts-notif-foot' },
					unseen.count > unseen.items.length && h( 'span', null, sprintf( /* translators: 1: number of alerts listed, 2: number of alerts in all. */ __( 'Showing the newest %1$s of %2$s.', 'loyal-security' ), unseen.items.length, countText( unseen ) ) ),
					h( TabLink, { tab: 'history', goToTab }, __( 'Open History', 'loyal-security' ) )
				)
			)
			: h( 'p', { className: 'ts-notif-none' }, empty )
	);
}

function SummaryCard( { summary, enabled, emailEnabled, goToTab } ) {
	const on = enabled && emailEnabled;
	const several = summary.recipients.length > 1;

	return h(
		Card,
		{ title: __( 'Next summary', 'loyal-security' ) },
		on
			? h(
				Fragment,
				null,
				h( 'p', { className: 'ts-notif-when' }, summary.at_text ),
				FREQUENCY[ summary.frequency ] && h( 'p', { className: 'ts-notif-sub' }, FREQUENCY[ summary.frequency ] ),
				0 === summary.events && h( 'p', null, __( 'Nothing is waiting for it yet. An empty summary is not sent.', 'loyal-security' ) ),
				summary.events > 0 && ! several && h( 'p', null, sprintf( /* translators: %s: number of alerts. */ _n( '%s alert in it so far.', '%s alerts in it so far.', summary.events, 'loyal-security' ), summary.events ) ),
				several && h(
					'ul',
					{ className: 'ts-notif-list' },
					summary.recipients.map( ( r ) => h( 'li', { key: r.email }, sprintf( /* translators: 1: email address, 2: number of alerts. */ _n( '%1$s: %2$s alert', '%1$s: %2$s alerts', r.events, 'loyal-security' ), r.email, r.events ) ) )
				)
			)
			: h( 'p', null, __( 'No summary is sent while alerts are switched off.', 'loyal-security' ) ),
		h( 'p', { className: 'ts-notif-foot' }, h( TabLink, { tab: 'delivery', goToTab }, __( 'Change the schedule', 'loyal-security' ) ) )
	);
}

/** What has gone wrong with sending, one sentence each. */
function problems( health, mainAddress ) {
	const out = [];
	const failed = ( address, times ) => sprintf(
		/* translators: 1: email address, 2: number of failed attempts. */
		_n( 'Sending to %1$s failed %2$s time in a row.', 'Sending to %1$s failed %2$s times in a row.', times, 'loyal-security' ),
		address,
		times
	);
	if ( health.main_failures > 0 ) {
		out.push( failed( mainAddress, health.main_failures ) );
	}
	health.failing.forEach( ( f ) => out.push( failed( f.email, f.failures ) ) );
	if ( health.cron_late ) {
		out.push( sprintf(
			/* translators: %s: how long ago, e.g. "3 hours ago". */
			__( 'Emails are overdue: the first was due %s. The scheduled tasks of WordPress (WP-Cron) may not be running.', 'loyal-security' ),
			relativeTime( new Date( health.overdue_since * 1000 ).toISOString().slice( 0, 19 ).replace( 'T', ' ' ) )
		) );
		if ( health.cron_disabled ) {
			out.push( __( 'DISABLE_WP_CRON is set on this site: check that a cron job on the server calls wp-cron.php.', 'loyal-security' ) );
		}
	}
	return out;
}

const HEALTH_BADGE = {
	ok:      { tone: 'success', label: __( 'OK', 'loyal-security' ) },
	warning: { tone: 'warning', label: __( 'Check', 'loyal-security' ) },
	problem: { tone: 'danger',  label: __( 'Not working', 'loyal-security' ) },
	off:     { tone: 'neutral', label: __( 'Off', 'loyal-security' ) },
};

function HealthCard( { data, settings, status, goToTab } ) {
	const { health, waiting } = data;
	const on = !! settings.enabled && !! settings.email_enabled;
	const state = on ? health.state : 'off';
	const badge = HEALTH_BADGE[ state ];
	const found = on ? problems( health, ( status && status.email_to ) || settings.email_to ) : [];
	const max = status ? status.throttle_max : 0;
	const extra = Array.isArray( settings.recipients ) ? settings.recipients.length : 0;

	const fact = ( label, value ) => h( 'div', { key: label, className: 'ts-notif-fact' }, h( 'dt', null, label ), h( 'dd', null, value ) );

	return h(
		Card,
		{ title: __( 'Delivery health', 'loyal-security' ), actions: badge && h( Badge, { tone: badge.tone }, badge.label ) },
		! on && h( 'p', null, __( 'Nothing is being sent.', 'loyal-security' ) ),
		on && 'ok' === state && h( 'p', null, __( 'No sending problems recorded.', 'loyal-security' ) ),
		found.length > 0 && h( 'ul', { className: 'ts-notif-list' }, found.map( ( line ) => h( 'li', { key: line }, line ) ) ),
		on && h(
			'dl',
			{ className: 'ts-notif-facts' },
			fact( __( 'Emails waiting to be sent', 'loyal-security' ), waiting.emails ),
			waiting.events > 0 && fact( __( 'Alerts in them', 'loyal-security' ), waiting.events ),
			health.held > 0 && fact( __( 'Held back by the hourly limit', 'loyal-security' ), health.held ),
			health.retrying > 0 && fact( __( 'Waiting to be retried', 'loyal-security' ), health.retrying )
		),
		h(
			'div',
			{ className: 'ts-notif-counters' },
			on && status && h( Badge, { tone: max > 0 && status.email_sent >= max ? 'warning' : 'neutral' },
				sprintf( /* translators: 1: emails sent, 2: maximum per window (or ∞). */ __( 'Email: %1$s / %2$s sent (current window)', 'loyal-security' ), status.email_sent, max > 0 ? max : '∞' )
			),
			h( Badge, { tone: settings.email_enabled ? 'success' : 'neutral' }, settings.email_enabled ? __( 'Email: On', 'loyal-security' ) : __( 'Email: Off', 'loyal-security' ) ),
			h( Badge, { tone: 'neutral' }, sprintf( /* translators: %s: number of email recipients. */ __( 'Recipients: %s', 'loyal-security' ), 1 + extra ) ),
			h( Badge, { tone: settings.quiet_hours_enabled ? 'success' : 'neutral' }, settings.quiet_hours_enabled ? __( 'Quiet hours: On', 'loyal-security' ) : __( 'Quiet hours: Off', 'loyal-security' ) )
		),
		h(
			'p',
			{ className: 'ts-notif-foot' },
			on && waiting.emails > 0 && h( TabLink, { tab: 'history', goToTab }, __( 'Open History', 'loyal-security' ) ),
			h( TabLink, { tab: 'delivery', goToTab }, found.length > 0 ? __( 'Check the addresses in Delivery', 'loyal-security' ) : __( 'Delivery settings', 'loyal-security' ) )
		)
	);
}

export function NotifOverview( { store, settings, status, save, goToTab } ) {
	const [ data,    setData    ] = useState( null );
	const [ error,   setError   ] = useState( '' );
	const [ marking, setMarking ] = useState( false );
	const latest = useRef( 0 ); // Only the answer of the last read counts.
	const writing = useRef( false );

	const load = async () => {
		const mine = ++latest.current;
		setError( '' );
		try {
			const res = await api.get( '/notifications/overview' );
			// An answer without the parts must never read as "all quiet".
			if ( ! res || ! res.unseen || ! res.next_summary || ! res.waiting || ! res.health ) {
				throw new Error( __( 'The overview could not be read.', 'loyal-security' ) );
			}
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

	useEffect( () => {
		load();
	}, [] );

	const toggle = async ( enabled ) => {
		if ( ! enabled && ! await confirmAction(
			__( 'Nothing will be sent, safety alerts included, such as a new administrator or malware. Security events are still recorded in the Audit Log.', 'loyal-security' ),
			{ title: __( 'Turn notifications off?', 'loyal-security' ), consequence: settings.email_enabled ? __( 'The people who get alerts now are told once by email.', 'loyal-security' ) : undefined, confirmLabel: __( 'Turn off', 'loyal-security' ) }
		) ) {
			return;
		}
		latest.current++;
		setData( null );
		await save( { enabled } ); // Reports a refusal itself.
		await load();
	};

	const markSeen = async () => {
		if ( writing.current ) {
			return;
		}
		writing.current = true;
		setMarking( true );
		try {
			// Up to what was shown: an alert that arrived since stays unseen.
			await api.post( '/notifications/seen', { up_to: data.unseen.latest_id } );
			store.toast( __( 'Marked as seen.', 'loyal-security' ), 'success' );
			await load();
			// The button goes away with the list: keep the focus on the card.
			const card = document.getElementById( UNSEEN_CARD );
			if ( card ) {
				card.focus();
			}
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			writing.current = false;
			setMarking( false );
		}
	};

	const enabled = !! settings.enabled;
	const emailEnabled = !! settings.email_enabled;
	const line = stateLine( { enabled, emailEnabled, data, goToTab } );

	return h(
		Fragment,
		null,
		h(
			Card,
			{
				title: __( 'Notifications', 'loyal-security' ),
				actions: h( Toggle, {
					checked: enabled,
					onChange: toggle,
					label: enabled ? __( 'Enabled', 'loyal-security' ) : __( 'Disabled', 'loyal-security' ),
					ariaLabel: __( 'Notifications enabled', 'loyal-security' ),
				} ),
			},
			h( 'p', { className: 'ts-notif-intro' }, __( 'Email alerts about what happens on your site: urgent ones at once, the rest in a summary.', 'loyal-security' ) ),
			h(
				'div',
				{ role: 'status' },
				line && h(
					'div',
					{ className: 'ts-notice ts-notice--' + line.tone + ' ts-notif-state' },
					h( 'span', null, line.text ),
					line.link
				)
			)
		),

		error && h( LoadError, { message: error, onRetry: load } ),
		! error && ! data && h( 'div', { className: 'ts-loading' }, h( Spinner, null ) ),

		data && h( UnseenCard, { unseen: data.unseen, listed: enabled && emailEnabled, marking, markSeen, goToTab } ),
		data && h(
			'div',
			{ className: 'ts-notif-grid' },
			h( SummaryCard, { summary: data.next_summary, enabled, emailEnabled, goToTab } ),
			h( HealthCard, { data, settings, status, goToTab } )
		)
	);
}
