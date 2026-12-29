/**
 * OnboardingWizard: the "Quick setup" page at `#/onboarding`, the first screen after activation.
 *
 * One page and one button. A new install already has its protection switched on, so the page shows that (read from the
 * site, not promised) and asks only what the plugin cannot know: where alerts go and how often to back up. The question
 * about anonymous sharing is on this page too, unticked, so its pop-up does not open on top of the first screen.
 *
 * Only what the owner changed is saved. A save that fails is reported and the page stays as it was filled in.
 */
import { h, useState, useEffect, useRef } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Spinner } from './ui.js';
import { useStore } from '../store.js';
import { __, sprintf } from '../i18n.js';
import { SETUP_CHANGED_EVENT } from './OnboardingBanner.js';

/** The backup choices, in the order shown. */
const BACKUP_OPTIONS = [
	{ value: 'daily', label: __( 'Every day', 'loyal-security' ), hint: __( 'Best for shops and sites that change daily.', 'loyal-security' ) },
	{ value: 'weekly', label: __( 'Every week', 'loyal-security' ), hint: __( 'Enough for most blogs and company sites.', 'loyal-security' ) },
	{ value: 'none', label: __( 'No automatic backups', 'loyal-security' ), hint: __( 'For example when your host already makes them.', 'loyal-security' ) },
];

/** What is preselected: the stored choice, or on a new install (the server decides) a suggestion. */
export function suggestedSchedule( setup ) {
	if ( ! setup.suggest_backup || 'none' !== setup.backup_schedule ) {
		return setup.backup_schedule;
	}
	return setup.is_shop ? 'daily' : 'weekly';
}

/** The settings to save: only what differs from what is stored. */
export function changedSettings( setup, email, schedule ) {
	const out = {};
	if ( email.trim() !== setup.alert_email ) {
		out.notifications = { email_to: email.trim() };
	}
	if ( schedule !== setup.backup_schedule ) {
		// A schedule needs the backup module; "none" leaves the module as it is.
		out.backup = 'none' === schedule ? { schedule } : { enabled: true, schedule };
	}
	return out;
}

export function OnboardingWizard() {
	const store = useStore();
	const tcfg = ( window.LoyalSecurity && window.LoyalSecurity.telemetry ) || {};
	const [ setup, setSetup ] = useState( null );
	const [ loadError, setLoadError ] = useState( '' );
	const [ email, setEmail ] = useState( '' );
	const [ schedule, setSchedule ] = useState( 'none' );
	const [ share, setShare ] = useState( false );
	const [ askShare ] = useState( !! tcfg.needs_consent );
	const [ emailError, setEmailError ] = useState( '' );
	const [ busy, setBusy ] = useState( false );
	const [ done, setDone ] = useState( false );
	const result = useRef( null );
	// The form and its focused button are gone when it is done: continue from the result.
	useEffect( () => {
		if ( done && result.current ) {
			result.current.focus();
		}
	}, [ done ] );

	const load = () => {
		setLoadError( '' );
		api.get( '/status/onboarding' ).then( ( d ) => {
			const s = d.setup;
			setEmail( s.alert_email );
			setSchedule( suggestedSchedule( s ) );
			setSetup( s );
		} ).catch( ( e ) => setLoadError( ( e && e.message ) || __( 'unknown error', 'loyal-security' ) ) );
	};
	useEffect( load, [] );

	if ( loadError ) {
		return h(
			Card,
			{ title: __( 'Quick setup', 'loyal-security' ) },
			h( 'p', null, sprintf( /* translators: %s: the reason the server gave. */ __( 'This page could not be loaded: %s', 'loyal-security' ), loadError ) ),
			h( Button, { variant: 'primary', onClick: load }, __( 'Try again', 'loyal-security' ) )
		);
	}
	if ( ! setup ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ), h( 'span', null, __( 'Loading…', 'loyal-security' ) ) );
	}

	/** Said next to the field it is about. */
	const badEmail = () => {
		setEmailError( __( 'This does not look like an email address. Please check it.', 'loyal-security' ) );
		const field = document.getElementById( 'ts-setup-email' );
		if ( field ) {
			field.focus();
		}
	};

	const finish = async ( e ) => {
		e.preventDefault();
		if ( busy ) {
			return;
		}
		if ( ! email.trim() ) {
			// Spaces pass the browser's own "required" check.
			badEmail();
			return;
		}
		setBusy( true );
		setEmailError( '' );
		try {
			const settings = changedSettings( setup, email, schedule );
			if ( Object.keys( settings ).length ) {
				await api.post( '/settings/batch', { settings } );
			}
			await api.post( '/wizard/complete' );
		} catch ( err ) {
			setBusy( false );
			if ( err && 'loyalsec_bad_recipient' === err.code ) {
				badEmail();
				return;
			}
			store.toast(
				/* translators: %s: the reason the server gave. */
				sprintf( __( 'The settings were not saved: %s', 'loyal-security' ), err && err.message ? err.message : __( 'unknown error', 'loyal-security' ) ),
				'error'
			);
			return;
		}
		if ( askShare && tcfg.needs_consent ) {
			// Not worth failing the setup for: when it cannot be stored, nothing is shared and the question is asked again later.
			try {
				await api.post( '/telemetry/consent', { accepted: share } );
				tcfg.needs_consent = false;
				tcfg.consent_given = share;
			} catch ( err ) {}
		}
		setBusy( false );
		setDone( true );
		window.dispatchEvent( new Event( SETUP_CHANGED_EVENT ) );
		window.scrollTo( 0, 0 );
	};

	const inactive = setup.protections.filter( ( p ) => ! p.on );
	const protectionList = ( items ) => h(
		'ul',
		{ className: 'ts-setup__on' },
		items.map( ( p ) => h(
			'li',
			{ key: p.id, className: p.on ? 'is-on' : 'is-off' },
			h( 'span', { 'aria-hidden': 'true' }, p.on ? '✓' : '–' ),
			h( 'span', null, p.label, ! p.on && h( 'span', null, ': ', h( 'a', { href: '#/' + p.route }, __( 'not active, open its screen', 'loyal-security' ) ) ) )
		) )
	);

	/* ---------------------------------- Finished ---------------------------------- */
	if ( done ) {
		const backup = {
			daily: __( 'A backup is made every day.', 'loyal-security' ),
			weekly: __( 'A backup is made every week.', 'loyal-security' ),
			none: __( 'Automatic backups are off.', 'loyal-security' ),
		};
		return h(
			Card,
			{ title: __( 'Quick setup', 'loyal-security' ) },
			h(
				'div',
				{ className: 'ts-setup', role: 'status' },
				h( 'h2', { className: 'ts-setup__title', ref: result, tabIndex: -1 }, setup.setup_complete ? __( 'Your choices are saved', 'loyal-security' ) : __( 'Setup is finished', 'loyal-security' ) ),
				h(
					'ul',
					{ className: 'ts-setup__list' },
					setup.alerts_on && h( 'li', null, sprintf( /* translators: %s: an email address. */ __( 'Alerts go to %s.', 'loyal-security' ), email.trim() ) ),
					h( 'li', null, backup[ schedule ] || backup.none )
				),
				inactive.length > 0 && h( 'p', null, __( 'Some protection is not active on this site:', 'loyal-security' ) ),
				inactive.length > 0 && protectionList( inactive ),
				( ! setup.scanned || ! inactive.length ) && h( 'p', null, setup.scanned
					? __( 'There is nothing else you need to do.', 'loyal-security' )
					: __( 'One thing left: scan the site once, to make sure it is clean today.', 'loyal-security' ) ),
				h(
					'div',
					{ className: 'ts-actions-row' },
					! setup.scanned && h( Button, { variant: 'primary', onClick: () => { window.location.hash = '#/scanner'; } }, __( 'Go to the scanner', 'loyal-security' ) ),
					h( Button, { variant: setup.scanned ? 'primary' : 'default', onClick: () => { window.location.hash = '#/dashboard'; } }, __( 'Go to the Dashboard', 'loyal-security' ) )
				),
				h( 'h3', { className: 'ts-setup__subtitle' }, __( 'When you have a few more minutes', 'loyal-security' ) ),
				h(
					'ul',
					{ className: 'ts-setup__list' },
					h( 'li', null, h( 'a', { href: '#/2fa' }, __( 'Add a second step to your own login', 'loyal-security' ) ), ' ', __( 'A code from your phone, so a stolen password is not enough.', 'loyal-security' ) ),
					h( 'li', null, h( 'a', { href: '#/wizard' }, __( 'Run the firewall before WordPress starts', 'loyal-security' ) ), ' ', __( 'Lighter for your server during attacks. It tests itself and switches back if something is wrong.', 'loyal-security' ) )
				)
			)
		);
	}

	/* ------------------------------------ Form ------------------------------------ */
	return h(
		Card,
		{ title: __( 'Quick setup', 'loyal-security' ) },
		h(
			'form',
			{ className: 'ts-setup', onSubmit: finish },
			h( 'h2', { className: 'ts-setup__title' }, ! inactive.length ? __( 'Your site is already protected', 'loyal-security' ) : __( 'What protects your site now', 'loyal-security' ) ),
			protectionList( setup.protections ),
			h( 'p', { className: 'ts-muted' }, setup.setup_complete
				? __( 'These are your current choices. Change them here at any time.', 'loyal-security' )
				: __( 'Two questions and you are done. You can change both later.', 'loyal-security' ) ),

			h(
				'div',
				{ className: 'ts-setup__field' },
				h( 'label', { className: 'ts-setup__label', htmlFor: 'ts-setup-email' }, __( '1. Where should we send security alerts?', 'loyal-security' ) ),
				h( 'input', {
					id: 'ts-setup-email',
					name: 'alert_email',
					// Not type=email: several addresses separated by commas are allowed, which the browser would refuse.
					type: 'text',
					inputMode: 'email',
					required: true,
					autoComplete: 'email',
					className: 'regular-text',
					value: email,
					'aria-invalid': emailError ? 'true' : undefined,
					'aria-describedby': emailError ? 'ts-setup-email-error ts-setup-email-hint' : 'ts-setup-email-hint',
					onChange: ( e ) => {
						setEmail( e.target.value );
						setEmailError( '' );
					},
				} ),
				emailError && h( 'p', { id: 'ts-setup-email-error', className: 'ts-setup__error', role: 'alert' }, emailError ),
				h( 'p', { id: 'ts-setup-email-hint', className: 'ts-hint' }, setup.alerts_on
					? __( 'Urgent problems are emailed at once. The rest comes in a summary.', 'loyal-security' )
					: __( 'Alert emails are switched off now. You can switch them on under Notifications.', 'loyal-security' ) )
			),

			h(
				'fieldset',
				{ className: 'ts-setup__field' },
				h( 'legend', { className: 'ts-setup__label' }, __( '2. How often should we back up your site?', 'loyal-security' ) ),
				BACKUP_OPTIONS.map( ( o ) => h(
					'label',
					{ key: o.value, className: 'ts-setup__option' + ( schedule === o.value ? ' is-selected' : '' ) },
					h( 'input', { type: 'radio', name: 'backup_schedule', value: o.value, checked: schedule === o.value, onChange: () => setSchedule( o.value ) } ),
					h( 'span', null, h( 'strong', null, o.label ), h( 'span', { className: 'ts-hint' }, o.hint ) )
				) ),
				h( 'p', { className: 'ts-hint' }, __( 'Backups are stored on your own server and use its disk space. Old ones are deleted automatically.', 'loyal-security' ) )
			),

			askShare && h(
				'div',
				{ className: 'ts-setup__field' },
				h(
					'label',
					{ className: 'ts-setup__check' },
					h( 'input', { type: 'checkbox', name: 'share_reports', checked: share, onChange: ( e ) => setShare( e.target.checked ) } ),
					h( 'span', null, h( 'strong', null, __( 'Help improve the firewall (optional)', 'loyal-security' ) ), h( 'span', { className: 'ts-hint' }, __( 'If an attack gets past the firewall, send us an anonymous copy of the attacker’s request. Never your content, logins or site address. You can switch this off later in Settings → Bypass Telemetry.', 'loyal-security' ) ) )
				)
			),

			h(
				'div',
				{ className: 'ts-actions-row' },
				h( Button, { type: 'submit', variant: 'primary', disabled: busy }, busy ? __( 'Saving…', 'loyal-security' ) : setup.setup_complete ? __( 'Save changes', 'loyal-security' ) : __( 'Finish setup', 'loyal-security' ) )
			)
		)
	);
}
