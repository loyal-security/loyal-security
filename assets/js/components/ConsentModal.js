/**
 * First-load GDPR consent modal for anonymous firewall-bypass telemetry.
 *
 * Shown once (per policy version) when window.LoyalSecurity.telemetry.needs_consent is true.
 * Records an explicit accept/decline; nothing is ever transmitted until the user accepts.
 */
import { h, useState } from '../el.js';
import { api } from '../api.js';
import { Button, Spinner } from './ui.js';
import { useStore } from '../store.js';
import { __, interpolate } from '../i18n.js';

export function ConsentModal( { onResolved } ) {
	const store = useStore();
	const [ busy, setBusy ] = useState( '' );
	const [ showSample, setShowSample ] = useState( false );
	const [ sample, setSample ] = useState( null );

	const resolve = async ( accepted ) => {
		setBusy( accepted ? 'accept' : 'decline' );
		try {
			await api.post( '/telemetry/consent', { accepted } );
			if ( window.LoyalSecurity && window.LoyalSecurity.telemetry ) {
				window.LoyalSecurity.telemetry.needs_consent = false;
				window.LoyalSecurity.telemetry.consent_given = accepted;
			}
		} catch ( e ) {
			// The save FAILED — do not report the choice as resolved. Previously onResolved was
			// called in `finally` regardless, so the caller recorded consent the server never
			// stored: App.js dismissed the modal (re-appearing only next load) and, worse, the
			// FirewallPanel flow proceeded to a cloud submit the server then rejected for
			// missing consent. Surface the error and keep the modal open so the user can retry.
			setBusy( '' );
			store.toast( ( e && e.message ) || __( 'Could not save your choice. Please try again.', 'loyal-security' ), 'error' );
			return;
		}
		setBusy( '' );
		onResolved && onResolved( accepted );
	};

	const loadSample = async () => {
		setShowSample( ( v ) => ! v );
		if ( ! sample ) {
			try {
				setSample( await api.get( '/telemetry/sample' ) );
			} catch ( e ) {
				setSample( { error: __( 'Unable to load sample.', 'loyal-security' ) } );
			}
		}
	};

	return h(
		'div',
		{ className: 'ts-pro-modal-overlay' },
		h(
			'div',
			{
				className: 'ts-pro-modal ts-consent-modal',
				role: 'dialog',
				'aria-modal': 'true',
				'aria-label': __( 'Anonymous Security Data Sharing', 'loyal-security' ),
			},
			h( 'h2', null, h( 'span', { 'aria-hidden': 'true' }, '🛡️ ' ), __( 'Help improve protection for everyone', 'loyal-security' ) ),
			h(
				'p',
				null,
				interpolate(
					__( 'If an attack ever bypasses your firewall, Loyal Security can send an <strong>anonymous</strong> report of the malicious request to our security network. We use it to build a new firewall rule and push it to every site — including yours.', 'loyal-security' ),
					{ strong: h( 'strong' ) }
				)
			),
			h(
				'ul',
				{ className: 'ts-consent-list' },
				h( 'li', null, interpolate( __( '✅ Shares the <strong>attacker’s</strong> request data needed to write a rule.', 'loyal-security' ), { strong: h( 'strong' ) } ) ),
				h( 'li', null, __( '🚫 Never your content, logins, passwords, cookies, or personal data.', 'loyal-security' ) ),
				h( 'li', null, __( '🎭 Your site is identified only by a random ID — never your URL.', 'loyal-security' ) ),
				h( 'li', null, __( '🔌 You can turn this off any time in Settings → Bypass Telemetry.', 'loyal-security' ) )
			),
			h(
				'p',
				{ className: 'ts-consent-transparency' },
				h( 'a', { href: '#', onClick: ( e ) => { e.preventDefault(); loadSample(); } },
					showSample ? __( 'Hide sample report', 'loyal-security' ) : __( 'View a sample report', 'loyal-security' ) )
			),
			showSample && h(
				'pre',
				{ className: 'ts-consent-sample' },
				sample ? JSON.stringify( sample, null, 2 ) : h( Spinner, { label: __( 'Loading sample', 'loyal-security' ) } )
			),
			h(
				'div',
				{ className: 'ts-consent-actions' },
				h( Button, {
					variant: 'primary',
					disabled: !! busy,
					onClick: () => resolve( true ),
				}, busy === 'accept' ? __( 'Saving…', 'loyal-security' ) : __( 'I agree — share anonymous reports', 'loyal-security' ) ),
				h( Button, {
					disabled: !! busy,
					onClick: () => resolve( false ),
				}, busy === 'decline' ? __( 'Saving…', 'loyal-security' ) : __( 'No thanks', 'loyal-security' ) )
			)
		)
	);
}
