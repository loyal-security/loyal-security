/**
 * Setup wizard panel — deploys the standalone WAF (Optimized Mode) with verification.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner } from './ui.js';
import { useStore } from '../store.js';
import { __, sprintf, interpolate } from '../i18n.js';
import { WhitelistManager } from './WhitelistManager.js';

export function Wizard() {
	const store = useStore();
	const [ status, setStatus ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ ipInput, setIpInput ] = useState( '' );
	const [ tele, setTele ] = useState( null );
	// Spec-aware DDoS burst-shield recommendation for this server (see /firewall/ddos-advice).
	const [ ddos, setDdos ] = useState( null );

	const load = () => api.get( '/wizard/status' ).then( ( s ) => {
		setStatus( s );
		// Pre-fill the IP field with the detected admin IP (only on first load).
		setIpInput( ( prev ) => prev || s.my_ip || '' );
	} ).catch( ( e ) => store.toast( e.message, 'error' ) );

	const loadTelemetry = () => api.get( '/telemetry/status' ).then( setTele ).catch( () => {} );
	const loadDdos = () => api.get( '/firewall/ddos-advice' ).then( setDdos ).catch( () => {} );

	useEffect( () => { load(); loadTelemetry(); loadDdos(); }, [] );

	const applyDdos = async () => {
		setBusy( 'ddos' );
		try {
			const d = await api.post( '/firewall/ddos-apply-recommended', {} );
			setDdos( d );
			store.toast( __( 'Flood protection tuned for your server.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const setConsent = async ( accepted ) => {
		setBusy( 'consent' );
		try {
			await api.post( '/telemetry/consent', { accepted } );
			if ( window.LoyalSecurity && window.LoyalSecurity.telemetry ) {
				window.LoyalSecurity.telemetry.needs_consent = false;
				window.LoyalSecurity.telemetry.consent_given = accepted;
			}
			store.toast( accepted ? __( 'Thanks — anonymous sharing enabled.', 'loyal-security' ) : __( 'Sharing left off.', 'loyal-security' ), 'success' );
			await loadTelemetry();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const run = async ( action, endpoint, body, okMsg ) => {
		setBusy( action );
		try {
			const res = await api.post( endpoint, body || {} );
			store.toast( res.message || okMsg, res.ok === false ? 'error' : 'success' );
			await load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const addIp = () => run( 'whitelist-ip', '/wizard/whitelist-ip', { ip: ipInput.trim() }, __( 'IP added to whitelist.', 'loyal-security' ) );

	if ( ! status ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ), h( 'span', null, __( 'Detecting server…', 'loyal-security' ) ) );
	}

	const srv = status.server || {};
	const optimized = status.mode === 'optimized';
	// The stored mode alone can disagree with what requests actually run: on PHP-FPM a changed
	// .user.ini only reaches every PHP worker after its cache expires. `live` says whether the
	// firewall ran before WordPress on this very page load; `activation` is a deploy still
	// waiting for its self-test, or one that failed or could not be confirmed.
	const activation = status.activation || {};
	const activating = optimized && activation.state === 'pending';
	const unconfirmed = optimized && ! activating && ! status.live;
	// Only .htaccess and .user.ini can be written automatically; on any other server the
	// Deploy button could only fail, so it is replaced by the manual instructions.
	// On a multisite network the firewall copy and its server setting are shared by every site, so
	// only the main site can change them; a subsite sees the network's state and no buttons.
	const networkManaged = !! status.network_managed;
	const canDeploy = ! networkManaged && ( srv.strategy === 'htaccess' || srv.strategy === 'user_ini' );

	const whitelist = status.ip_whitelist || [];
	// Also true for the visitor's own address in another spelling (the server marks it).
	const ipAlreadySaved = whitelist.includes( ipInput.trim() )
		|| ( ipInput.trim() === status.my_ip && ( status.ip_whitelist_entries || [] ).some( ( e ) => e.is_current ) );

	return h(
		Fragment,
		null,
		h(
			Card,
			{ title: __( 'Step 1 — Environment', 'loyal-security' ), actions: h( Badge, { tone: optimized ? 'success' : 'info' }, optimized ? __( 'Optimized', 'loyal-security' ) : __( 'Standard', 'loyal-security' ) ) },
			row( __( 'Web server', 'loyal-security' ), srv.server && 'unknown' !== srv.server ? ( srv.product || srv.server ) : __( 'unknown', 'loyal-security' ) ),
			row( __( 'PHP SAPI', 'loyal-security' ), srv.sapi || '—' ),
			row( __( 'Recommended deploy', 'loyal-security' ), srv.playground ? __( 'Not available (WordPress Playground)', 'loyal-security' ) : srv.strategy === 'htaccess' ? '.htaccess (php_value)' : srv.strategy === 'user_ini' ? srv.user_ini_name : __( 'Manual', 'loyal-security' ) ),
			row( __( 'Prepend script', 'loyal-security' ), status.prepend_exists ? __( '✅ present', 'loyal-security' ) : __( '❌ missing', 'loyal-security' ) ),
			row( __( 'WAF config', 'loyal-security' ), status.config_exists ? __( '✅ generated', 'loyal-security' ) : __( '⚠️ not yet generated', 'loyal-security' ) )
		),

		h(
			Card,
			{ title: __( 'Step 2 — Whitelist your IP', 'loyal-security' ) },
			h( 'p', null, __( 'Add your IP to the firewall whitelist so you can never accidentally lock yourself out. The IP below was detected from your current request.', 'loyal-security' ) ),
			status.my_ip_is_proxy && h( 'p', { className: 'ts-notice ts-notice--warn' }, __( 'Your request reached this site through a proxy or CDN, and only its address is visible, so it is not offered here: allowing it would let every visitor through. Add the proxy under Firewall → Trusted proxies (Cloudflare is recognised automatically while “Trust Cloudflare” is on), then reload this page.', 'loyal-security' ) ),
			h( 'div', { className: 'ts-actions-row', style: { alignItems: 'center', gap: '8px' } },
				h( 'input', {
					id: 'ts-wizard-whitelist-ip',
					name: 'whitelist_ip',
					type: 'text',
					className: 'regular-text',
					value: ipInput,
					onChange: ( e ) => setIpInput( e.target.value ),
					placeholder: __( 'e.g. 203.0.113.42 or 203.0.113.0/24', 'loyal-security' ),
					style: { fontFamily: 'monospace' },
				} ),
				h( Button, {
					variant: 'primary',
					disabled: !! busy || ! ipInput.trim() || ipAlreadySaved,
					onClick: addIp,
				}, busy === 'whitelist-ip' ? __( 'Saving…', 'loyal-security' ) : ipAlreadySaved ? __( 'Already whitelisted ✅', 'loyal-security' ) : __( 'Add to whitelist', 'loyal-security' ) )
			),
			h( WhitelistManager, {
				entries: status.ip_whitelist_entries,
				autoEntries: status.auto_whitelist_entries,
				autoAdmins: !! status.auto_whitelist_admins,
				onChanged: load,
				store,
			} )
		),

		h(
			Card,
			{
				title: __( 'Step 3 — Optimized Mode', 'loyal-security' ),
				actions: h( Badge, { tone: activating || unconfirmed ? 'warning' : optimized ? 'success' : 'info' },
					activating ? __( 'Current: Optimized (activating)', 'loyal-security' )
						: unconfirmed ? __( 'Current: Optimized (not confirmed)', 'loyal-security' )
							: optimized ? __( 'Current: Optimized', 'loyal-security' ) : __( 'Current: Standard', 'loyal-security' ) ),
			},
			h( 'p', null, __( 'Optimized Mode runs the firewall before WordPress loads via PHP\'s auto_prepend_file. Deployment is backed up and self-tested automatically; if the test shows the site is broken it rolls back to Standard Mode and tells you why.', 'loyal-security' ) ),
			networkManaged && h( 'p', { className: 'ts-notice ts-notice--info' }, __( 'This site is part of a multisite network. Optimized Mode is shared by every site on the network and is managed from the main site, so it cannot be changed here.', 'loyal-security' ) ),
			activating && h( 'p', { className: 'ts-notice ts-notice--info' }, __( 'Optimized Mode is activating. PHP re-reads its settings file only every few minutes, so the plugin checks again automatically once every request can run the firewall. Until then Standard Mode keeps inspecting every request.', 'loyal-security' ) ),
			unconfirmed && h( 'p', { className: 'ts-notice ts-notice--warn' }, __( 'Optimized Mode is selected, but the firewall did not run before WordPress on this page load, so Standard Mode is inspecting requests instead. Click Verify to check again.', 'loyal-security' ) ),
			! optimized && status.live && h( 'p', { className: 'ts-notice ts-notice--info' }, __( 'Standard Mode is selected, but the firewall still ran before WordPress on this page load. PHP can keep its cached settings for a few minutes; this clears by itself.', 'loyal-security' ) ),
			! optimized && activation.state === 'failed' && h( 'p', { className: 'ts-notice ts-notice--error' }, sprintf(
				/* translators: %s: why the self-test failed. */
				__( 'Optimized Mode was switched off automatically because its self-test failed: %s', 'loyal-security' ),
				activation.reason || ''
			) ),
			optimized && activation.state === 'rollback_failed' && h( 'p', { className: 'ts-notice ts-notice--error' }, sprintf(
				/* translators: %s: the file(s) that could not be changed. */
				__( 'Optimized Mode could not be switched off: the setting that runs it is still in force. It could not be removed from: %s. The plugin keeps trying; you can also delete the Loyal Security block from that file by hand.', 'loyal-security' ),
				( activation.files || [] ).join( ', ' )
			) ),
			optimized && activation.state === 'unverified' && activation.reason && h( 'p', { className: 'ts-hint' }, sprintf(
				/* translators: %s: why the self-test could not confirm Optimized Mode. */
				__( 'Last self-test: %s', 'loyal-security' ),
				activation.reason
			) ),
			! networkManaged && h( 'div', { className: 'ts-actions-row' },
				optimized
					? h( Button, { variant: 'primary', disabled: !! busy, onClick: () => run( 'rollback', '/wizard/rollback', null, __( 'Reverted to Standard Mode.', 'loyal-security' ) ) }, busy === 'rollback' ? __( 'Reverting…', 'loyal-security' ) : __( 'Deploy Standard Mode', 'loyal-security' ) )
					: canDeploy && h( Button, { variant: 'primary', disabled: !! busy, onClick: () => run( 'deploy', '/wizard/deploy', null, __( 'Deployment attempted.', 'loyal-security' ) ) }, busy === 'deploy' ? __( 'Deploying…', 'loyal-security' ) : __( 'Deploy Optimized Mode', 'loyal-security' ) ),
				h( Button, { disabled: !! busy, onClick: () => run( 'verify', '/wizard/verify', null, __( 'Verified.', 'loyal-security' ) ) }, busy === 'verify' ? __( 'Verifying…', 'loyal-security' ) : __( 'Verify', 'loyal-security' ) )
			),
			! optimized && srv.playground && h( 'p', { className: 'ts-hint' }, __( 'Optimized Mode is not available in WordPress Playground, because Playground has no server configuration to change. Loyal Security runs in Standard Mode here, which still inspects every request once WordPress starts. On a real server you can deploy Optimized Mode from this page.', 'loyal-security' ) ),
			! optimized && ! srv.playground && ! canDeploy && h( 'p', { className: 'ts-hint' },
				interpolate(
					/* translators: <directive /> is the auto_prepend_file line to add. */
					__( 'Automatic deployment is unavailable on this server. Add <directive /> to your PHP configuration manually.', 'loyal-security' ),
					{ directive: h( 'code', null, `auto_prepend_file = "${ srv.prepend_path }"` ) }
				)
			),
			// Flood (DDoS) burst shield — the plugin works out the right limit from the server's
			// size so the owner does not have to guess. A bigger server only tightens it, never
			// loosens it: a flood is never safe. Enforced in both modes; shown here as a one-click.
			ddos && ddos.recommended && h(
				'div',
				{ className: 'ts-notice ts-notice--info', style: { display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '12px', flexWrap: 'wrap', marginTop: '12px' } },
				h( 'div', null,
					h( 'strong', null, __( 'Flood (DDoS) protection', 'loyal-security' ) ),
					h( 'p', { className: 'ts-hint', style: { margin: '4px 0 0' } }, sprintf(
						/* translators: 1: request count, 2: window seconds, 3: ban minutes, 4: basis sentence. */
						__( 'Recommended for your server: %1$d requests / %2$d s, ban %3$d min. %4$s', 'loyal-security' ),
						ddos.recommended.burst,
						ddos.recommended.window,
						Math.round( ddos.recommended.ban / 60 ),
						ddos.recommended.basis
					) )
				),
				( ddos.current && ddos.current.enabled !== false
					&& ddos.current.burst === ddos.recommended.burst
					&& ddos.current.window === ddos.recommended.window
					&& ddos.current.ban === ddos.recommended.ban )
					? h( Badge, { tone: 'success' }, __( 'Applied', 'loyal-security' ) )
					: h( Button, { disabled: !! busy, onClick: applyDdos }, busy === 'ddos' ? __( 'Applying…', 'loyal-security' ) : __( 'Use recommended', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{
				title: __( 'Step 4 — Anonymous data sharing (optional)', 'loyal-security' ),
				actions: tele && h( Badge, { tone: tele.consent_given ? 'success' : 'info' }, tele.consent_given ? __( 'Enabled', 'loyal-security' ) : __( 'Off', 'loyal-security' ) ),
			},
			h( 'p', null, interpolate( __( 'If an attack ever bypasses your firewall, Loyal Security can send an <strong>anonymous</strong> report of the malicious request so we can build a new rule and push it to all users. We share only the attacker’s request data — never your content, logins, or personal data, and your site is identified by a random ID, never your URL. You can change this any time in Bypass Telemetry settings.', 'loyal-security' ), { strong: h( 'strong' ) } ) ),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, {
					variant: 'primary',
					disabled: busy === 'consent' || ( tele && tele.consent_given ),
					onClick: () => setConsent( true ),
				}, ( tele && tele.consent_given ) ? __( 'Sharing enabled ✅', 'loyal-security' ) : busy === 'consent' ? __( 'Saving…', 'loyal-security' ) : __( 'I agree — share anonymously', 'loyal-security' ) ),
				h( Button, {
					disabled: busy === 'consent' || ( tele && ! tele.consent_given && tele.consent_timestamp > 0 ),
					onClick: () => setConsent( false ),
				}, __( 'No thanks', 'loyal-security' ) )
			)
		),

		h(
			Card,
			{ title: __( 'Step 5 — Finish', 'loyal-security' ) },
			h( 'p', null, status.setup_complete ? __( 'Setup is complete. ✅', 'loyal-security' ) : __( 'Mark setup complete to dismiss the onboarding prompt.', 'loyal-security' ) ),
			! status.setup_complete && h( Button, { variant: 'primary', disabled: !! busy, onClick: () => run( 'complete', '/wizard/complete', null, __( 'Setup complete!', 'loyal-security' ) ) }, __( 'Mark complete', 'loyal-security' ) )
		)
	);

	function row( label, value ) {
		return h( 'div', { className: 'ts-row' },
			h( 'div', { className: 'ts-row__label' }, h( 'strong', null, label ) ),
			h( 'div', null, value )
		);
	}
}
