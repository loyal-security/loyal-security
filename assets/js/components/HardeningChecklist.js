/**
 * Hardening panel — runtime guards, server rules, and wp-config constants.
 */
import { h, useState, useEffect, Fragment } from '../el.js';
import { api } from '../api.js';
import { Card, Button, Badge, Spinner, Toggle, InfoTip, EmptyState, ScrollPanel } from './ui.js';
import { settingHelp } from '../settings-help.js';
import { useStore } from '../store.js';
import { __, _n, sprintf } from '../i18n.js';
import { resultAge, configuredStaleDays } from '../scan-age.js';

const RUNTIME_ITEMS = [
	[ 'obfuscate_version', __( 'Obfuscate WordPress version', 'loyal-security' ), __( 'Removes generator tags and asset version fingerprints.', 'loyal-security' ) ],
	[ 'disable_xmlrpc', __( 'Disable XML-RPC', 'loyal-security' ), __( 'Blocks xmlrpc.php (brute-force amplification vector).', 'loyal-security' ) ],
	[ 'disable_pingback', __( 'Disable pingbacks', 'loyal-security' ), __( 'Removes pingback methods + X-Pingback header (DDoS reflection).', 'loyal-security' ) ],
	[ 'block_author_enum', __( 'Block author enumeration', 'loyal-security' ), __( 'Stops ?author=N user discovery.', 'loyal-security' ) ],
	[ 'hide_author_names', __( 'Hide author names', 'loyal-security' ), __( 'Shows the site name instead of the login name in bylines, feeds and author blocks.', 'loyal-security' ) ],
];

const EXPOSURE_STATUS_TONE = { exposed: 'danger', protected: 'success', info: 'neutral', unverified: 'warning' };
const EXPOSURE_STATUS_LABEL = { exposed: __( 'exposed', 'loyal-security' ), protected: __( 'protected', 'loyal-security' ), info: __( 'info', 'loyal-security' ), unverified: __( "can't be verified", 'loyal-security' ) };

export function HardeningChecklist() {
	const store = useStore();
	const [ status, setStatus ] = useState( null );
	const [ settings, setSettings ] = useState( null );
	const [ busy, setBusy ] = useState( '' );
	const [ constants, setConstants ] = useState( { DISALLOW_FILE_EDIT: true, DISALLOW_FILE_MODS: false, FORCE_SSL_ADMIN: false } );
	const [ exposure, setExposure ] = useState( null );
	const [ exposureBusy, setExposureBusy ] = useState( '' );
	const [ learning, setLearning ] = useState( [] );
	const [ nsInput, setNsInput ] = useState( '' );
	const [ authorTarget, setAuthorTarget ] = useState( null );
	const [ corsInput, setCorsInput ] = useState( '' );

	const load = async () => {
		const [ st, se, ex ] = await Promise.all( [
			api.get( '/hardening/status' ), api.get( '/settings' ), api.get( '/hardening/exposure' ),
		] );
		setStatus( st );
		setSettings( se.hardening || {} );
		setExposure( ex );
		if ( st.config ) {
			setConstants( {
				DISALLOW_FILE_EDIT: !! st.config.DISALLOW_FILE_EDIT,
				DISALLOW_FILE_MODS: !! st.config.DISALLOW_FILE_MODS,
				FORCE_SSL_ADMIN: !! st.config.FORCE_SSL_ADMIN,
			} );
		}
		if ( st.runtime && st.runtime.restrict_rest_all ) {
			api.get( '/hardening/rest-learning' ).then( ( d ) => setLearning( d.items || [] ) ).catch( () => {} );
		}
	};

	useEffect( () => { load().catch( ( e ) => store.toast( e.message, 'error' ) ); }, [] );

	const scanExposure = async () => {
		setExposureBusy( 'scan' );
		try {
			setExposure( await api.post( '/hardening/exposure-scan', {} ) );
			store.toast( __( 'Attack surface scan complete.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setExposureBusy( '' );
		}
	};

	const fixExposure = async ( id ) => {
		setExposureBusy( id );
		try {
			const res = await api.post( '/hardening/exposure-fix', { id } );
			store.toast( res.message || __( 'Done.', 'loyal-security' ), res.ok === false ? 'error' : 'success' );
			setExposure( await api.get( '/hardening/exposure' ) );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setExposureBusy( '' );
		}
	};

	const saveAuthorArchives = async ( patch ) => {
		setSettings( { ...settings, ...patch } );
		try {
			await api.post( '/settings/hardening', patch );
			store.toast( __( 'Saved \u2014 applies on the next page load.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const saveAuthorTarget = () => {
		if ( null === authorTarget ) {
			return;
		}
		saveAuthorArchives( { author_archive_target: authorTarget.trim() } );
		setAuthorTarget( null );
	};

	const saveNamespaces = async ( next ) => {
		setSettings( { ...settings, rest_public_namespaces: next } );
		try {
			await api.post( '/settings/hardening', { rest_public_namespaces: next } );
			store.toast( __( 'Saved — applies on the next page load.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const addNamespace = () => {
		const ns = nsInput.trim().replace( /^\/+|\/+$/g, '' );
		if ( '' === ns ) return;
		const current = settings.rest_public_namespaces || [];
		if ( current.includes( ns ) ) { setNsInput( '' ); return; }
		saveNamespaces( [ ...current, ns ] );
		setNsInput( '' );
	};

	const removeNamespace = ( ns ) => {
		saveNamespaces( ( settings.rest_public_namespaces || [] ).filter( ( n ) => n !== ns ) );
	};

	const saveCorsAllowlist = async ( next ) => {
		setSettings( { ...settings, rest_cors_allowlist: next } );
		try {
			await api.post( '/settings/hardening', { rest_cors_allowlist: next } );
			store.toast( __( 'Saved — applies on the next page load.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const addCorsOrigin = () => {
		const origin = corsInput.trim().replace( /\/+$/, '' );
		if ( '' === origin ) return;
		// An origin is scheme + host (+ port) only; anything else can never match a request.
		if ( ! /^https?:\/\/[a-z0-9.-]+(:\d+)?$/i.test( origin ) ) {
			store.toast( __( 'Enter an origin like https://app.example.com (no path).', 'loyal-security' ), 'error' );
			return;
		}
		const current = settings.rest_cors_allowlist || [];
		if ( current.includes( origin ) ) { setCorsInput( '' ); return; }
		saveCorsAllowlist( [ ...current, origin ] );
		setCorsInput( '' );
	};

	const removeCorsOrigin = ( origin ) => {
		saveCorsAllowlist( ( settings.rest_cors_allowlist || [] ).filter( ( o ) => o !== origin ) );
	};

	const toggleRuntime = async ( key, value ) => {
		setSettings( { ...settings, [ key ]: value } );
		try {
			await api.post( '/settings/hardening', { [ key ]: value } );
			store.toast( __( 'Saved — applies on the next page load.', 'loyal-security' ), 'success' );
		} catch ( e ) {
			store.toast( e.message, 'error' );
		}
	};

	const serverRules = async ( action ) => {
		setBusy( 'server' );
		try {
			const res = await api.post( '/hardening/server-rules', { action } );
			if ( 'revert' !== action && status && false === status.htaccess_honoured ) {
				store.toast( __( "This server ignores .htaccess files. Add the Nginx rules to your server configuration instead.", 'loyal-security' ), 'error' );
			} else if ( 'revert' === action ) {
				store.toast( __( 'Server rules removed.', 'loyal-security' ), 'success' );
			} else if ( res && res.result && res.result.error ) {
				// The write succeeded but the site failed its post-apply health check, so it was
				// automatically reverted — tell the admin what happened rather than a bare
				// "applied" that would leave them thinking the rules are still in effect.
				store.toast( sprintf( /* translators: %s: error message. */ __( 'Rolled back automatically: %s', 'loyal-security' ), res.result.error ), 'error' );
			} else if ( res && false === res.ok ) {
				store.toast( __( 'Could not apply server rules — check that .htaccess is writable.', 'loyal-security' ), 'error' );
			} else {
				store.toast( __( 'Server rules applied.', 'loyal-security' ), 'success' );
			}
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	// One rule group on or off (KAN-228). Every other group is left as it is.
	const serverRuleGroup = async ( group, on ) => {
		setBusy( 'group:' + group );
		try {
			const res = await api.post( '/hardening/server-rules', { action: 'group', group, on } );
			if ( res && res.result && res.result.error ) {
				store.toast( sprintf( /* translators: %s: error message. */ __( 'Not changed: %s', 'loyal-security' ), res.result.error ), 'error' );
			} else if ( res && false === res.ok ) {
				store.toast( __( 'Could not change the server rules — check that .htaccess is writable.', 'loyal-security' ), 'error' );
			} else {
				store.toast( on ? __( 'Rule applied.', 'loyal-security' ) : __( 'Rule removed.', 'loyal-security' ), 'success' );
			}
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	const applyConfig = async ( action ) => {
		setBusy( 'config' );
		try {
			const body = action === 'revert' ? { action: 'revert' } : constants;
			const res = await api.post( '/hardening/config', body );
			store.toast( res.message || __( 'Done.', 'loyal-security' ), res.ok === false ? 'error' : 'success' );
			load();
		} catch ( e ) {
			store.toast( e.message, 'error' );
		} finally {
			setBusy( '' );
		}
	};

	if ( ! status || ! settings ) {
		return h( 'div', { className: 'ts-loading' }, h( Spinner, null ) );
	}

	const exposureItems = ( exposure && exposure.items ) || [];
	// How old the stored scan is; a result older than the configured number of days is called out next to the Scan now button. No scan is started by this.
	const exposureAge = exposure && exposure.scanned_at ? resultAge( exposure.scanned_at, Date.now(), configuredStaleDays( window.LoyalSecurity ) ) : null;
	const exposedCount  = exposureItems.filter( ( f ) => 'exposed' === f.status ).length;

	return h(
		Fragment,
		null,
		h(
			Card,
			{
				title: __( '🔎 Attack Surface Scan', 'loyal-security' ),
				actions: h( Fragment, null,
					exposureAge && exposureAge.stale && h( 'span', { className: 'ts-muted ts-exposure-stale', style: { fontSize: '12px', marginInlineEnd: '10px' } },
						sprintf( /* translators: %s: number of days since the Attack Surface Scan last ran. */ _n( 'This result is %s day old. Run the scan again to check the current state.', 'This result is %s days old. Run the scan again to check the current state.', exposureAge.days, 'loyal-security' ), exposureAge.days )
					),
					h( Button, { variant: 'primary', disabled: !! exposureBusy, onClick: scanExposure }, 'scan' === exposureBusy ? __( 'Scanning…', 'loyal-security' ) : __( 'Scan now', 'loyal-security' ) )
				),
			},
			h( 'p', null, __( 'Checks for exposed backup/config files, version-disclosure files, a reachable debug.log, and settings that leave XML-RPC or author enumeration open.', 'loyal-security' ) ),
			! exposureItems.length
				? h( EmptyState, { icon: '🔎', title: __( 'No scan yet', 'loyal-security' ), hint: __( 'Click "Scan now" to check your attack surface.', 'loyal-security' ) } )
				: h( 'div', { className: 'ts-exposure-list' },
					exposureItems.map( ( f ) => h( 'div', { key: f.id, className: 'ts-row' },
						h( 'div', { className: 'ts-row__label' },
							h( 'span', { className: 'ts-row__name' },
								h( 'strong', null, f.title ),
								h( Badge, { tone: EXPOSURE_STATUS_TONE[ f.status ] || 'neutral' }, EXPOSURE_STATUS_LABEL[ f.status ] || f.status )
							),
							h( 'span', null, f.detail ),
							f.snippet && h( 'details', { className: 'ts-details' },
								h( 'summary', null, __( 'Nginx rules to add', 'loyal-security' ) ),
								h( 'pre', null, f.snippet )
							)
						),
						f.fix && h( Button, {
							variant: 'danger',
							disabled: !! exposureBusy || !! busy,
							onClick: () => fixExposure( f.fix.id ),
						}, exposureBusy === f.fix.id ? __( 'Working…', 'loyal-security' ) : f.fix.label ),
						// Every fix can be taken back from the same row (KAN-228).
						! f.fix && f.undo && h( Button, {
							variant: 'secondary',
							disabled: !! exposureBusy || !! busy,
							onClick: () => fixExposure( f.undo.id ),
						}, exposureBusy === f.undo.id ? __( 'Working…', 'loyal-security' ) : f.undo.label )
					) )
				),
			exposure && exposure.scanned_at
				? h( 'p', { className: 'ts-muted' }, sprintf( /* translators: 1: date and time, 2: how long ago, for example "3 days ago". */ __( 'Last scanned: %1$s (%2$s)', 'loyal-security' ), new Date( exposure.scanned_at * 1000 ).toLocaleString(), exposureAge.days < 1 ? __( 'today', 'loyal-security' ) : sprintf( /* translators: %s: number of days. */ _n( '%s day ago', '%s days ago', exposureAge.days, 'loyal-security' ), exposureAge.days ) ) )
				: null,
			exposedCount > 0 && h( 'p', { className: 'ts-notice ts-notice--danger' }, sprintf( /* translators: %s: number of findings. */ _n( '%s finding needs attention.', '%s findings need attention.', exposedCount, 'loyal-security' ), exposedCount ) )
		),

		h(
			Card,
			{ title: __( 'Runtime hardening', 'loyal-security' ) },
			RUNTIME_ITEMS.map( ( [ key, label, hint ] ) =>
				h( 'div', { key, className: 'ts-row' },
					h( 'div', { className: 'ts-row__label' },
						h( 'span', { className: 'ts-row__name' },
							h( 'strong', null, label ),
							h( InfoTip, { help: settingHelp( 'hardening', key ), label } )
						),
						h( 'span', null, hint )
					),
					h( Toggle, { checked: !! settings[ key ], onChange: ( v ) => toggleRuntime( key, v ) } )
				)
			),

			// Author archives are a choice, not a switch, so they get a select rather than a
			// Toggle — which is why this row is written out instead of living in RUNTIME_ITEMS.
			h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' },
						h( 'strong', null, __( 'Author archive pages', 'loyal-security' ) ),
						h( InfoTip, { help: settingHelp( 'hardening', 'author_archives' ), label: __( 'Author archive pages', 'loyal-security' ) } )
					),
					h( 'span', null, __( 'What /author/<name>/ does. Every byline links there, which confirms a real login name.', 'loyal-security' ) )
				),
				h( 'select',
					{
						id: 'ts-author-archives', name: 'author_archives',
						className: 'ts-select',
						value: settings.author_archives || 'allow',
						onChange: ( e ) => saveAuthorArchives( { author_archives: e.target.value } ),
					},
					h( 'option', { value: 'allow' }, __( 'Leave as they are', 'loyal-security' ) ),
					h( 'option', { value: 'home' }, __( 'Redirect to the home page', 'loyal-security' ) ),
					h( 'option', { value: 'page' }, __( 'Redirect to a page I choose', 'loyal-security' ) ),
					h( 'option', { value: '404' }, __( 'Show "not found"', 'loyal-security' ) )
				)
			),

			'page' === ( settings.author_archives || 'allow' ) && h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' },
						h( 'strong', null, __( 'Redirect author archives to', 'loyal-security' ) ),
						h( InfoTip, { help: settingHelp( 'hardening', 'author_archive_target' ), label: __( 'Redirect author archives to', 'loyal-security' ) } )
					),
					h( 'span', null, __( 'A page ID, a page slug, or a path such as /about/. Left empty, or if the page cannot be found, visitors go to the home page.', 'loyal-security' ) )
				),
				h( 'span', { className: 'ts-actions-row' },
					h( 'input', {
						id: 'ts-author-archive-target', name: 'author_archive_target',
						type: 'text',
						placeholder: __( 'e.g. /about/', 'loyal-security' ),
						value: null === authorTarget ? ( settings.author_archive_target || '' ) : authorTarget,
						onChange: ( e ) => setAuthorTarget( e.target.value ),
						onKeyDown: ( e ) => e.key === 'Enter' && saveAuthorTarget(),
					} ),
					h( Button, {
						variant: 'primary',
						disabled: null === authorTarget || authorTarget.trim() === ( settings.author_archive_target || '' ),
						onClick: saveAuthorTarget,
					}, __( 'Save', 'loyal-security' ) )
				)
			)
		),

		h(
			Card,
			{ title: __( 'REST API protection', 'loyal-security' ) },
			h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' },
						h( 'strong', null, __( 'Restrict REST users endpoint', 'loyal-security' ) ),
						h( InfoTip, { help: settingHelp( 'hardening', 'restrict_rest_users' ), label: __( 'Restrict REST users endpoint', 'loyal-security' ) } )
					),
					h( 'span', null, __( 'Hides /wp-json/wp/v2/users from anonymous callers.', 'loyal-security' ) )
				),
				h( Toggle, { checked: !! settings.restrict_rest_users, onChange: ( v ) => toggleRuntime( 'restrict_rest_users', v ) } )
			),
			h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' },
						h( 'strong', null, __( 'Restrict cross-origin API access (CORS)', 'loyal-security' ) ),
						h( InfoTip, { help: settingHelp( 'hardening', 'restrict_rest_cors' ), label: __( 'Restrict cross-origin API access (CORS)', 'loyal-security' ) } )
					),
					h( 'span', null, __( 'By default WordPress lets any website read your REST API using a logged-in visitor’s cookies. This limits that to your own site plus the origins allowed below.', 'loyal-security' ) )
				),
				h( Toggle, { checked: !! settings.restrict_rest_cors, onChange: ( v ) => toggleRuntime( 'restrict_rest_cors', v ) } )
			),
			settings.restrict_rest_cors && h( 'div', { className: 'ts-row' },
				h( 'div', { style: { width: '100%' } },
					h( 'div', { className: 'ts-row__label' }, h( 'strong', null, __( 'Trusted cross-origin callers', 'loyal-security' ) ) ),
					h( 'div', { className: 'ts-pills' },
						( settings.rest_cors_allowlist || [] ).map( ( origin ) => h( Badge, { key: origin, tone: 'info' },
							origin, ' ', h( 'a', { href: '#', 'aria-label': sprintf( /* translators: %s: the item being removed, e.g. a host, origin or namespace. */ __( 'Remove %s', 'loyal-security' ), origin ), onClick: ( e ) => { e.preventDefault(); removeCorsOrigin( origin ); } }, '×' )
						) )
					),
					h( 'div', { className: 'ts-actions-row' },
						h( 'input', {
							id: 'ts-rest-cors-origin', name: 'rest_cors_origin',
							type: 'text', placeholder: __( 'e.g. https://app.example.com', 'loyal-security' ), value: corsInput,
							onChange: ( e ) => setCorsInput( e.target.value ),
							onKeyDown: ( e ) => e.key === 'Enter' && addCorsOrigin(),
						} ),
						h( Button, { onClick: addCorsOrigin }, __( 'Add', 'loyal-security' ) )
					)
				)
			),
			h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' },
						h( 'strong', null, __( 'Require auth for entire REST API', 'loyal-security' ) ),
						h( InfoTip, { help: settingHelp( 'hardening', 'restrict_rest_all' ), label: __( 'Require auth for entire REST API', 'loyal-security' ) } )
					),
					h( 'span', null, __( 'Blocks all anonymous REST access except the namespaces exempted below — needed by WooCommerce, most form plugins, etc.', 'loyal-security' ) )
				),
				h( Toggle, { checked: !! settings.restrict_rest_all, onChange: ( v ) => toggleRuntime( 'restrict_rest_all', v ) } )
			),
			window.LoyalSecurity && window.LoyalSecurity.woocommerce && h( 'div', { className: 'ts-hint' },
				h( 'p', { className: 'ts-muted' }, __( 'WooCommerce is active: the routes that payment providers call (WooPayments, PayPal, Mollie, Klarna and others), and the ones your checkout page uses, are let through automatically so payments are not interrupted. Any other integration that calls your site without signing in can be added to the always-public list below.', 'loyal-security' ) ),
				( status.runtime && status.runtime.rest_gateway_routes && status.runtime.rest_gateway_routes.length > 0 ) && h( 'details', null,
					h( 'summary', null, __( 'Routes let through automatically', 'loyal-security' ) ),
					h( 'ul', null, status.runtime.rest_gateway_routes.map( ( route ) => h( 'li', { key: route }, h( 'code', null, route ) ) ) )
				)
			),
			settings.restrict_rest_all && h( 'div', { className: 'ts-row' },
				h( 'div', { className: 'ts-row__label' },
					h( 'span', { className: 'ts-row__name' }, h( 'strong', null, __( 'Learning mode', 'loyal-security' ) ) ),
					h( 'span', null, __( 'While on, anonymous REST hits are only logged, never blocked — review the list below, then turn this off to start enforcing.', 'loyal-security' ) )
				),
				h( Toggle, { checked: !! settings.rest_learning_mode, onChange: ( v ) => toggleRuntime( 'rest_learning_mode', v ) } )
			),
			h( 'div', { className: 'ts-row__label' }, h( 'strong', null, __( 'Always-public namespaces (exempt from the switch above)', 'loyal-security' ) ) ),
			h( 'div', { className: 'ts-pills' },
				( settings.rest_public_namespaces || [] ).map( ( ns ) => h( Badge, { key: ns, tone: 'info' },
					ns, ' ', h( 'a', { href: '#', 'aria-label': sprintf( /* translators: %s: the item being removed, e.g. a host, origin or namespace. */ __( 'Remove %s', 'loyal-security' ), ns ), onClick: ( e ) => { e.preventDefault(); removeNamespace( ns ); } }, '×' )
				) )
			),
			h( 'div', { className: 'ts-actions-row' },
				h( 'input', {
					id: 'ts-rest-public-namespace', name: 'rest_public_namespace',
					type: 'text', placeholder: __( 'e.g. my-plugin/v1', 'loyal-security' ), value: nsInput,
					onChange: ( e ) => setNsInput( e.target.value ),
					onKeyDown: ( e ) => e.key === 'Enter' && addNamespace(),
				} ),
				h( Button, { onClick: addNamespace }, __( 'Add', 'loyal-security' ) )
			),
			settings.restrict_rest_all && settings.rest_learning_mode && h( Fragment, null,
				h( 'div', { className: 'ts-row__label', style: { marginTop: '12px' } }, h( 'strong', null, __( 'Anonymous REST activity seen', 'loyal-security' ) ) ),
				! learning.length
					? h( 'p', { className: 'ts-muted' }, __( 'No anonymous REST traffic observed yet.', 'loyal-security' ) )
					: h( ScrollPanel, { maxHeight: '420px' },
						h( 'table', { className: 'ts-table' },
							h( 'thead', null, h( 'tr', null, h( 'th', null, __( 'Namespace', 'loyal-security' ) ), h( 'th', null, __( 'Hits', 'loyal-security' ) ), h( 'th', null, __( 'Last seen', 'loyal-security' ) ), h( 'th', null, '' ) ) ),
							h( 'tbody', null, learning.map( ( row ) => h( 'tr', { key: row.namespace },
								h( 'td', null, h( 'code', null, row.namespace ) ),
								h( 'td', null, row.count ),
								h( 'td', null, new Date( row.last_seen * 1000 ).toLocaleString() ),
								h( 'td', null, h( Button, { variant: 'ghost', onClick: () => { const cur = settings.rest_public_namespaces || []; if ( ! cur.includes( row.namespace ) ) saveNamespaces( [ ...cur, row.namespace ] ); } }, __( 'Exempt', 'loyal-security' ) ) )
							) ) )
						)
					)
			),
			h( 'p', null, h( 'a', { href: '#/rest-inventory' }, __( 'Full route inventory & rate limits →', 'loyal-security' ) ) )
		),

		h(
			Card,
			{
				title: __( 'Server rules (.htaccess)', 'loyal-security' ),
				actions: false === status.htaccess_honoured
					? h( Badge, { tone: 'warning' }, __( "Can't be verified", 'loyal-security' ) )
					: h( Badge, { tone: status.server_rules ? 'success' : 'neutral' }, status.server_rules ? __( 'Applied', 'loyal-security' ) : __( 'Not applied', 'loyal-security' ) ),
			},
			h( 'p', null, __( 'Each rule can be switched on and off on its own, or all at once with the buttons below. ZIP files in your media uploads stay downloadable unless you also block them.', 'loyal-security' ) ),
			false !== status.htaccess_honoured && status.server_rule_info && h( 'div', { className: 'ts-server-rule-groups' },
				Object.keys( status.server_rule_info ).map( ( group ) => {
					const info    = status.server_rule_info[ group ];
					const applied = ( status.server_rule_groups || [] ).includes( group );
					// The ZIP option only means something while backup and archive files are blocked.
					if ( 'zip_uploads' === group && ! ( status.server_rule_groups || [] ).includes( 'backups' ) ) {
						return null;
					}
					return h( 'div', { key: group, className: 'ts-row' + ( 'zip_uploads' === group ? ' ts-row--sub' : '' ) },
						h( 'div', { className: 'ts-row__label' },
							h( 'span', { className: 'ts-row__name' }, h( 'strong', null, info.label ) ),
							h( 'span', null, info.help )
						),
						h( Toggle, {
							id: 'ts-server-rule-' + group,
							ariaLabel: info.label,
							checked: applied,
							disabled: !! busy || !! exposureBusy,
							onChange: ( v ) => serverRuleGroup( group, v ),
						} )
					);
				} )
			),
			false === status.htaccess_honoured
				? h( 'p', { className: 'ts-notice ts-notice--warning' }, __( "This server ignores .htaccess files, so the plugin can't apply or verify these rules. Add the Nginx rules below to your server configuration, then reload Nginx.", 'loyal-security' ) )
				: h( 'div', { className: 'ts-actions-row' },
					h( Button, { variant: 'primary', disabled: !! busy || !! exposureBusy, onClick: () => serverRules( 'apply' ) }, busy === 'server' ? __( 'Working…', 'loyal-security' ) : __( 'Apply all server rules', 'loyal-security' ) ),
					status.server_rules && h( Button, { variant: 'danger', disabled: !! busy || !! exposureBusy, onClick: () => serverRules( 'revert' ) }, __( 'Remove all', 'loyal-security' ) )
				),
			h( 'details', { className: 'ts-details', open: false === status.htaccess_honoured },
				h( 'summary', null, false === status.htaccess_honoured ? __( 'Nginx rules to add', 'loyal-security' ) : __( 'Nginx equivalent (manual)', 'loyal-security' ) ),
				h( 'pre', null, status.nginx )
			)
		),

		h(
			Card,
			{
				title: __( 'wp-config.php hardening', 'loyal-security' ),
				actions: h( Badge, { tone: status.config && status.config.writable ? 'info' : 'danger' }, status.config && status.config.writable ? __( 'Writable', 'loyal-security' ) : __( 'Not writable', 'loyal-security' ) ),
			},
			[
				[ 'DISALLOW_FILE_EDIT', __( 'Disable theme/plugin file editor', 'loyal-security' ) ],
				[ 'DISALLOW_FILE_MODS', __( 'Lockdown: block all plugin/theme installs & updates', 'loyal-security' ) ],
				[ 'FORCE_SSL_ADMIN', __( 'Force SSL for admin & logins', 'loyal-security' ) ],
			].map( ( [ key, label ] ) =>
				h( 'div', { key, className: 'ts-row' },
					h( 'div', { className: 'ts-row__label' },
						h( 'span', { className: 'ts-row__name' },
							h( 'strong', null, label ),
							h( InfoTip, { help: settingHelp( 'hardening', key ), label } )
						),
						h( 'span', null, key )
					),
					h( Toggle, { checked: !! constants[ key ], onChange: ( v ) => setConstants( { ...constants, [ key ]: v } ) } )
				)
			),
			h( 'div', { className: 'ts-actions-row' },
				h( Button, { variant: 'primary', disabled: busy === 'config' || ! ( status.config && status.config.writable ), onClick: () => applyConfig( 'apply' ) }, busy === 'config' ? __( 'Writing…', 'loyal-security' ) : __( 'Apply to wp-config.php', 'loyal-security' ) ),
				status.config && status.config.block_present && h( Button, { variant: 'danger', disabled: busy === 'config', onClick: () => applyConfig( 'revert' ) }, __( 'Remove', 'loyal-security' ) )
			)
		)
	);
}
