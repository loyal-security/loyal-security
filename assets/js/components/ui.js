/**
 * Reusable presentational components shared across panels.
 */
import { h, cx, useState, useEffect, useRef, render, createRoot } from '../el.js';
import { useStore } from '../store.js';
import { __, sprintf } from '../i18n.js';

export function Spinner( { label } ) {
	return h( 'span', { className: 'ts-spinner', role: 'status', 'aria-label': label || __( 'Loading', 'loyal-security' ) } );
}

/** Labeled form-field wrapper (label + control + optional hint) shared by any settings-style
 * form — originally local to AgencyPanel.js, promoted here once a second file needed it too. */
export function FieldRow( { label, hint, children, id } ) {
	return h(
		'div',
		{ className: 'ts-agency-field' },
		h( 'label', { className: 'ts-agency-field__label', htmlFor: id }, label ),
		children,
		hint && h( 'p', { className: 'ts-agency-field__hint' }, hint )
	);
}

export function Card( { title, actions, children, className, id } ) {
	return h(
		'section',
		// An id makes a card a target: "Open full settings" in the Bot Management tiles scrolls to it and focuses it.
		{ className: cx( 'ts-card', className ), id: id || undefined, tabIndex: id ? -1 : undefined },
		( title || actions ) &&
			h(
				'header',
				{ className: 'ts-card__head' },
				title && h( 'h2', { className: 'ts-card__title' }, title ),
				actions && h( 'div', { className: 'ts-card__actions' }, actions )
			),
		h( 'div', { className: 'ts-card__body' }, children )
	);
}

/**
 * A fixed-height, independently-scrolling container for content that would otherwise make the
 * whole page scroll as one long unit (long lists, tables, activity feeds). Children scroll inside
 * this box on their own scrollbar; the rest of the page — and the page's own scroll position —
 * stays put. Pass `maxHeight` to override the default for content that needs more or less room.
 */
export function ScrollPanel( { children, maxHeight = '360px', className } ) {
	return h(
		'div',
		{ className: cx( 'ts-scroll-panel', className ), style: { maxHeight } },
		children
	);
}

export function Button( { children, onClick, variant = 'default', disabled, type = 'button', title } ) {
	return h(
		'button',
		{
			type,
			title,
			disabled: !! disabled,
			onClick,
			className: cx( 'ts-btn', 'ts-btn--' + variant, { 'is-disabled': !! disabled } ),
		},
		children
	);
}

export function Badge( { children, tone = 'neutral' } ) {
	// A bare number is a count: it gets a minimum width so a single digit renders as a circle.
	return h( 'span', { className: cx( 'ts-badge', 'ts-badge--' + tone, 'number' === typeof children && 'ts-badge--count' ) }, children );
}

let toggleAutoId = 0;

/**
 * The title of the row a control sits in, to name the control by (aria-labelledby): the bold title first, so an info tip or a hint
 * beside it is not read out as part of the name.
 *
 * @param {Element|null} control The control.
 * @return {Element|null}
 */
export function rowNameNode( control ) {
	const row = control && control.closest ? control.closest( '.ts-row' ) : null;
	if ( ! row ) return null;
	return row.querySelector( '.ts-row__name strong' ) || row.querySelector( '.ts-row__name' ) || row.querySelector( '.ts-row__label strong' );
}

/**
 * The name of a setting row. For a switch it is plain text that names the switch (aria-labelledby), never a <label for>: only the
 * switch itself is a click target, so a mis-click on the name cannot change a setting. For any other control it stays a label, so a
 * click on it moves focus to the field.
 *
 * @param {Object}  props
 * @param {string}  props.id       The control's id.
 * @param {boolean} props.toggle   Whether the control is a switch.
 * @param {*}       props.children The name (and anything beside it, such as an info tip).
 * @param {*}       props.title    The visible title; it is what names a switch.
 */
export function RowName( { id, toggle, children, title } ) {
	if ( toggle ) {
		return h( 'span', { className: 'ts-row__name' }, h( 'strong', { id: id + '-name' }, title ), children );
	}
	return h( 'label', { className: 'ts-row__name', htmlFor: id }, h( 'strong', null, title ), children );
}

/**
 * A switch (a native checkbox, so its on/off state is announced as checked / not checked). Only the switch itself is clickable (the
 * invisible checkbox covers the track and nothing else): the text beside it is not a label, so clicking the text does nothing.
 * The switch is named for assistive technology by `ariaLabel` (when the visible text alone, "On" / "Off", would not say what it
 * switches), else by the text beside it, else by `labelledBy`, else by the title of the row it sits in.
 */
export function Toggle( { checked, onChange, label, disabled, id, name, describedBy, ariaLabel, labelledBy } ) {
	const [ autoId ] = useState( () => 'ts-toggle-' + ( ++toggleAutoId ) );
	const fieldId = id || autoId;
	const labelId = fieldId + '-label';
	const ref = useRef( null );
	useEffect( () => {
		const el = ref.current;
		if ( ! el || label || ariaLabel || labelledBy ) return;
		const node = rowNameNode( el );
		if ( ! node ) return;
		if ( ! node.id ) node.id = fieldId + '-name';
		el.setAttribute( 'aria-labelledby', node.id );
	} );
	return h(
		'span',
		{ className: cx( 'ts-toggle', { 'ts-toggle--disabled': !! disabled } ) },
		h(
			'span',
			{ className: 'ts-toggle__box' },
			h( 'input', {
				ref,
				id: fieldId,
				name: name || fieldId,
				type: 'checkbox',
				checked: !! checked,
				disabled: !! disabled,
				'aria-describedby': describedBy || undefined,
				'aria-label': ariaLabel || undefined,
				'aria-labelledby': ariaLabel ? undefined : ( label ? labelId : ( labelledBy || undefined ) ),
				onChange: disabled ? undefined : ( e ) => onChange( e.target.checked ),
			} ),
			h( 'span', { className: 'ts-toggle__track' }, h( 'span', { className: 'ts-toggle__thumb' } ) )
		),
		label && h( 'span', { className: 'ts-toggle__label', id: labelId }, label )
	);
}

export function EmptyState( { icon = '🛡️', title, hint } ) {
	return h(
		'div',
		{ className: 'ts-empty' },
		h( 'div', { className: 'ts-empty__icon' }, icon ),
		h( 'h3', null, title ),
		hint && h( 'p', null, hint )
	);
}

/**
 * Retryable error state for a panel's initial data load. Distinct from EmptyState: a failed
 * request must never be presented the same as "genuinely nothing here" (a false all-clear on a
 * security dashboard is worse than an ugly error), and must never leave the panel stuck on a
 * bare spinner forever with no way to recover but a full page reload.
 */
export function LoadError( { message, onRetry } ) {
	return h(
		'div',
		{ className: 'ts-notice ts-notice--danger', style: { display: 'flex', alignItems: 'center', gap: '8px', justifyContent: 'space-between' } },
		h( 'span', null, '⚠️ ' + ( message || __( 'Something went wrong loading this data.', 'loyal-security' ) ) ),
		onRetry && h( Button, { variant: 'ghost', onClick: onRetry }, __( 'Retry', 'loyal-security' ) )
	);
}

export function severityTone( severity ) {
	if ( severity >= 40 ) return 'danger';
	if ( severity >= 30 ) return 'warning';
	if ( severity >= 20 ) return 'info';
	return 'neutral';
}

/**
 * An (i) help button that reveals a popover explaining a setting: what it does, what
 * happens when enabled, and the security risk if disabled/misconfigured. Pass a `help`
 * object shaped { what, on, off, examples } (see settings-help.js); any field may be omitted.
 * `examples` is plain text, one example per line, shown in a block of its own.
 * Click (or tap, or Enter / Space on the focused button) to toggle; Escape, the ✕ or the backdrop
 * closes it, and Escape returns focus to the button. While it is open Escape closes ONLY the tip,
 * never the dialog it sits in.
 */
let infoTipSeq = 0;

export function InfoTip( { help, label } ) {
	const [ open, setOpen ] = useState( false );
	const btnRef = useRef( null );
	const idRef = useRef( null );
	if ( null === idRef.current ) {
		infoTipSeq += 1;
		idRef.current = 'ts-infotip-' + infoTipSeq;
	}
	// Popovers default to opening rightward/downward from the icon (see .ts-infotip__pop's
	// `left: 0; top: calc(100% + 8px)`), which overflows the viewport — and, worse, forces an
	// unwanted horizontal scrollbar on an ancestor Modal — whenever the icon sits near the right
	// edge of a card or a narrow popup (e.g. the last item in a 2-column settings grid). Measured
	// after paint and flipped to anchor from the opposite edge instead of guessing from layout.
	const [ flip, setFlip ] = useState( { x: false, y: false } );
	const popRef = useRef( null );

	useEffect( () => {
		if ( ! open || ! popRef.current ) return;
		const rect = popRef.current.getBoundingClientRect();
		setFlip( {
			x: rect.right > window.innerWidth - 8,
			y: rect.bottom > window.innerHeight - 8,
		} );
	}, [ open ] );

	// Escape closes the tip. Registered on window in the capture phase so it runs before a dialog's own
	// Escape handler (a document listener) and stops the event there: one Escape, one thing closes.
	useEffect( () => {
		if ( ! open ) return undefined;
		const onKey = ( e ) => {
			if ( 'Escape' !== e.key && 'Esc' !== e.key ) return;
			e.stopPropagation();
			e.preventDefault();
			setOpen( false );
			if ( btnRef.current ) btnRef.current.focus();
		};
		window.addEventListener( 'keydown', onKey, true );
		return () => window.removeEventListener( 'keydown', onKey, true );
	}, [ open ] );

	if ( ! help ) return null;

	return h(
		'span',
		{ className: 'ts-infotip' },
		h(
			'button',
			{
				type: 'button',
				className: 'ts-infotip__btn',
				ref: btnRef,
				'aria-label': label ? sprintf( /* translators: %s: name of the setting being explained. */ __( 'Explain: %s', 'loyal-security' ), label ) : __( 'What does this do?', 'loyal-security' ),
				'aria-expanded': open ? 'true' : 'false',
				'aria-controls': open ? idRef.current : undefined,
				onClick: ( e ) => { e.preventDefault(); e.stopPropagation(); setOpen( ! open ); },
			},
			'i'
		),
		open && h(
			'span',
			null,
			h( 'span', { className: 'ts-infotip__backdrop', onClick: () => setOpen( false ) } ),
			h(
				'span',
				{
					className: cx( 'ts-infotip__pop', flip.x && 'ts-infotip__pop--right', flip.y && 'ts-infotip__pop--up' ),
					id: idRef.current,
					role: 'dialog',
					'aria-label': label || __( 'What does this do?', 'loyal-security' ),
					ref: popRef,
				},
				label && h( 'span', { className: 'ts-infotip__title' }, label ),
				help.what && h( 'span', { className: 'ts-infotip__what' }, help.what ),
				help.scope && h(
					'span',
					{ className: 'ts-infotip__row ts-infotip__row--eg' },
					h( 'span', { className: 'ts-infotip__tag' }, __( 'What it covers', 'loyal-security' ) ),
					h( 'span', null, help.scope )
				),
				help.examples && h(
					'span',
					{ className: 'ts-infotip__row ts-infotip__row--eg' },
					h( 'span', { className: 'ts-infotip__tag' }, __( 'Examples', 'loyal-security' ) ),
					h( 'span', { className: 'ts-infotip__code' }, help.examples )
				),
				help.on && h(
					'span',
					{ className: 'ts-infotip__row ts-infotip__row--on' },
					h( 'span', { className: 'ts-infotip__tag' }, __( 'When enabled', 'loyal-security' ) ),
					h( 'span', null, help.on )
				),
				help.off && h(
					'span',
					{ className: 'ts-infotip__row ts-infotip__row--off' },
					h( 'span', { className: 'ts-infotip__tag' }, __( 'Risk if off', 'loyal-security' ) ),
					h( 'span', null, help.off )
				),
				h( 'button', { type: 'button', className: 'ts-infotip__close', 'aria-label': __( 'Close', 'loyal-security' ), onClick: () => setOpen( false ) }, '✕' )
			)
		)
	);
}

/* ---------------------------------------------------------------------------------------------
 * Focus handling shared by Modal and ConfirmDialog (KAN-122).
 *
 * The first three declarations (FOCUSABLE, focusableWithin, tabTarget) are pure: they use only the
 * element they are given, so docs/tests/kan122-modal-focus.test.cjs lifts them out of this file by
 * name and runs them without a browser. Keep them free of imports and module state.
 * ------------------------------------------------------------------------------------------- */

/** What a Tab key can reach. A negative tabindex is dropped by focusableWithin(). */
const FOCUSABLE = 'a[href], area[href], button, input:not([type="hidden"]), select, textarea, summary, iframe, audio[controls], video[controls], [contenteditable]:not([contenteditable="false"]), [tabindex]';

/**
 * The elements inside `root` that Tab can reach, in DOM order: not disabled, not hidden, not taken
 * out of the tab order with a negative tabindex, and actually rendered (a closed <details> body or
 * a display:none subtree has no layout box).
 *
 * @param {Element}  root
 * @param {Function} [isVisible] Replaces the layout test (the unit test has no layout).
 * @return {Element[]}
 */
function focusableWithin( root, isVisible ) {
	const visible = isVisible || ( ( el ) => !! ( el.offsetWidth || el.offsetHeight || ( el.getClientRects && el.getClientRects().length ) ) );
	return Array.prototype.filter.call( root.querySelectorAll( FOCUSABLE ), ( el ) => {
		const tabindex = el.getAttribute( 'tabindex' );
		if ( null !== tabindex && parseInt( tabindex, 10 ) < 0 ) return false;
		if ( el.disabled || el.hidden ) return false;
		return visible( el );
	} );
}

/**
 * Where a Tab (or Shift+Tab) key press must send focus so it never leaves `panel`.
 *
 * @param {Element[]} items  focusableWithin( panel ).
 * @param {Element}   active The focused element.
 * @param {boolean}   shift  Shift is held.
 * @param {Element}   panel  The dialog panel.
 * @return {Element|null} The element to focus (the caller prevents the default), or null when the
 *                        browser's own move stays inside the panel.
 */
function tabTarget( items, active, shift, panel ) {
	if ( ! items.length ) return panel;
	const first = items[ 0 ];
	const last = items[ items.length - 1 ];
	const inside = active === panel || ( !! active && panel.contains( active ) );
	if ( ! inside ) return shift ? last : first;
	if ( shift && ( active === first || active === panel ) ) return last;
	if ( ! shift && active === last ) return first;
	return null;
}

let dialogSeq = 0;

/** A stable unique id for a dialog's title / description, for aria-labelledby / aria-describedby. */
function useDialogId( prefix ) {
	const ref = useRef( null );
	if ( null === ref.current ) {
		dialogSeq += 1;
		ref.current = prefix + '-' + dialogSeq;
	}
	return ref.current;
}

/**
 * Keyboard and focus behaviour of a modal dialog, for as long as it is open:
 * - focus moves inside (to `initialFocus( panel )`, else the panel itself, which is tabindex -1);
 * - Tab / Shift+Tab wrap around inside the panel, and focus that lands outside it (a click on the
 *   backdrop, the browser chrome) is pulled back in;
 * - Escape calls `onEscape`;
 * - when it closes, focus returns to the element that had it when the dialog opened.
 *
 * Only the topmost dialog acts: the one opened LAST (a stack of open panels, not document order: Pro
 * renders its ConfirmDialog before the Modal it is opened from). A ConfirmDialog opened from inside a
 * Modal gets the keys, and the Modal under it does nothing until it closes. Focus
 * inside any OTHER dialog (a foreign overlay that is not aria-modal) is left alone.
 *
 * The effect depends on `open` only: the callbacks are read through a ref, so a parent that passes a
 * new onClose on every render does not re-run it (that would "restore" focus to an element inside the
 * dialog and capture a wrong opener).
 *
 * @param {Object}   opts
 * @param {boolean}  opts.open
 * @param {Object}   opts.panelRef     Ref of the dialog panel element.
 * @param {Function} [opts.onEscape]   Called with the keydown event.
 * @param {Function} [opts.initialFocus] ( panel ) => element to focus first.
 */
const dialogStack = []; // Open dialog panels, oldest first; the last one is the topmost.

function useDialogFocus( { open, panelRef, onEscape, initialFocus } ) {
	const latest = useRef( {} );
	latest.current = { onEscape, initialFocus };

	useEffect( () => {
		const panel = panelRef.current;
		if ( ! open || ! panel ) return undefined;
		const opener = document.activeElement;
		const start = latest.current.initialFocus ? latest.current.initialFocus( panel ) : null;
		( start || panel ).focus( { preventScroll: true } );

		dialogStack.push( panel );
		const isTop = () => dialogStack.length > 0 && dialogStack[ dialogStack.length - 1 ] === panel;
		const inOtherDialog = ( el ) => {
			const dialog = el && el.closest ? el.closest( '[role="dialog"], [role="alertdialog"], [aria-modal="true"]' ) : null;
			return !! dialog && dialog !== panel && ! panel.contains( dialog );
		};
		const onKey = ( e ) => {
			if ( ! isTop() ) return;
			if ( 'Escape' === e.key || 'Esc' === e.key ) {
				if ( latest.current.onEscape ) latest.current.onEscape( e );
				return;
			}
			if ( 'Tab' !== e.key || e.altKey || e.ctrlKey || e.metaKey ) return;
			if ( inOtherDialog( document.activeElement ) ) return;
			const target = tabTarget( focusableWithin( panel ), document.activeElement, e.shiftKey, panel );
			if ( target ) {
				e.preventDefault();
				target.focus();
			}
		};
		const onFocusIn = ( e ) => {
			if ( ! isTop() || panel.contains( e.target ) || inOtherDialog( e.target ) ) return;
			( focusableWithin( panel )[ 0 ] || panel ).focus( { preventScroll: true } );
		};
		document.addEventListener( 'keydown', onKey );
		document.addEventListener( 'focusin', onFocusIn );
		return () => {
			document.removeEventListener( 'keydown', onKey );
			document.removeEventListener( 'focusin', onFocusIn );
			const at = dialogStack.lastIndexOf( panel );
			if ( at > -1 ) dialogStack.splice( at, 1 );
			// Back to where the user was (the button that opened the dialog), unless it is gone.
			if ( opener && opener.isConnected && 'function' === typeof opener.focus ) opener.focus( { preventScroll: true } );
		};
	}, [ open ] );
}

/**
 * Shared confirm-before-acting modal for any action that isn't safely reversible with a
 * click. Replaces native window.confirm() — a native dialog is the one place in this app
 * that breaks the app's own visual language and blocks the page until dismissed. `message`
 * states what will actually happen; `consequence` is an optional second line for the
 * irreversibility/blast-radius detail (kept separate so the headline stays readable).
 * `danger` picks the confirm button's variant; `busy` disables both buttons and swaps the
 * confirm label for a spinner while the wrapped action is in flight.
 */
export function ConfirmDialog( { open, title, message, consequence, confirmLabel = __( 'Confirm', 'loyal-security' ), cancelLabel = __( 'Cancel', 'loyal-security' ), danger = true, busy, onConfirm, onCancel } ) {
	const panelRef = useRef( null );
	const titleId = useDialogId( 'ts-confirm-title' );
	const messageId = useDialogId( 'ts-confirm-message' );
	useDialogFocus( {
		open,
		panelRef,
		onEscape: () => {
			if ( ! busy ) onCancel();
		},
		initialFocus: ( panel ) => panel.querySelector( 'button' ),
	} );

	if ( ! open ) return null;

	return h(
		'div',
		{ className: 'ts-confirm' },
		h( 'div', { className: 'ts-confirm__backdrop', onClick: () => ! busy && onCancel() } ),
		h(
			'div',
			{
				ref: panelRef,
				className: 'ts-confirm__panel',
				role: 'alertdialog',
				'aria-modal': 'true',
				'aria-labelledby': titleId,
				'aria-describedby': message ? messageId : undefined,
				tabIndex: -1,
			},
			h( 'h3', { className: 'ts-confirm__title', id: titleId }, title ),
			message && h( 'p', { className: 'ts-confirm__message', id: messageId }, message ),
			consequence && h( 'p', { className: 'ts-confirm__consequence' }, consequence ),
			h(
				'div',
				{ className: 'ts-confirm__actions' },
				h( Button, { variant: 'ghost', disabled: !! busy, onClick: onCancel }, cancelLabel ),
				h(
					Button,
					{ variant: danger ? 'danger' : 'primary', disabled: !! busy, onClick: onConfirm },
					busy ? h( Spinner, null ) : confirmLabel
				)
			)
		)
	);
}

/**
 * Promise-based replacement for window.confirm(): shows the in-page {@link ConfirmDialog} and
 * resolves true on confirm, false on cancel, Escape or backdrop click. Use it as
 * `if ( ! await confirmAction( message, { confirmLabel } ) ) return;` from an async handler.
 * The dialog mounts in its own root inside #loyalsec-app (so the app's theme variables and
 * styles apply) and is removed again when answered. Asking again while one is open answers the
 * first with false.
 *
 * @param {string} message             What will happen.
 * @param {Object} [opts]
 * @param {string} [opts.title]        Heading (defaults to "Please confirm").
 * @param {string} [opts.consequence]  Optional second line.
 * @param {string} [opts.confirmLabel] Confirm button text (defaults to "Confirm").
 * @param {boolean} [opts.danger]      Destructive button styling (default true).
 * @return {Promise<boolean>}
 */
let confirmHost = null;
let confirmRoot = null;
let confirmSettle = null;

export function confirmAction( message, opts = {} ) {
	if ( confirmSettle ) confirmSettle( false );
	return new Promise( ( resolve ) => {
		const parent = document.getElementById( 'loyalsec-app' ) || document.body;
		const previousFocus = document.activeElement;
		confirmHost = document.createElement( 'div' );
		parent.appendChild( confirmHost );
		if ( createRoot ) {
			confirmRoot = createRoot( confirmHost );
		}
		const finish = ( answer ) => {
			if ( ! confirmSettle ) return;
			confirmSettle = null;
			if ( confirmRoot ) {
				confirmRoot.unmount();
				confirmRoot = null;
			}
			if ( confirmHost && confirmHost.parentNode ) confirmHost.parentNode.removeChild( confirmHost );
			confirmHost = null;
			if ( previousFocus && previousFocus.focus ) previousFocus.focus();
			resolve( answer );
		};
		confirmSettle = finish;
		const dialog = h( ConfirmDialog, {
			open: true,
			title: opts.title || __( 'Please confirm', 'loyal-security' ),
			message,
			consequence: opts.consequence,
			confirmLabel: opts.confirmLabel || __( 'Confirm', 'loyal-security' ),
			danger: false !== opts.danger,
			onConfirm: () => finish( true ),
			onCancel: () => finish( false ),
		} );
		if ( confirmRoot ) {
			confirmRoot.render( dialog );
		} else {
			render( dialog, confirmHost );
		}
	} );
}

/**
 * Generic "detail popup" for moving a cluster of related cards (a settings group, a rules list,
 * a review queue — anything that would otherwise make a panel page too long) out of the page flow
 * and into an on-demand overlay, opened from a compact summary card. Content scrolls inside the
 * panel body on its own; the page behind it does not move. First used to collapse the Firewall
 * panel's five Bot Management cards behind one summary card — reuse this for the same pattern
 * elsewhere rather than building another bespoke overlay per feature.
 *
 * @param {Object}   props
 * @param {boolean}  props.open    Whether the modal is visible.
 * @param {Function} props.onClose Called on backdrop click, Escape, or the × button.
 *
 * Accessibility (KAN-122): the panel is role="dialog" aria-modal, named by its title
 * (aria-labelledby); focus moves into it when it opens (to the first element marked
 * `data-autofocus`, else the panel itself, so a screen reader announces the dialog and the first Tab
 * reaches the first control), Tab and Shift+Tab stay inside, Escape closes it, and focus goes back
 * to the element that opened it. The page behind is locked against scrolling. See useDialogFocus().
 * @param {string}   props.title   Header text.
 * @param {string}   [props.icon]  Optional leading emoji for the header.
 * @param {'md'|'lg'} [props.size] 'md' (560px, the default) or 'lg' (900px) — pick 'lg' once the
 *                                 content includes tables or multiple stacked cards.
 * @param {*}        props.children Body content — typically one or more <Card> elements.
 */
export function Modal( { open, onClose, title, icon, size = 'md', children } ) {
	const panelRef = useRef( null );
	const titleId = useDialogId( 'ts-modal-title' );
	useDialogFocus( {
		open,
		panelRef,
		onEscape: () => onClose(),
		initialFocus: ( panel ) => panel.querySelector( '[data-autofocus]' ),
	} );
	useEffect( () => {
		if ( ! open ) return undefined;
		// Lock the page behind the modal so there is only ever one scroll position in play.
		const prevOverflow = document.body.style.overflow;
		document.body.style.overflow = 'hidden';
		return () => {
			document.body.style.overflow = prevOverflow;
		};
	}, [ open ] );

	if ( ! open ) return null;

	return h(
		'div',
		{ className: 'ts-modal' },
		h( 'div', { className: 'ts-modal__backdrop', onClick: onClose } ),
		h(
			'div',
			{
				ref: panelRef,
				className: cx( 'ts-modal__panel', 'lg' === size && 'ts-modal__panel--lg', 'xl' === size && 'ts-modal__panel--xl' ),
				role: 'dialog',
				'aria-modal': 'true',
				'aria-labelledby': titleId,
				tabIndex: -1,
			},
			h(
				'header',
				{ className: 'ts-modal__header' },
				h( 'h3', { className: 'ts-modal__title', id: titleId }, icon && h( 'span', { 'aria-hidden': 'true' }, icon + ' ' ), title ),
				h( 'button', { type: 'button', className: 'ts-modal__close', 'aria-label': __( 'Close', 'loyal-security' ), onClick: onClose }, '×' )
			),
			h( 'div', { className: 'ts-modal__body' }, children )
		)
	);
}

/** Toast viewport — rendered once near the app root. */
export function Toasts() {
	const store = useStore();
	if ( ! store ) return null;
	return h(
		'div',
		{ className: 'ts-toasts' },
		store.state.toasts.map( ( t ) =>
			h(
				'div',
				{ key: t.id, className: cx( 'ts-toast', 'ts-toast--' + t.kind ), onClick: () => store.dismissToast( t.id ) },
				t.message
			)
		)
	);
}
