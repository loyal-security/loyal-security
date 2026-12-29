/**
 * Setting rows with a drop-down or a number, shared by the Firewall screen's cards.
 */
import { h, useState, useEffect } from '../el.js';

/**
 * A row with a drop-down: the value is applied as soon as it is chosen.
 */
export function SelectRow( { id, label, hint, value, options, onCommit } ) {
	return h(
		'div',
		{ className: 'ts-row' },
		h(
			'div',
			{ className: 'ts-row__label' },
			h( 'label', { htmlFor: id }, h( 'span', { className: 'ts-row__name' }, h( 'strong', null, label ) ) ),
			h( 'span', { className: 'ts-hint' }, hint )
		),
		h( 'div', { className: 'ts-row__control' },
			h( 'select', { id, name: id, value, style: { minWidth: '140px' }, onChange: ( e ) => onCommit( e.target.value ) },
				options.map( ( o ) => h( 'option', { key: o[ 0 ], value: o[ 0 ] }, o[ 1 ] ) )
			)
		)
	);
}

/**
 * A settingRow-style row for a numeric field, saved on blur rather than per-keystroke. `id`
 * follows the `module.key` convention (e.g. "firewall.bruteforce_max") so the Settings page's
 * deep-link/highlight mechanism can also target this same field when it's reached from there.
 */
export function NumberRow( { id, label, hint, value, suffix, onCommit } ) {
	const [ local, setLocal ] = useState( String( value ) );
	useEffect( () => { setLocal( String( value ) ); }, [ value ] );

	const commit = () => {
		const n = Math.max( 1, parseInt( local, 10 ) || 1 );
		setLocal( String( n ) );
		if ( n !== value ) onCommit( n );
	};

	return h(
		'div',
		{ className: 'ts-row' },
		h(
			'div',
			{ className: 'ts-row__label' },
			h( 'label', { htmlFor: id }, h( 'span', { className: 'ts-row__name' }, h( 'strong', null, label ) ) ),
			h( 'span', { className: 'ts-hint' }, hint )
		),
		h( 'div', { className: 'ts-row__control', style: { display: 'flex', gap: '6px', alignItems: 'center' } },
			h( 'input', {
				id,
				name: id,
				type: 'number',
				min: '1',
				value: local,
				onChange: ( e ) => setLocal( e.target.value ),
				onBlur: commit,
				onKeyDown: ( e ) => { if ( 'Enter' === e.key ) e.target.blur(); },
				style: { width: '90px' },
			} ),
			suffix && h( 'span', { className: 'ts-muted' }, suffix )
		)
	);
}
