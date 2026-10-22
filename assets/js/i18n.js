/**
 * Thin re-export of WordPress core's translation functions (`wp.i18n`).
 *
 * Every user-visible string in the dashboard goes through these, always with the literal text
 * domain: `__( 'Text', 'loyal-security' )`. WordPress.org's string extractor reads the source
 * files, so the domain must be written out in each call, never passed in a variable.
 *
 * Translations are loaded per source file by Core\Assets before the modules run (the Script
 * Modules API has no wp_set_script_translations() equivalent), so strings in module-level
 * constants are translated too.
 *
 * `interpolate` is wp.element.createInterpolateElement: it turns a translated sentence with
 * tags (`'Sent <strong>anonymously</strong>.'`) into elements, so a sentence is never split
 * into separately translated fragments.
 */
const i18n = window.wp && window.wp.i18n ? window.wp.i18n : null;
const wpEl = window.wp && window.wp.element ? window.wp.element : {};

export const __ = i18n ? i18n.__ : ( text ) => text;
export const _x = i18n ? i18n._x : ( text ) => text;
// Counts often arrive from the REST API as strings ("1"); wp.i18n's English fallback compares
// with `=== 1`, so "1" would pick the plural. Always hand it a number.
export const _n = ( single, plural, number, domain ) => ( i18n
	? i18n._n( single, plural, Number( number ) || 0, domain )
	: ( 1 === Number( number ) ? single : plural ) );
export const sprintf = i18n ? i18n.sprintf : ( format, ...args ) => {
	let i = 0;
	return format.replace( /%(?:(\d+)\$)?[sd]|%%/g, ( m, pos ) => ( '%%' === m ? '%' : String( args[ pos ? pos - 1 : i++ ] ) ) );
};
export const interpolate = wpEl.createInterpolateElement || ( ( text ) => text );
