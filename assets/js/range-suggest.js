/**
 * Suggested range bans: the parts that need no DOM (used by components/RangeSuggestions.js and the tests).
 *
 * PHP (RangeSuggester) offers ranges; a range with a warning (a successful sign-in, a customer or a good bot was seen behind
 * it) is shown WITHOUT a ban button. The ban itself is the ordinary Add ban request, always temporary.
 */

/** Ban lengths the person can pick, in seconds: a day, a week (the default) and a month. Never permanent. */
export const TTL_CHOICES = [ 86400, 604800, 2592000 ];
export const DEFAULT_TTL = 604800;

/** The ban length to use for a picked value: one of the choices, else the default. */
export function pickTtl( value ) {
	const n = Number( value );
	return TTL_CHOICES.includes( n ) ? n : DEFAULT_TTL;
}

/** Whether the item may be banned with one click: the server says so and nothing warns. */
export function canBan( item ) {
	return !! item && true === item.can_ban && ( ! Array.isArray( item.warnings ) || 0 === item.warnings.length );
}

/** The body of the Add ban request (POST /firewall/bans). A range is sent as CIDR text; the ban is temporary. */
export function banBody( item, ttl, reason ) {
	return { ip: String( item.range ), reason: String( reason || 'bot abusing filters' ), type: 'temporary', ttl: pickTtl( ttl ) };
}

/** The suggestions in a campaigns payload that are not already handled in this page load. */
export function visibleItems( payload, handled ) {
	const list = payload && payload.range_suggestions && Array.isArray( payload.range_suggestions.items ) ? payload.range_suggestions.items : [];
	return list.filter( ( it ) => it && 'string' === typeof it.range && ! ( handled && handled.has( it.range ) ) );
}

/** How many addresses a range holds: /24 = 256, /16 = 65,536; null for an IPv6 /48 (too many to count in words). */
export function rangeSize( item ) {
	const bits = item && Number( item.bits );
	return 24 === bits ? 256 : ( 16 === bits ? 65536 : null );
}

/** The ban length offered first for a range: the one PHP sent (a day for a /16, a week otherwise), else a week. */
export function defaultTtl( item ) {
	return pickTtl( item && item.ttl );
}
