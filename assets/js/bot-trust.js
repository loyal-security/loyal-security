/**
 * What an owner trusts for a custom bot rule, checked in the browser before anything is sent (KAN-153).
 *
 * The same rules as PHP's Modules\Firewall\BotTrust, which still validates everything on the server:
 *  - Trusted DNS suffixes: `example.com` (a domain and its ending; `*.example.com` and `.example.com` mean the
 *    same; never a bare ending such as `com`, or a public ending such as `co.uk`).
 *  - Trusted IP ranges: a single IPv4 / IPv6 address or a CIDR range. Host bits are cleared (203.0.113.77/24 is
 *    203.0.113.0/24), a single address is a /32 or /128, a range wider than IPv4 /8 or IPv6 /16 is refused, one
 *    wider than IPv4 /16 or IPv6 /32 needs the owner's confirmation.
 *
 * `docs/tests/kan153-trust-corpus.json` is run through this file (Node) and through the PHP class, and both
 * must give the corpus's answers.
 */
import { __, sprintf } from './i18n.js';

export const MAX_SUFFIXES = 20;
export const MAX_RANGES = 50;
export const MAX_INPUT_CHARS = 4000;
export const MAX_ENTRY_CHARS = 100;
export const MAX_ARRAY_ENTRIES = 200;
export const MIN_BITS_V4 = 8;
export const MIN_BITS_V6 = 16;
export const WIDE_BITS_V4 = 16;
export const WIDE_BITS_V6 = 32;

const PUBLIC_SECOND_LEVEL = [ 'co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'mil', 'nom' ];

/* PHP's trim() and strtolower() only know ASCII; `.trim()` and `.toLowerCase()` know more (the Kelvin sign
 * lower-cases to a plain k), which would make the two sides disagree about the same text. */
const trimAscii = ( s ) => s.replace( /^[ \t\n\r\v\0]+|[ \t\n\r\v\0]+$/g, '' );
const lowerAscii = ( s ) => s.replace( /[A-Z]/g, ( c ) => c.toLowerCase() );

/** Entry cut for display in a message. */
const shorten = ( token ) => ( token.length > 60 ? token.slice( 0, 57 ) + '...' : token );

/* ------------------------------------------------------------------------------------ addresses */

/** Strict dotted IPv4 (no leading zeros, as PHP's FILTER_VALIDATE_IP) to 4 bytes, or null. */
function ipv4Bytes( text ) {
	const m = /^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$/.exec( text );
	if ( ! m ) return null;
	const out = m.slice( 1 ).map( Number );
	return out.every( ( n ) => n <= 255 ) ? out : null;
}

/** IPv6 text to 16 bytes, or null (the same inputs inet_pton() accepts: no zone, no brackets, no port). */
function ipv6Bytes( text ) {
	if ( ! /^[0-9a-fA-F:.]+$/.test( text ) || ! text.includes( ':' ) ) return null;
	let tail = [];
	let body = text;
	const lastColon = text.lastIndexOf( ':' );
	if ( text.includes( '.' ) ) {
		const v4 = ipv4Bytes( text.slice( lastColon + 1 ) );
		if ( ! v4 ) return null;
		tail = [ ( v4[ 0 ] << 8 ) | v4[ 1 ], ( v4[ 2 ] << 8 ) | v4[ 3 ] ];
		body = text.slice( 0, lastColon + 1 );
		// "::1.2.3.4" leaves "::", "1:2::1.2.3.4" leaves "1:2::", "1:2:3:4:5:6:1.2.3.4" leaves "1:2:3:4:5:6:".
		if ( ! body.endsWith( '::' ) ) body = body.slice( 0, -1 );
	}
	const halves = body.split( '::' );
	if ( halves.length > 2 ) return null;
	const side = ( part ) => {
		if ( '' === part ) return [];
		const groups = part.split( ':' );
		return groups.every( ( g ) => /^[0-9a-fA-F]{1,4}$/.test( g ) ) ? groups.map( ( g ) => parseInt( g, 16 ) ) : null;
	};
	const left = side( halves[ 0 ] );
	const right = 2 === halves.length ? side( halves[ 1 ] ) : [];
	if ( null === left || null === right ) return null;
	let groups;
	if ( 2 === halves.length ) {
		const have = left.length + right.length + tail.length;
		if ( have > 7 ) return null;
		groups = [ ...left, ...new Array( 8 - have ).fill( 0 ), ...right, ...tail ];
	} else {
		groups = [ ...left, ...tail ];
		if ( 8 !== groups.length ) return null;
	}
	const out = [];
	groups.forEach( ( g ) => out.push( g >> 8, g & 255 ) );
	return out;
}

/** An address as bytes (4 or 16), or null. */
function addressBytes( text ) {
	return ipv4Bytes( text ) || ipv6Bytes( text );
}

/** Bytes to text the way inet_ntop() writes them: dotted IPv4; IPv6 lower case, longest run of 2+ zero groups as `::`. */
function formatAddress( bytes ) {
	if ( 4 === bytes.length ) return bytes.join( '.' );
	const g = [];
	for ( let i = 0; i < 16; i += 2 ) g.push( ( bytes[ i ] << 8 ) | bytes[ i + 1 ] );
	let bestAt = -1;
	let bestLen = 0;
	for ( let i = 0; i < 8; ) {
		if ( 0 !== g[ i ] ) { i++; continue; }
		let j = i;
		while ( j < 8 && 0 === g[ j ] ) j++;
		if ( j - i > bestLen ) { bestAt = i; bestLen = j - i; }
		i = j;
	}
	const hex = ( n ) => n.toString( 16 );
	if ( bestLen < 2 ) return g.map( hex ).join( ':' );
	return g.slice( 0, bestAt ).map( hex ).join( ':' ) + '::' + g.slice( bestAt + bestLen ).map( hex ).join( ':' );
}

/**
 * An address as bytes the way the server matches it: IPv4 as 4 bytes, IPv6 as 16, an IPv4-mapped IPv6 address
 * (`::ffff:1.2.3.4` or `::ffff:102:304`) as the 4 bytes of the IPv4 address it carries. Null when it is no address.
 *
 * @param {string} text Address.
 * @return {number[]|null}
 */
export function parseAddress( text ) {
	const bytes = addressBytes( trimAscii( String( text ) ) );
	if ( ! bytes ) return null;
	const mapped = 16 === bytes.length && bytes.slice( 0, 10 ).every( ( b ) => 0 === b ) && 255 === bytes[ 10 ] && 255 === bytes[ 11 ];
	return mapped ? bytes.slice( 12 ) : bytes;
}

/**
 * Whether an address is inside a stored range (`203.0.113.0/24`, `2a03:2880::/29`), compared bit by bit, as the
 * server's matcher does: the same family only, mapped IPv6 addresses as IPv4, any spelling of an IPv6 address.
 *
 * @param {string} cidr    Range as stored.
 * @param {string} address Address as typed.
 * @return {boolean}
 */
export function rangeContains( cidr, address ) {
	const slash = cidr.indexOf( '/' );
	if ( slash < 0 || ! /^[0-9]{1,3}$/.test( cidr.slice( slash + 1 ) ) ) return false;
	const net = parseAddress( cidr.slice( 0, slash ) );
	const ip = parseAddress( address );
	const bits = parseInt( cidr.slice( slash + 1 ), 10 );
	if ( ! net || ! ip || net.length !== ip.length || bits > net.length * 8 ) return false;
	for ( let i = 0; i < bits; i++ ) {
		if ( ( ( net[ i >> 3 ] >> ( 7 - ( i & 7 ) ) ) & 1 ) !== ( ( ip[ i >> 3 ] >> ( 7 - ( i & 7 ) ) ) & 1 ) ) return false;
	}
	return true;
}

/** Whether a token reads as an address or a range: 'ip', 'cidr' or null. */
function rangeKind( token ) {
	const t = trimAscii( token );
	if ( addressBytes( t ) ) return 'ip';
	const slash = t.indexOf( '/' );
	if ( slash >= 0 && addressBytes( t.slice( 0, slash ) ) ) return 'cidr';
	return null;
}

/* ------------------------------------------------------------------------------------- suffixes */

/** One DNS suffix: { suffix, error }. */
export function parseSuffix( token ) {
	const fail = ( error ) => ( { suffix: '', error } );
	let s = lowerAscii( trimAscii( token ) );
	if ( s.length > MAX_ENTRY_CHARS * 3 ) return fail( 'suffix_invalid' );
	if ( null !== rangeKind( s ) || /^[0-9]+(?:\.[0-9]+){1,3}\.?$/.test( s ) ) return fail( 'suffix_is_ip' );
	if ( s.includes( '://' ) || /[/?#@:]/.test( s ) ) return fail( 'suffix_url' );
	s = s.replace( /^(\*\.)?\.*/, '' );
	s = s.replace( /\.+$/, '' );
	if ( '' === s || s.length > 253 ) return fail( 'suffix_invalid' );
	const labels = s.split( '.' );
	for ( const label of labels ) {
		if ( '' === label ) return fail( 'suffix_invalid' );
		if ( label.length > 63 && /^[a-z0-9-]+$/.test( label ) ) return fail( 'suffix_label_long' );
		if ( ! /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test( label ) || label.length > 63 ) return fail( 'suffix_invalid' );
	}
	if ( labels.length < 2 ) return fail( 'suffix_single_label' );
	if ( ! /^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$/.test( labels[ labels.length - 1 ] ) ) return fail( 'suffix_invalid' );
	if ( 2 === labels.length && /^[a-z]{2}$/.test( labels[ 1 ] ) && PUBLIC_SECOND_LEVEL.includes( labels[ 0 ] ) ) return fail( 'suffix_public' );
	return { suffix: s, error: null };
}

function suffixMessage( code, input ) {
	switch ( code ) {
		case 'suffix_is_ip':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" is an IP address or range, not a DNS suffix. Add it under Trusted IP ranges instead.', 'loyal-security' ), input );
		case 'suffix_url':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" looks like a web address. Enter only the domain, for example example.com (no http://, path or port).', 'loyal-security' ), input );
		case 'suffix_single_label':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" is too short: a suffix needs a domain and its ending, for example example.com. A bare ending such as com would trust every site that ends in it.', 'loyal-security' ), input );
		case 'suffix_public':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" is an ending under which other people get names of their own (such as co.uk or github.io), so it proves nothing about who runs a server. Enter the exact domain your bot’s reverse DNS ends in, for example crawl.example.com.', 'loyal-security' ), input );
		case 'suffix_label_long':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" has a part longer than 63 characters, which a domain name cannot have.', 'loyal-security' ), input );
		default:
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" is not a valid domain suffix. Use letters, digits and hyphens separated by dots, for example googlebot.com. For an international domain name use its xn-- form.', 'loyal-security' ), input );
	}
}

/* --------------------------------------------------------------------------------------- ranges */

/** One address or range: { cidr, error, bits, v6 }. A bare address is a single-address range. */
export function parseRange( token ) {
	const fail = ( error, bits = 0, v6 = false ) => ( { cidr: '', error, bits, v6 } );
	const t = trimAscii( token );
	if ( '' === t || t.length > MAX_ENTRY_CHARS || t.split( '/' ).length > 2 ) return fail( 'not_ip' );
	const slash = t.indexOf( '/' );
	const base = slash < 0 ? t : t.slice( 0, slash );
	const bitsText = slash < 0 ? null : t.slice( slash + 1 );
	let bytes = addressBytes( base );
	if ( ! bytes ) return fail( 'not_ip' );
	let width = bytes.length * 8;
	let bits;
	if ( null === bitsText ) {
		bits = width;
	} else if ( ! /^[0-9]{1,3}$/.test( bitsText ) ) {
		return fail( 'bad_prefix' );
	} else {
		bits = parseInt( bitsText, 10 );
		if ( bits > width ) return fail( 'prefix_too_long', bits, 16 === bytes.length );
	}
	const mapped = 16 === bytes.length && bytes.slice( 0, 10 ).every( ( b ) => 0 === b ) && 255 === bytes[ 10 ] && 255 === bytes[ 11 ];
	if ( mapped && bits >= 96 ) {
		bytes = bytes.slice( 12 );
		bits -= 96;
		width = 32;
	}
	const v6 = 16 === bytes.length;
	if ( 0 === bits ) return fail( 'zero_prefix', 0, v6 );
	if ( bits < ( v6 ? MIN_BITS_V6 : MIN_BITS_V4 ) ) return fail( 'too_wide', bits, v6 );
	const net = bytes.map( ( b, i ) => {
		const keep = Math.max( 0, Math.min( 8, bits - i * 8 ) );
		return b & ( ( 0xff << ( 8 - keep ) ) & 0xff );
	} );
	const cidr = formatAddress( net ) + '/' + bits;
	if ( bits < ( v6 ? WIDE_BITS_V6 : WIDE_BITS_V4 ) ) return { cidr, error: 'wide_range', bits, v6 };
	return { cidr, error: null, bits, v6 };
}

function rangeMessage( code, input, res ) {
	switch ( code ) {
		case 'bad_prefix':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" has an invalid prefix length. After the slash use a whole number, for example 203.0.113.0/24 or 2001:db8::/32.', 'loyal-security' ), input );
		case 'prefix_too_long':
			return sprintf( /* translators: 1: the text the owner typed, 2: the largest prefix length for that kind of address. */ __( '"%1$s": the prefix length is too large. It can be at most %2$d for this kind of address.', 'loyal-security' ), input, res.v6 ? 128 : 32 );
		case 'zero_prefix':
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" would trust every address on the internet and is not allowed.', 'loyal-security' ), input );
		case 'too_wide':
			return sprintf( /* translators: 1: the text the owner typed, 2: the narrowest IPv4 prefix length allowed, 3: the narrowest IPv6 one. */ __( '"%1$s" is too wide. The widest range allowed is /%2$d for IPv4 and /%3$d for IPv6; use the smallest range that covers the bot.', 'loyal-security' ), input, MIN_BITS_V4, MIN_BITS_V6 );
		case 'wide_range':
			return sprintf( /* translators: %s: the range, as it will be stored. */ __( '%s is a very wide range. Anyone inside it who sends this bot name would be trusted. Confirm to add it anyway.', 'loyal-security' ), res.cidr );
		default:
			return sprintf( /* translators: %s: the text the owner typed. */ __( '"%s" is not an IPv4 or IPv6 address or range. Examples: 203.0.113.7, 203.0.113.0/24, 2001:db8::/32.', 'loyal-security' ), input );
	}
}

/* ----------------------------------------------------------------------------------------- both */

/** Split one input (text or list of texts) into entries; over-long input is an error. */
function tokens( input, field, errors ) {
	if ( null === input || undefined === input ) return [];
	const parts = Array.isArray( input ) ? input : [ input ];
	const out = [];
	if ( Array.isArray( input ) ) {
		// The limit is for the whole list, not per element (as the server does it).
		const chars = parts.reduce( ( n, p ) => n + ( 'string' === typeof p || 'number' === typeof p ? String( p ).length : 0 ), 0 );
		if ( parts.length > MAX_ARRAY_ENTRIES || chars > MAX_INPUT_CHARS ) {
			errors.push( {
				field,
				input: '',
				code: 'input_too_long',
				message: sprintf( /* translators: %d: the most characters a list may have. */ __( 'This list is too long (more than %d characters).', 'loyal-security' ), MAX_INPUT_CHARS ),
			} );
			return [];
		}
	}
	for ( const part of parts ) {
		if ( 'string' !== typeof part && 'number' !== typeof part ) continue;
		let text = String( part );
		if ( text.length > MAX_INPUT_CHARS ) {
			errors.push( {
				field,
				input: '',
				code: 'input_too_long',
				message: sprintf( /* translators: %d: the most characters a list may have. */ __( 'This list is too long (more than %d characters).', 'loyal-security' ), MAX_INPUT_CHARS ),
			} );
			continue;
		}
		text = text.replace( /[ \t\n\r\f\v]*\/[ \t\n\r\f\v]*/g, '/' );
		text.split( /[ \t\n\r\f\v,;]+/ ).forEach( ( token ) => { if ( '' !== token ) out.push( token ); } );
	}
	return out;
}

/**
 * Turn the two inputs into clean lists, or errors (see PHP's BotTrust::parse(), same result shape).
 *
 * @param {string|string[]|null} suffixInput DNS suffixes, one text or a list.
 * @param {string|string[]|null} rangeInput  IP addresses and ranges, same shapes.
 * @param {boolean}              confirmWide The owner confirmed the ranges that need it.
 * @param {string|null}          legacyInput The old single suffix field (entries that are addresses go to the ranges).
 */
export function parseBotTrust( suffixInput, rangeInput, confirmWide = false, legacyInput = null ) {
	const errors = [];
	const suffixTokens = tokens( suffixInput, 'suffixes', errors );
	const rangeTokens = tokens( rangeInput, 'ranges', errors );
	if ( null !== legacyInput && '' !== trimAscii( legacyInput ) ) {
		tokens( legacyInput, 'suffixes', errors ).forEach( ( token ) => ( null !== rangeKind( token ) ? rangeTokens : suffixTokens ).push( token ) );
	}

	const suffixes = new Set();
	suffixTokens.forEach( ( token ) => {
		const res = parseSuffix( token );
		if ( null !== res.error ) {
			errors.push( { field: 'suffixes', input: shorten( token ), code: res.error, message: suffixMessage( res.error, shorten( token ) ) } );
			return;
		}
		suffixes.add( res.suffix );
	} );
	const ranges = new Set();
	rangeTokens.forEach( ( token ) => {
		const res = parseRange( token );
		if ( null !== res.error && ! ( 'wide_range' === res.error && confirmWide ) ) {
			errors.push( { field: 'ranges', input: shorten( token ), code: res.error, message: rangeMessage( res.error, shorten( token ), res ) } );
			return;
		}
		ranges.add( res.cidr );
	} );

	if ( suffixes.size > MAX_SUFFIXES ) {
		errors.push( {
			field: 'suffixes', input: '', code: 'too_many_suffixes',
			message: sprintf( /* translators: 1: number of DNS suffixes entered, 2: the most allowed. */ __( 'Too many DNS suffixes (%1$d). At most %2$d are allowed.', 'loyal-security' ), suffixes.size, MAX_SUFFIXES ),
		} );
	}
	if ( ranges.size > MAX_RANGES ) {
		errors.push( {
			field: 'ranges', input: '', code: 'too_many_ranges',
			message: sprintf( /* translators: 1: number of IP ranges entered, 2: the most allowed. */ __( 'Too many IP addresses and ranges (%1$d). At most %2$d are allowed.', 'loyal-security' ), ranges.size, MAX_RANGES ),
		} );
	}

	return {
		suffixes: [ ...suffixes ],
		ranges: [ ...ranges ],
		errors,
		confirmable: errors.length > 0 && errors.every( ( e ) => 'wide_range' === e.code ),
		ok: 0 === errors.length,
	};
}
