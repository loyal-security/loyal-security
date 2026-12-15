<?php
/**
 * Validation of what an owner trusts for a custom bot rule: DNS suffixes and IP ranges.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

/**
 * The two lists of a custom "verified" bot rule (KAN-153):
 *
 *  - Trusted DNS suffixes (`example.com`): the address's reverse DNS must end in one of them and forward-confirm;
 *    checked in the background (BotVerifier), so a first request is an ordinary visitor.
 *  - Trusted IP ranges (`203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`): an address inside one is verified at
 *    once, no DNS, in Standard Mode and in the Optimized-Mode copy ({@see \LoyalSecurity\Waf\BotSignatures::in_custom_ranges()}).
 *
 * This class turns what was typed (or sent over REST) into the clean lists that are stored, or into precise
 * errors, one per offending entry. The same rules run in the browser (assets/js/bot-trust.js) so the form can
 * say what is wrong before anything is sent; `docs/tests/kan153-bot-trust.php` and the Node test run one shared
 * corpus through both and fail if they ever disagree.
 *
 * Limits, each with a reason: at most 20 suffixes and 50 ranges (the lists are read on every request in
 * Optimized Mode), a range may not be wider than IPv4 /8 or IPv6 /16 (refused: it would trust a large part of
 * the internet; `/0` never), and a range wider than IPv4 /16 or IPv6 /32 is accepted only after the owner has
 * confirmed it. A suffix needs a domain and its ending (`example.com`), never a bare ending (`com`) or a public
 * ending shared by unrelated sites (`co.uk`, `github.io`, `duckdns.org`; the bundled Public Suffix List, KAN-162):
 * anyone with a domain under it can give a server a matching reverse DNS.
 */
final class BotTrust {

	public const MAX_SUFFIXES = 20;
	public const MAX_RANGES   = 50;

	/** Longest text accepted per field, before it is split into entries. */
	public const MAX_INPUT_CHARS = 4000;

	/** Longest single entry. */
	public const MAX_ENTRY_CHARS = 100;

	/** Most elements a list payload may have, however short (the REST route takes a list as well as a text). */
	public const MAX_ARRAY_ENTRIES = 200;

	/** Prefix lengths: shorter than these is refused. Kept equal to BotSignatures::CUSTOM_MIN_BITS_*. */
	public const MIN_BITS_V4 = 8;
	public const MIN_BITS_V6 = 16;

	/** Prefix lengths: shorter than these needs the owner's confirmation. */
	public const WIDE_BITS_V4 = 16;
	public const WIDE_BITS_V6 = 32;

	/**
	 * Second-level labels that, under a two-letter country ending, make a public suffix (`co.uk`, `com.au`). The
	 * browser's quick check (assets/js/bot-trust.js) knows only these; the server also has the whole Public
	 * Suffix List ({@see is_public_suffix()}).
	 */
	private const PUBLIC_SECOND_LEVEL = array( 'co', 'com', 'org', 'net', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'gob', 'mil', 'nom' );

	/** @var array<string, int>|null The rules of data/public_suffix_list.dat, once read ({@see public_suffix_table()}). */
	private static ?array $public_suffixes = null;

	/**
	 * Turn the two inputs into clean lists, or errors.
	 *
	 * @param string|array<int,mixed>|null $suffix_input  Suffixes: one text (separated by commas, spaces or new lines) or a list.
	 * @param string|array<int,mixed>|null $range_input   IP addresses and ranges, same shapes.
	 * @param bool                         $confirm_wide  The owner confirmed the ranges that need it.
	 * @param string|null                  $legacy_input  The old single `trusted_suffix` field of earlier clients: entries that are
	 *                                                    IP addresses or ranges go to the range list, the rest to the suffixes.
	 * @return array{suffixes: array<int,string>, ranges: array<int,string>, errors: array<int,array{field:string,input:string,code:string,message:string}>, confirmable: bool, ok: bool}
	 */
	public static function parse( $suffix_input, $range_input, bool $confirm_wide = false, ?string $legacy_input = null ): array {
		$errors   = array();
		$suffixes = array();
		$ranges   = array();

		$suffix_tokens = self::tokens( $suffix_input, 'suffixes', $errors );
		$range_tokens  = self::tokens( $range_input, 'ranges', $errors );
		if ( null !== $legacy_input && '' !== trim( $legacy_input ) ) {
			foreach ( self::tokens( $legacy_input, 'suffixes', $errors ) as $token ) {
				if ( null !== self::range_kind( $token ) ) {
					$range_tokens[] = $token;
				} else {
					$suffix_tokens[] = $token;
				}
			}
		}

		foreach ( $suffix_tokens as $token ) {
			$res = self::parse_suffix( $token );
			if ( null !== $res['error'] ) {
				$errors[] = array(
					'field'   => 'suffixes',
					'input'   => self::shorten( $token ),
					'code'    => $res['error'],
					'message' => self::suffix_message( $res['error'], self::shorten( $token ) ),
				);
				continue;
			}
			$suffixes[ $res['suffix'] ] = true;
		}
		foreach ( $range_tokens as $token ) {
			$res = self::parse_range( $token );
			if ( null !== $res['error'] && ! ( 'wide_range' === $res['error'] && $confirm_wide ) ) {
				$errors[] = array(
					'field'   => 'ranges',
					'input'   => self::shorten( $token ),
					'code'    => $res['error'],
					'message' => self::range_message( $res['error'], self::shorten( $token ), $res ),
				);
				continue;
			}
			$ranges[ $res['cidr'] ] = true;
		}

		$suffixes = array_keys( $suffixes );
		$ranges   = array_keys( $ranges );
		if ( count( $suffixes ) > self::MAX_SUFFIXES ) {
			$errors[] = array(
				'field'   => 'suffixes',
				'input'   => '',
				'code'    => 'too_many_suffixes',
				/* translators: 1: number of DNS suffixes entered, 2: the most allowed. */
				'message' => sprintf( __( 'Too many DNS suffixes (%1$d). At most %2$d are allowed.', 'loyal-security' ), count( $suffixes ), self::MAX_SUFFIXES ),
			);
		}
		if ( count( $ranges ) > self::MAX_RANGES ) {
			$errors[] = array(
				'field'   => 'ranges',
				'input'   => '',
				'code'    => 'too_many_ranges',
				/* translators: 1: number of IP ranges entered, 2: the most allowed. */
				'message' => sprintf( __( 'Too many IP addresses and ranges (%1$d). At most %2$d are allowed.', 'loyal-security' ), count( $ranges ), self::MAX_RANGES ),
			);
		}

		$confirmable = false;
		if ( $errors ) {
			$confirmable = true;
			foreach ( $errors as $e ) {
				if ( 'wide_range' !== $e['code'] ) {
					$confirmable = false;
					break;
				}
			}
		}

		return array(
			'suffixes'    => $suffixes,
			'ranges'      => $ranges,
			'errors'      => $errors,
			'confirmable' => $confirmable,
			'ok'          => ! $errors,
		);
	}

	/**
	 * Split one input into entries. A list is taken entry by entry (each may itself hold several, separated as
	 * in a text); a text is split on commas, semicolons and white space, after "a / 24" has been joined to "a/24".
	 * Over-long input is an error, not silently cut.
	 *
	 * @param mixed                $input  Text, list, or null.
	 * @param string               $field  `suffixes` or `ranges`.
	 * @param array<int,array>     $errors Collected errors (appended to).
	 * @return array<int,string>
	 */
	private static function tokens( $input, string $field, array &$errors ): array {
		if ( null === $input ) {
			return array();
		}
		$parts = is_array( $input ) ? $input : array( $input );
		$out   = array();
		if ( is_array( $input ) ) {
			// The limit is for the whole list, not per element: count the elements and the characters first,
			// before anything is split or validated.
			$chars = 0;
			foreach ( $parts as $part ) {
				$chars += is_scalar( $part ) ? strlen( (string) $part ) : 0;
			}
			if ( count( $parts ) > self::MAX_ARRAY_ENTRIES || $chars > self::MAX_INPUT_CHARS ) {
				$errors[] = array(
					'field'   => $field,
					'input'   => '',
					'code'    => 'input_too_long',
					/* translators: %d: the most characters a list may have. */
					'message' => sprintf( __( 'This list is too long (more than %d characters).', 'loyal-security' ), self::MAX_INPUT_CHARS ),
				);
				return array();
			}
		}
		foreach ( $parts as $part ) {
			if ( ! is_scalar( $part ) ) {
				continue;
			}
			$text = (string) $part;
			if ( strlen( $text ) > self::MAX_INPUT_CHARS ) {
				$errors[] = array(
					'field'   => $field,
					'input'   => '',
					'code'    => 'input_too_long',
					/* translators: %d: the most characters a list may have. */
					'message' => sprintf( __( 'This list is too long (more than %d characters).', 'loyal-security' ), self::MAX_INPUT_CHARS ),
				);
				continue;
			}
			$text = (string) preg_replace( '/\s*\/\s*/', '/', $text );
			foreach ( (array) preg_split( '/[\s,;]+/', $text, -1, PREG_SPLIT_NO_EMPTY ) as $token ) {
				$out[] = (string) $token;
			}
		}
		return $out;
	}

	/** An entry cut for display in a message. */
	private static function shorten( string $token ): string {
		return strlen( $token ) > 60 ? substr( $token, 0, 57 ) . '...' : $token;
	}

	/* ---------------------------------------------------------------------------------- suffixes */

	/**
	 * Check and clean one DNS suffix.
	 *
	 * @return array{suffix: string, error: ?string}
	 */
	public static function parse_suffix( string $token ): array {
		$fail = static fn( string $code ): array => array( 'suffix' => '', 'error' => $code );
		$s    = strtolower( trim( $token ) );
		if ( strlen( $s ) > self::MAX_ENTRY_CHARS * 3 ) {
			return $fail( 'suffix_invalid' );
		}
		if ( null !== self::range_kind( $s ) || 1 === preg_match( '/^[0-9]+(?:\.[0-9]+){1,3}\.?$/', $s ) ) {
			return $fail( 'suffix_is_ip' );
		}
		if ( false !== strpos( $s, '://' ) || 1 === preg_match( '/[\/?#@:]/', $s ) ) {
			return $fail( 'suffix_url' );
		}
		$s = (string) preg_replace( '/^(\*\.)?\.*/', '', $s ); // `*.example.com` and `.example.com` mean `example.com`.
		$s = rtrim( $s, '.' );
		if ( '' === $s || strlen( $s ) > 253 ) {
			return $fail( 'suffix_invalid' );
		}
		$labels = explode( '.', $s );
		foreach ( $labels as $label ) {
			if ( '' === $label ) {
				return $fail( 'suffix_invalid' );
			}
			if ( strlen( $label ) > 63 && 1 === preg_match( '/^[a-z0-9-]+$/', $label ) ) {
				return $fail( 'suffix_label_long' );
			}
			if ( 1 !== preg_match( '/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/', $label ) || strlen( $label ) > 63 ) {
				return $fail( 'suffix_invalid' );
			}
		}
		if ( count( $labels ) < 2 ) {
			return $fail( 'suffix_single_label' );
		}
		if ( 1 !== preg_match( '/^(?:[a-z]{2,63}|xn--[a-z0-9-]+)$/', end( $labels ) ) ) {
			return $fail( 'suffix_invalid' );
		}
		if ( self::is_public_suffix( $s ) ) {
			return $fail( 'suffix_public' );
		}
		return array( 'suffix' => $s, 'error' => null );
	}

	/**
	 * Whether a DNS suffix is a public suffix: an ending under which anyone can get a name, so anyone could make
	 * their own server's reverse DNS end in it (KAN-162). That covers country endings (`co.uk`, `me.uk`) and
	 * privately run ones such as hosting and dynamic-DNS services (`github.io`, `duckdns.org`, `uk.com`), from the
	 * Public Suffix List bundled unchanged as data/public_suffix_list.dat, plus a bare ending (`com`). A name under
	 * one of them (`example.co.uk`, `mybot.github.io`) belongs to one owner and is not public. A name with
	 * public suffixes beneath it (`kawasaki.jp` with its `*.kawasaki.jp` rule, `amazonaws.com` with its hosting
	 * endings) is refused as well: anything under it may be someone else's public suffix. An international
	 * name matches in either form (`公司.cn` or `xn--55qx5d.cn`).
	 *
	 * Only called when a rule is saved and by the background verification, never on a visitor's request: the
	 * list is read on the first call of a request and kept for the rest of it.
	 *
	 * @param string $suffix Suffix, as {@see parse_suffix()} cleans it (or as a stored rule holds it).
	 */
	public static function is_public_suffix( string $suffix ): bool {
		$s = self::to_ascii( strtolower( trim( trim( $suffix ), '.' ) ) );
		if ( '' === $s || false === strpos( $s, '.' ) ) {
			return true; // A bare ending (the list's implicit "*" rule), or a name that cannot be read: never trusted.
		}
		$labels = explode( '.', $s );
		if ( 2 === count( $labels ) && 1 === preg_match( '/^[a-z]{2}$/', $labels[1] ) && in_array( $labels[0], self::PUBLIC_SECOND_LEVEL, true ) ) {
			return true; // The short list the browser checks too (kept when the list file is missing).
		}
		$list  = self::public_suffix_table();
		$flags = (int) ( $list[ $s ] ?? 0 );
		if ( $flags & ( 1 | 2 | 8 ) ) {
			return true; // A rule, a wildcard parent, or a name with public suffixes beneath it.
		}
		// "*.parent": every name one label below `parent` is public, except the names listed as exceptions ("!name").
		$parent = substr( $s, strpos( $s, '.' ) + 1 );
		return 0 !== ( (int) ( $list[ $parent ] ?? 0 ) & 2 ) && 0 === ( $flags & 4 );
	}

	/**
	 * The rules of data/public_suffix_list.dat, read once per request: name (ASCII, its xn-- form for an
	 * international name) => flags. 1 = a public suffix, 2 = every name one label below it is one ("*.name"),
	 * 4 = an exception ("!name", registrable although a wildcard covers it), 8 = a rule or wildcard lies beneath
	 * the name. An empty array when the file is missing or cannot be read.
	 *
	 * @return array<string, int>
	 */
	private static function public_suffix_table(): array {
		if ( null !== self::$public_suffixes ) {
			return self::$public_suffixes;
		}
		$table = array();
		$file  = dirname( __DIR__, 3 ) . '/data/public_suffix_list.dat';
		$lines = is_readable( $file ) ? file( $file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) : false;
		foreach ( is_array( $lines ) ? $lines : array() as $line ) {
			// The list's format: one rule per line, read up to the first white space; "//" starts a comment line.
			$rule = strtok( trim( (string) $line ), " \t" );
			if ( false === $rule || '' === $rule || 0 === strpos( $rule, '//' ) ) {
				continue;
			}
			$bit = 1;
			if ( '!' === $rule[0] ) {
				$bit  = 4;
				$rule = substr( $rule, 1 );
			} elseif ( 0 === strpos( $rule, '*.' ) ) {
				$bit  = 2;
				$rule = substr( $rule, 2 );
			}
			if ( false !== strpos( $rule, '*' ) ) {
				continue; // A wildcard inside a rule: the list has none, and none is guessed at.
			}
			$name = self::to_ascii( $rule );
			if ( '' !== $name ) {
				$table[ $name ] = ( $table[ $name ] ?? 0 ) | $bit;
			}
		}
		// Every name above a rule or a wildcard (`amazonaws.com` above `compute.amazonaws.com`) is marked too.
		foreach ( $table as $name => $bits ) {
			if ( 0 === ( $bits & 3 ) ) {
				continue;
			}
			$name = (string) $name;
			for ( $dot = strpos( $name, '.' ); false !== $dot; $dot = strpos( $name, '.', $dot + 1 ) ) {
				$above           = substr( $name, $dot + 1 );
				$table[ $above ] = ( $table[ $above ] ?? 0 ) | 8;
			}
		}
		self::$public_suffixes = $table;
		return $table;
	}

	/**
	 * Whether the bundled Public Suffix List could be read. Without it only the short built-in list applies, so a
	 * one-time check that depends on the list (BotVerifier's clean-up) should wait for a run where it loads.
	 */
	public static function public_suffix_list_loaded(): bool {
		return array() !== self::public_suffix_table();
	}

	/**
	 * A host name in its ASCII form (`公司.cn` becomes `xn--55qx5d.cn`), lower case; '' when it cannot be converted.
	 * Uses PHP's intl extension when the server has it, else the converter WordPress ships with its HTTP library.
	 *
	 * @param string $name Host name or suffix.
	 */
	private static function to_ascii( string $name ): string {
		if ( 1 === preg_match( '/^[a-z0-9.-]*$/', $name ) ) {
			return $name;
		}
		if ( 1 !== preg_match( '//u', $name ) ) {
			return ''; // Not UTF-8.
		}
		$name = function_exists( 'mb_strtolower' ) ? mb_strtolower( $name, 'UTF-8' ) : strtolower( $name );
		$ascii = false;
		if ( function_exists( 'idn_to_ascii' ) && defined( 'INTL_IDNA_VARIANT_UTS46' ) ) {
			$ascii = idn_to_ascii( $name, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46 );
		} elseif ( class_exists( 'WpOrg\Requests\IdnaEncoder' ) ) {
			try {
				$ascii = \WpOrg\Requests\IdnaEncoder::encode( $name );
			} catch ( \Throwable $e ) {
				$ascii = false;
			}
		}
		$ascii = is_string( $ascii ) ? strtolower( $ascii ) : '';
		return 1 === preg_match( '/^[a-z0-9.-]+$/', $ascii ) ? $ascii : '';
	}

	/** @param string $code Error code of parse_suffix(). */
	private static function suffix_message( string $code, string $input ): string {
		switch ( $code ) {
			case 'suffix_is_ip':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" is an IP address or range, not a DNS suffix. Add it under Trusted IP ranges instead.', 'loyal-security' ), $input );
			case 'suffix_url':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" looks like a web address. Enter only the domain, for example example.com (no http://, path or port).', 'loyal-security' ), $input );
			case 'suffix_single_label':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" is too short: a suffix needs a domain and its ending, for example example.com. A bare ending such as com would trust every site that ends in it.', 'loyal-security' ), $input );
			case 'suffix_public':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" is an ending under which other people get names of their own (such as co.uk or github.io), so it proves nothing about who runs a server. Enter the exact domain your bot’s reverse DNS ends in, for example crawl.example.com.', 'loyal-security' ), $input );
			case 'suffix_label_long':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" has a part longer than 63 characters, which a domain name cannot have.', 'loyal-security' ), $input );
			default:
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" is not a valid domain suffix. Use letters, digits and hyphens separated by dots, for example googlebot.com. For an international domain name use its xn-- form.', 'loyal-security' ), $input );
		}
	}

	/* ------------------------------------------------------------------------------------ ranges */

	/**
	 * Whether a token reads as an IP address or a range (valid or not is decided by {@see parse_range()}):
	 * `ip`, `cidr`, or null when it does not look like one. Used to send an address typed under "DNS suffixes"
	 * to the right field, and to give it the right message.
	 *
	 * @return string|null
	 */
	private static function range_kind( string $token ): ?string {
		$token = trim( $token );
		if ( false !== filter_var( $token, FILTER_VALIDATE_IP ) ) {
			return 'ip';
		}
		$slash = strpos( $token, '/' );
		if ( false !== $slash && false !== filter_var( substr( $token, 0, $slash ), FILTER_VALIDATE_IP ) ) {
			return 'cidr';
		}
		return null;
	}

	/**
	 * Check and normalise one IP address or range. A bare address is a single-address range (`/32`, `/128`),
	 * host bits are cleared (`203.0.113.77/24` is `203.0.113.0/24`, `2a03:2881::/29` is `2a03:2880::/29`), an IPv6
	 * address comes back compressed in lower case, and an IPv4-mapped IPv6 address is the IPv4 address it carries.
	 *
	 * @return array{cidr: string, error: ?string, bits: int, v6: bool}
	 */
	public static function parse_range( string $token ): array {
		$fail = static fn( string $code, int $bits = 0, bool $v6 = false ): array => array( 'cidr' => '', 'error' => $code, 'bits' => $bits, 'v6' => $v6 );
		$t    = trim( $token );
		if ( '' === $t || strlen( $t ) > self::MAX_ENTRY_CHARS || substr_count( $t, '/' ) > 1 ) {
			return $fail( 'not_ip' );
		}
		$slash     = strpos( $t, '/' );
		$base      = false === $slash ? $t : substr( $t, 0, $slash );
		$bits_text = false === $slash ? null : substr( $t, $slash + 1 );
		if ( false === filter_var( $base, FILTER_VALIDATE_IP ) ) {
			return $fail( 'not_ip' );
		}
		$bin = @inet_pton( $base ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated above.
		if ( false === $bin ) {
			return $fail( 'not_ip' );
		}
		$width = strlen( $bin ) * 8;
		if ( null === $bits_text ) {
			$bits = $width;
		} elseif ( 1 !== preg_match( '/^[0-9]{1,3}$/', $bits_text ) ) {
			return $fail( 'bad_prefix' );
		} else {
			$bits = (int) $bits_text;
			if ( $bits > $width ) {
				return $fail( 'prefix_too_long', $bits, 16 === strlen( $bin ) );
			}
		}
		// An IPv4-mapped IPv6 address is the IPv4 address it carries (a prefix of 96 or more is a prefix of that).
		if ( 16 === strlen( $bin ) && 0 === strncmp( $bin, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) && $bits >= 96 ) {
			$bin   = substr( $bin, 12 );
			$bits -= 96;
			$width = 32;
		}
		$v6 = 16 === strlen( $bin );
		if ( 0 === $bits ) {
			return $fail( 'zero_prefix', 0, $v6 );
		}
		if ( $bits < ( $v6 ? self::MIN_BITS_V6 : self::MIN_BITS_V4 ) ) {
			return $fail( 'too_wide', $bits, $v6 );
		}
		$net = '';
		for ( $i = 0, $n = strlen( $bin ); $i < $n; $i++ ) {
			$keep = max( 0, min( 8, $bits - $i * 8 ) );
			$net .= chr( ord( $bin[ $i ] ) & ( ( 0xff << ( 8 - $keep ) ) & 0xff ) );
		}
		$cidr = self::format_address( $net ) . '/' . $bits;
		if ( $bits < ( $v6 ? self::WIDE_BITS_V6 : self::WIDE_BITS_V4 ) ) {
			return array( 'cidr' => $cidr, 'error' => 'wide_range', 'bits' => $bits, 'v6' => $v6 );
		}
		return array( 'cidr' => $cidr, 'error' => null, 'bits' => $bits, 'v6' => $v6 );
	}

	/**
	 * An address as text, the same on every platform: dotted IPv4; IPv6 in lower-case hex, the longest run of two or
	 * more zero groups written `::` (the first run when equal), never with a dotted tail. inet_ntop() is not used: it
	 * writes `::1.2.3.4` on some platforms and `::102:304` on others, and the browser (assets/js/bot-trust.js) has to
	 * show exactly what is stored. The text is only ever read back with inet_pton(), so the matcher is not affected.
	 *
	 * @param string $bin Packed address, 4 or 16 bytes.
	 */
	public static function format_address( string $bin ): string {
		if ( 4 === strlen( $bin ) ) {
			return implode( '.', array_map( 'ord', str_split( $bin ) ) );
		}
		$groups = array_values( unpack( 'n8', $bin ) );
		$best_at = -1;
		$best_len = 0;
		for ( $i = 0; $i < 8; ) {
			if ( 0 !== $groups[ $i ] ) {
				++$i;
				continue;
			}
			$j = $i;
			while ( $j < 8 && 0 === $groups[ $j ] ) {
				++$j;
			}
			if ( $j - $i > $best_len ) {
				$best_at  = $i;
				$best_len = $j - $i;
			}
			$i = $j;
		}
		$hex = static fn( int $n ): string => dechex( $n );
		if ( $best_len < 2 ) {
			return implode( ':', array_map( $hex, $groups ) );
		}
		return implode( ':', array_map( $hex, array_slice( $groups, 0, $best_at ) ) ) . '::' . implode( ':', array_map( $hex, array_slice( $groups, $best_at + $best_len ) ) );
	}

	/**
	 * @param string                                                          $code  Error code of parse_range().
	 * @param array{cidr: string, error: ?string, bits: int, v6: bool}        $res   The parse result.
	 */
	private static function range_message( string $code, string $input, array $res ): string {
		switch ( $code ) {
			case 'bad_prefix':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" has an invalid prefix length. After the slash use a whole number, for example 203.0.113.0/24 or 2001:db8::/32.', 'loyal-security' ), $input );
			case 'prefix_too_long':
				/* translators: 1: the text the owner typed, 2: the largest prefix length for that kind of address. */
				return sprintf( __( '"%1$s": the prefix length is too large. It can be at most %2$d for this kind of address.', 'loyal-security' ), $input, $res['v6'] ? 128 : 32 );
			case 'zero_prefix':
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" would trust every address on the internet and is not allowed.', 'loyal-security' ), $input );
			case 'too_wide':
				/* translators: 1: the text the owner typed, 2: the narrowest IPv4 prefix length allowed, 3: the narrowest IPv6 one. */
				return sprintf( __( '"%1$s" is too wide. The widest range allowed is /%2$d for IPv4 and /%3$d for IPv6; use the smallest range that covers the bot.', 'loyal-security' ), $input, self::MIN_BITS_V4, self::MIN_BITS_V6 );
			case 'wide_range':
				/* translators: %s: the range, as it will be stored. */
				return sprintf( __( '%s is a very wide range. Anyone inside it who sends this bot name would be trusted. Confirm to add it anyway.', 'loyal-security' ), $res['cidr'] );
			default:
				/* translators: %s: the text the owner typed. */
				return sprintf( __( '"%s" is not an IPv4 or IPv6 address or range. Examples: 203.0.113.7, 203.0.113.0/24, 2001:db8::/32.', 'loyal-security' ), $input );
		}
	}
}
