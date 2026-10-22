<?php
/**
 * PHP-token (AST-ish) obfuscation analysis.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Uses PHP's tokenizer to detect malicious patterns that survive whitespace/comment
 * obfuscation, and applies statistical heuristics (string entropy, concatenation depth,
 * nested decoder depth, dangerous-call-on-input) that plain regexes miss.
 *
 * This is deliberately conservative and additive: each signal contributes a score, and the
 * scanner only flags a file once the combined score crosses a threshold, keeping false
 * positives low on legitimate (but dense) code.
 */
class TokenAnalyzer {

	/** Functions whose use on dynamic input is highly suspicious. */
	private const SINK_FUNCTIONS = array(
		'eval', 'assert', 'create_function', 'system', 'exec', 'shell_exec', 'passthru',
		'popen', 'proc_open', 'pcntl_exec', 'call_user_func', 'call_user_func_array',
	);

	/** The subset of the sinks that runs an operating-system command. */
	private const SHELL_FUNCTIONS = array( 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'pcntl_exec' );

	/** Decoder/unpacker functions; nesting several of these is a strong obfuscation signal. */
	private const DECODER_FUNCTIONS = array(
		'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'rawurldecode',
		'urldecode', 'hex2bin', 'convert_uudecode', 'strrev', 'pack',
	);

	/**
	 * Analyse PHP content and return findings.
	 *
	 * @param string $path    File path.
	 * @param string $content File content.
	 * @return Finding[]
	 */
	public function analyse( string $path, string $content ): array {
		$findings = array();

		// Only tokenize PHP. token_get_all is safe on arbitrary strings but meaningless on
		// pure assets, so we bail early for files with no PHP open tag.
		if ( false === strpos( $content, '<?' ) ) {
			return $findings;
		}

		$tokens = @token_get_all( $content ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( ! is_array( $tokens ) || count( $tokens ) < 3 ) {
			return $findings;
		}

		$score          = 0;
		$reasons        = array();
		$first_line     = 0;
		$decoder_calls  = 0;
		$sink_on_input  = false;
		$var_shell      = false;
		$long_strings   = 0;
		$max_entropy    = 0.0;
		$concat_runs    = 0;
		$cur_concat     = 0;
		$saw_superglobal_in_call = false;

		$count = count( $tokens );
		for ( $i = 0; $i < $count; $i++ ) {
			$tok = $tokens[ $i ];

			if ( is_array( $tok ) ) {
				[ $id, $text, $line ] = array( $tok[0], $tok[1], $tok[2] ?? 0 );

				// Dangerous function usage (identifier-based, defeats whitespace tricks).
				// eval() is its own token (T_EVAL), not T_STRING, so it must be checked too.
				if ( T_STRING === $id || T_EVAL === $id ) {
					$fn = strtolower( $text );
					if ( in_array( $fn, self::DECODER_FUNCTIONS, true ) ) {
						$decoder_calls++;
					}
					if ( in_array( $fn, self::SINK_FUNCTIONS, true ) ) {
						// Does an input superglobal appear within the next ~12 tokens?
						if ( $this->input_near( $tokens, $i, 12 ) ) {
							$sink_on_input = true;
							$first_line    = $first_line ?: (int) $line;
							/* translators: %s: PHP function name, e.g. eval. */
							$reasons[]     = sprintf( __( '%s() on request input', 'loyal-security' ), $fn );
							$score        += 18;
						} elseif ( in_array( $fn, self::SHELL_FUNCTIONS, true ) && $this->is_plain_call_on_variable( $tokens, $i ) ) {
							// A wrapper such as run( $_GET['c'] ) -> shell_exec( $c ): the input never sits
							// inside the call itself. Judged once the whole file has been read.
							$var_shell  = true;
							$first_line = $first_line ?: (int) $line;
						}
					}
				}

				// Long string literals → entropy check (packed payloads).
				if ( T_CONSTANT_ENCAPSED_STRING === $id || T_ENCAPSED_AND_WHITESPACE === $id ) {
					$raw = trim( $text, "\"'" );
					if ( strlen( $raw ) >= 200 ) {
						$long_strings++;
						$e = $this->entropy( $raw );
						if ( $e > $max_entropy ) {
							$max_entropy = $e;
							$first_line  = $first_line ?: (int) $line;
						}
					}
				}

				// Variable-variables / dynamic superglobal access.
				if ( T_VARIABLE === $id && in_array( strtoupper( ltrim( $text, '$' ) ), array( '_GET', '_POST', '_REQUEST', '_COOKIE' ), true ) ) {
					$saw_superglobal_in_call = true;
				}
			} else {
				// Concatenation runs (string built from many pieces).
				if ( '.' === $tok ) {
					$cur_concat++;
					if ( $cur_concat > $concat_runs ) {
						$concat_runs = $cur_concat;
					}
				} else {
					$cur_concat = 0;
				}
			}
		}

		// A shell call on a variable, in a file that reads request input and never escapes anything
		// for the shell. Code that runs commands on purpose escapes its arguments.
		if ( $var_shell && $saw_superglobal_in_call && ! $sink_on_input && false === stripos( $content, 'escapeshell' ) ) {
			$sink_on_input = true;
			$score        += 18;
			$reasons[]     = __( 'Shell call on a variable in a file that reads request input', 'loyal-security' );
		}

		$packed_payload = $max_entropy >= 5.3 && $long_strings >= 1;

		// Decoders only count together with a second sign of obfuscation. Encoding libraries
		// (base32/64, gettext, OAuth clients, URL helpers) call several decoders and read request
		// input in the same file without hiding anything.
		$corroborated = $sink_on_input || $packed_payload || $concat_runs >= 15;

		// Nested decoders.
		if ( $decoder_calls >= 2 && $corroborated ) {
			$score    += 8 * min( $decoder_calls, 4 );
			/* translators: %d: number of calls. */
			$reasons[] = sprintf( _n( '%d nested decode/unpack call', '%d nested decode/unpack calls', $decoder_calls, 'loyal-security' ), $decoder_calls );
		}

		// High-entropy long strings (likely encoded/packed code).
		if ( $packed_payload ) {
			$score    += 14;
			/* translators: %.2f: entropy in bits per byte. */
			$reasons[] = sprintf( __( 'High-entropy literal (%.2f bits/byte)', 'loyal-security' ), $max_entropy );
		}

		// Excessive concatenation (string-splitting obfuscation).
		if ( $concat_runs >= 15 ) {
			$score    += 10;
			/* translators: %d: number of pieces. */
			$reasons[] = sprintf( __( '%d-piece string concatenation', 'loyal-security' ), $concat_runs );
		}

		if ( $saw_superglobal_in_call && $decoder_calls >= 1 && $corroborated ) {
			$score    += 8;
			$reasons[] = __( 'Decoded request input', 'loyal-security' );
		}

		if ( $score >= 18 ) {
			$findings[] = new Finding(
				$path,
				'heuristic-token',
				'obfuscation',
				$score,
				$first_line,
				implode( '; ', array_slice( $reasons, 0, 5 ) )
			);
		}

		return $findings;
	}

	/**
	 * Is the function name at $i a plain call (not a method, static call, declaration or `new`)
	 * whose first argument is a bare variable?
	 *
	 * @param array<int, mixed> $tokens Token list.
	 * @param int               $i      Index of the function name.
	 */
	private function is_plain_call_on_variable( array $tokens, int $i ): bool {
		for ( $b = $i - 1; $b >= 0; $b-- ) {
			$t = $tokens[ $b ];
			if ( is_array( $t ) && in_array( $t[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}
			if ( is_array( $t ) && in_array( $t[0], array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW ), true ) ) {
				return false;
			}
			if ( defined( 'T_NULLSAFE_OBJECT_OPERATOR' ) && is_array( $t ) && T_NULLSAFE_OBJECT_OPERATOR === $t[0] ) {
				return false;
			}
			break;
		}

		$n     = count( $tokens );
		$state = 0; // 0 = expect "(", 1 = expect the first argument.
		for ( $j = $i + 1; $j < $n; $j++ ) {
			$t = $tokens[ $j ];
			if ( is_array( $t ) && in_array( $t[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT ), true ) ) {
				continue;
			}
			if ( 0 === $state ) {
				if ( '(' !== $t ) {
					return false;
				}
				$state = 1;
				continue;
			}
			return is_array( $t ) && T_VARIABLE === $t[0];
		}
		return false;
	}

	/**
	 * Does a request superglobal appear within $window tokens after position $i?
	 *
	 * @param array<int, mixed> $tokens Token list.
	 * @param int               $i      Current index.
	 * @param int               $window Lookahead.
	 */
	private function input_near( array $tokens, int $i, int $window ): bool {
		$end = min( count( $tokens ), $i + $window );
		for ( $j = $i + 1; $j < $end; $j++ ) {
			$t = $tokens[ $j ];
			if ( is_array( $t ) && T_VARIABLE === $t[0] ) {
				$name = strtoupper( ltrim( $t[1], '$' ) );
				if ( in_array( $name, array( '_GET', '_POST', '_REQUEST', '_COOKIE', '_SERVER', '_FILES' ), true ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Shannon entropy (bits per byte) of a string.
	 */
	private function entropy( string $s ): float {
		$len = strlen( $s );
		if ( 0 === $len ) {
			return 0.0;
		}
		$freq = count_chars( $s, 1 );
		$entropy = 0.0;
		foreach ( $freq as $count ) {
			$p        = $count / $len;
			$entropy -= $p * log( $p, 2 );
		}
		return $entropy;
	}
}
