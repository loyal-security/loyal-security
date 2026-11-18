<?php
/**
 * Read-only view of the published IP ranges a known bot is verified against.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Firewall;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Waf\BotSignatures;

/**
 * Backs the "View ranges" screen of the Bot Rules list (KAN-152). The ranges themselves are the ones
 * {@see BotSignatures::match_range()} uses, from `data/bot-ranges.php`; nothing here changes what is verified.
 *
 * A group can hold well over a thousand blocks, so the list is never sent whole: {@see page()} filters on the
 * server and returns one page (at most {@see MAX_PER_PAGE} blocks) plus the counts the screen shows, and the
 * screen renders only that page. The data file's own header facts (when it was generated, where each group's
 * list comes from, when the operator published it) are read from the file once per request by {@see meta()}.
 */
final class BotRangeBrowser {

	public const DEFAULT_PER_PAGE = 100;
	public const MAX_PER_PAGE     = 200;

	/** Longest search text taken. */
	public const MAX_SEARCH = 64;

	/** @var array<string, mixed>|null */
	private static ?array $meta = null;

	/**
	 * Facts about the data file that the matcher does not need: the generation date and, per group, the
	 * operator's source URLs and the date the operator says it published the list ('' when it gives none).
	 * Empty when the file is missing or unreadable (the screen then simply shows less).
	 *
	 * @return array{generated: string, groups: array<string, array{sources: array<int,string>, published: string}>}
	 */
	public static function meta(): array {
		if ( null === self::$meta ) {
			self::$meta = self::read_meta( LOYALSEC_PATH . BotSignatures::RANGES_FILE );
		}
		return self::$meta;
	}

	/**
	 * @param string $file Absolute path of a ranges data file.
	 * @return array{generated: string, groups: array<string, array{sources: array<int,string>, published: string}>}
	 */
	public static function read_meta( string $file ): array {
		$out = array( 'generated' => '', 'groups' => array() );
		if ( ! is_file( $file ) ) {
			return $out;
		}
		try {
			$loaded = include $file;
		} catch ( \Throwable $e ) {
			return $out;
		}
		if ( ! is_array( $loaded ) ) {
			return $out;
		}
		$out['generated'] = self::date_text( $loaded['generated'] ?? '' );
		foreach ( (array) ( $loaded['groups'] ?? array() ) as $id => $group ) {
			if ( ! is_array( $group ) ) {
				continue;
			}
			$sources = array();
			foreach ( (array) ( $group['sources'] ?? array() ) as $url ) {
				if ( is_string( $url ) && 1 === preg_match( '#^(?:https?://[\x21-\x7e]+|whois://[\x20-\x7e]+)$#', $url ) ) {
					$sources[] = $url;
				}
			}
			$out['groups'][ (string) $id ] = array(
				'sources'   => $sources,
				'published' => self::date_text( $group['published'] ?? '' ),
			);
		}
		return $out;
	}

	/** A YYYY-MM-DD date or ''. */
	private static function date_text( $value ): string {
		return is_string( $value ) && 1 === preg_match( '/^\d{4}-\d{2}-\d{2}$/', $value ) ? $value : '';
	}

	/**
	 * What the "View ranges" screen of a built-in bot shows.
	 *
	 * @param string                                  $token  Lowercase built-in token (a key of nothing else: unknown gives null).
	 * @param string                                  $search Text to filter by: empty, an IP address (shows the block that holds it and says
	 *                                                        whether it is inside), or part of a block's text (`157.240`, `2a03:2880`, `/32`).
	 * @param int                                     $offset First block to return.
	 * @param int                                     $limit  Blocks per page (1..MAX_PER_PAGE).
	 * @param array<string, array<string,string>>|null $data  Range data to read instead of the data file (tests).
	 * @param array<string,mixed>|null                 $meta  Meta to use instead of the data file's (tests).
	 * @return array<string,mixed>|null Null when the token is not a built-in bot.
	 */
	public static function for_token( string $token, string $search = '', int $offset = 0, int $limit = self::DEFAULT_PER_PAGE, ?array $data = null, ?array $meta = null ): ?array {
		$group = BotSignatures::group_for( $token );
		if ( '' === $group ) {
			return null;
		}
		$info   = BotSignatures::GROUPS[ $group ];
		$meta   = $meta ?? self::meta();
		$gmeta  = $meta['groups'][ $group ] ?? array( 'sources' => array(), 'published' => '' );
		$page   = self::page( $group, $search, $offset, $limit, $data );
		$tokens = $info['tokens'];

		return array_merge(
			array(
				'signature'  => $token,
				'group'      => $group,
				'label'      => (string) $info['label'],
				'kind'       => (string) $info['kind'],
				'tokens'     => array_values( $tokens ),
				'generated'  => (string) ( $meta['generated'] ?? '' ),
				'published'  => (string) $gmeta['published'],
				'sources'    => array_values( $gmeta['sources'] ),
				// True when the operator's own list holds no IPv6 prefix at all (so none is shown, and none can be
				// invented): the screen says so instead of leaving an empty IPv6 count unexplained.
				'no_ipv6'    => 0 === $page['counts']['v6'] && $page['counts']['v4'] > 0,
			),
			$page
		);
	}

	/**
	 * How many blocks a group holds, from the lengths of its two strings (no parsing): every record has the same
	 * width. Used by the Bot Rules list, which asks for it once per built-in bot.
	 *
	 * @param string                                   $group Group id.
	 * @param array<string, array<string,string>>|null $data  Range data to read instead of the data file (tests).
	 * @return array{v4: int, v6: int, total: int}
	 */
	public static function counts( string $group, ?array $data = null ): array {
		$data = $data ?? BotSignatures::range_data();
		$out  = array( 'v4' => 0, 'v6' => 0, 'total' => 0 );
		foreach ( array( 'v4' => 8, 'v6' => 32 ) as $family => $hex_len ) {
			$text = (string) ( $data[ $group ][ $family ] ?? '' );
			$step = 2 * $hex_len + 2 + ( 8 === $hex_len ? 2 : 3 ) + 1;
			if ( strlen( $text ) > 1 ) {
				$out[ $family ] = intdiv( strlen( $text ) - 1, $step );
			}
		}
		$out['total'] = $out['v4'] + $out['v6'];
		return $out;
	}

	/**
	 * One page of a group's blocks.
	 *
	 * @param string                                   $group  Group id.
	 * @param array<string, array<string,string>>|null $data   Range data to read instead of the data file (tests).
	 * @return array{counts: array{v4: int, v6: int, total: int}, matched: int, offset: int, per_page: int, items: array<int, array{cidr: string, family: string}>, ip_check: array{ip: string, inside: bool, range: string}|null, search: string}
	 */
	public static function page( string $group, string $search = '', int $offset = 0, int $limit = self::DEFAULT_PER_PAGE, ?array $data = null ): array {
		$data   = $data ?? BotSignatures::range_data();
		$limit  = max( 1, min( self::MAX_PER_PAGE, $limit ) );
		$offset = max( 0, $offset );
		$search = strtolower( trim( function_exists( 'mb_substr' ) ? mb_substr( $search, 0, self::MAX_SEARCH ) : substr( $search, 0, self::MAX_SEARCH ) ) );

		$blocks = array();
		foreach ( array( 'v4' => 8, 'v6' => 32 ) as $family => $hex_len ) {
			$text = (string) ( $data[ $group ][ $family ] ?? '' );
			$step = 2 * $hex_len + 2 + ( 8 === $hex_len ? 2 : 3 ) + 1; // "FIRST LAST BITS" plus its newline.
			for ( $at = 1, $n = strlen( $text ); $at + $step - 1 <= $n; $at += $step ) {
				$first = inet_ntop( (string) hex2bin( substr( $text, $at, $hex_len ) ) );
				if ( false === $first ) {
					continue;
				}
				$blocks[] = array(
					'cidr'   => strtolower( $first ) . '/' . (int) substr( $text, $at + 2 * $hex_len + 2, $step - 2 * $hex_len - 3 ),
					'family' => $family,
				);
			}
		}
		$counts = array( 'v4' => 0, 'v6' => 0, 'total' => count( $blocks ) );
		foreach ( $blocks as $b ) {
			++$counts[ $b['family'] ];
		}

		$ip_check = null;
		if ( '' !== $search && false !== filter_var( $search, FILTER_VALIDATE_IP ) ) {
			$hit      = BotSignatures::match_range( $search, $group, $data );
			$ip_check = array( 'ip' => $search, 'inside' => null !== $hit, 'range' => (string) $hit );
			$blocks   = null === $hit ? array() : array_values( array_filter( $blocks, static fn( $b ) => $b['cidr'] === $hit ) );
		} elseif ( '' !== $search ) {
			$blocks = array_values( array_filter( $blocks, static fn( $b ) => false !== strpos( $b['cidr'], $search ) ) );
		}

		return array(
			'counts'   => $counts,
			'matched'  => count( $blocks ),
			'offset'   => $offset,
			'per_page' => $limit,
			'items'    => array_slice( $blocks, $offset, $limit ),
			'ip_check' => $ip_check,
			'search'   => $search,
		);
	}
}
