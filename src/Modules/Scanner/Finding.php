<?php
/**
 * Malware scan finding model.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Scanner;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;

/**
 * One detection within a scanned file or database row.
 */
class Finding {

	/** Database id once persisted to the scan_findings table (0 until then). */
	public int $id = 0;

	public string $path;
	public string $rule;
	public string $category;
	public int $severity;
	public int $line;
	public string $snippet;
	public int $score;

	/** Literal request-param key the tainted sink was traced to (e.g. 'cmd'), when resolvable.
	 *  Transient — set by TaintAnalyzer, consumed by PatchSuggester, never persisted itself. */
	public string $param = '';

	/** Auto-drafted virtual-patch rule (see PatchSuggester), persisted as JSON in to_row(). */
	public ?array $suggested_patch = null;

	public function __construct(
		string $path,
		string $rule,
		string $category,
		int $score,
		int $line = 0,
		string $snippet = '',
		?int $severity = null,
		string $param = ''
	) {
		// Valid UTF-8 from the start, so what is stored and what the duplicate check looks up are the same text.
		$this->path     = self::utf8( $path );
		$this->rule     = self::utf8( $rule );
		$this->category = self::utf8( $category );
		$this->score    = $score;
		$this->line     = $line;
		$this->snippet  = mb_substr( $snippet, 0, 300 );
		$this->severity = $severity ?? $this->severity_from_score( $score );
		$this->param    = $param;
	}

	private function severity_from_score( int $score ): int {
		if ( $score >= 30 ) {
			return EventCatalog::SEV_CRITICAL;
		}
		if ( $score >= 15 ) {
			return EventCatalog::SEV_WARNING;
		}
		return EventCatalog::SEV_NOTICE;
	}

	/**
	 * Valid UTF-8 for the database. A snippet is a slice of the file around a hit, cut by bytes: it can start or end in
	 * the middle of a multibyte character, or come from a binary file, and the database refuses such a value (the INSERT
	 * fails), which would lose the finding. Invalid sequences become `?`.
	 *
	 * @param string $value Text from a scanned file or a rule.
	 */
	private static function utf8( string $value ): string {
		return mb_check_encoding( $value, 'UTF-8' ) ? $value : (string) mb_convert_encoding( $value, 'UTF-8', 'UTF-8' );
	}

	/**
	 * Row for the scan_findings table.
	 *
	 * @param string $scan_id Owning scan id.
	 * @return array<string, mixed>
	 */
	public function to_row( string $scan_id ): array {
		return array(
			'scan_id'         => $scan_id,
			'path'            => self::utf8( $this->path ),
			'rule'            => self::utf8( $this->rule ),
			'category'        => self::utf8( $this->category ),
			'severity'        => $this->severity,
			'line'            => $this->line,
			'snippet'         => self::utf8( $this->snippet ),
			'score'           => $this->score,
			'status'          => 'open',
			'suggested_patch' => null === $this->suggested_patch ? '' : (string) wp_json_encode( $this->suggested_patch ),
			'patch_status'    => '',
			'created_at'      => gmdate( 'Y-m-d H:i:s' ),
		);
	}
}
