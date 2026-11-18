<?php
/**
 * Database content scanner (posts, meta, terms, options, comments, users, code snippets).
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Scanner;

defined( 'ABSPATH' ) || exit;

/**
 * Scans high-risk database content for injected spam and scripts, PHP stored by code-snippet
 * plugins, and a hijacked site address, and audits administrator accounts for rogue admins.
 *
 * Content rows are pre-filtered in SQL by tokens every pattern below needs, so the whole table
 * is searched (not just recent rows) while only candidate rows reach PHP.
 */
class DatabaseScanner {

	/**
	 * Location prefixes of database findings (`post:12`, `option:name`, ...). A finding whose
	 * path starts with one of these has no file on disk.
	 */
	public const LOCATION_PREFIXES = array( 'post:', 'postmeta:', 'term:', 'termmeta:', 'option:', 'user:', 'theme:', 'comment:', 'usermeta:', 'snippet:', 'mu:', 'dropin:', 'plugin:', 'core:', 'db:' );

	/** Rows read per query while walking a table. */
	private const CHUNK = 500;

	/** Upper bound on candidate rows read per source, to keep one scan step bounded. */
	private const MAX_ROWS = 20000;

	/** The sources of the content scan, in the order they run. */
	public const SOURCES = array( 'posts', 'postmeta', 'terms', 'termmeta', 'options', 'comments', 'usermeta', 'snippets', 'site_address', 'admins' );

	/** Ids covered by one query window to begin with. */
	private const WINDOW = 5000;

	/** Smallest and largest window the adaptive size moves between. */
	private const MIN_WINDOW = 500;
	private const MAX_WINDOW = 20000;

	/** A window that took longer than this (seconds) halves the next one; one under a quarter of it doubles it. */
	private const WINDOW_SECONDS = 0.25;

	/** Candidate rows after which one scan step hands its findings back, however much time is left. */
	private const STEP_ROWS = 2000;

	/**
	 * The translated description of a PATTERNS entry (constants cannot call __()).
	 *
	 * @param string $rule     Pattern rule id.
	 * @param string $fallback English description from PATTERNS.
	 */
	private static function pattern_label( string $rule, string $fallback ): string {
		switch ( $rule ) {
			case 'db-script':
				return __( 'Injected script in content', 'loyal-security' );
			case 'db-base64':
				return __( 'Encoded payload in content', 'loyal-security' );
			case 'db-spamlinks':
				return __( 'SEO spam link injection', 'loyal-security' );
			case 'db-hidden':
				return __( 'Hidden injected element', 'loyal-security' );
		}
		return $fallback;
	}

	/** Patterns indicating injected content. */
	private const PATTERNS = array(
		array( 'rule' => 'db-script', 'score' => 20, 'regex' => '/<script[\s>][\s\S]{0,200}?(document\.|eval\(|fromCharCode|\.src\s*=)/i', 'desc' => 'Injected script in content' ),
		array( 'rule' => 'db-base64', 'score' => 16, 'regex' => '/(eval|atob|unescape)\s*\(\s*[\'"][A-Za-z0-9+\/=]{40,}/i', 'desc' => 'Encoded payload in content' ),
		array( 'rule' => 'db-spamlinks', 'score' => 12, 'regex' => '/<a[^>]+href[^>]+(viagra|cialis|casino|payday-loan|replica-watch|cheap-pills|buy-pills|payday-loans|essay-writing|weight-loss|forex-signals)/i', 'desc' => 'SEO spam link injection' ),
		array( 'rule' => 'db-hidden', 'score' => 10, 'regex' => '/style\s*=\s*[\'"][^\'"]*(display\s*:\s*none|position\s*:\s*absolute;\s*left\s*:\s*-?\d{3,})/i', 'desc' => 'Hidden injected element' ),
	);

	/**
	 * Hosts commonly embedded on purpose in content (video, maps, social, payments, forms,
	 * analytics). A <script src> or <iframe src> on any other host, other than this site's own,
	 * is reported for review. Public code CDNs are deliberately not listed: attackers host
	 * payloads on them too, so a script from one stored in content is worth a look. Site owners
	 * can add hosts with the `loyalsec_db_scan_allowed_hosts` filter.
	 */
	private const KNOWN_HOSTS = array(
		'youtube.com', 'youtube-nocookie.com', 'youtu.be', 'vimeo.com', 'dailymotion.com', 'twitch.tv', 'wistia.com', 'wistia.net',
		'google.com', 'googletagmanager.com', 'google-analytics.com', 'googlesyndication.com', 'doubleclick.net', 'recaptcha.net',
		'twitter.com', 'x.com', 'twimg.com', 'facebook.com', 'facebook.net', 'instagram.com', 'linkedin.com', 'licdn.com', 'pinterest.com', 'tiktok.com', 'reddit.com', 'redditmedia.com',
		'spotify.com', 'soundcloud.com', 'apple.com', 'mixcloud.com',
		'github.com', 'codepen.io', 'jsfiddle.net',
		'cloudflareinsights.com', 'hcaptcha.com',
		'stripe.com', 'stripe.network', 'paypal.com', 'paypalobjects.com', 'squareup.com',
		'calendly.com', 'typeform.com', 'hubspot.com', 'hsforms.net', 'hs-scripts.com', 'mailchimp.com', 'list-manage.com', 'klaviyo.com',
		'gravatar.com', 'wp.com', 'wordpress.com', 'wordpress.org', 'jetpack.com',
		'openstreetmap.org', 'bing.com', 'microsoft.com', 'clarity.ms', 'hotjar.com',
	);

	/** @var array<int, array<string, mixed>> Signature rules that target database content (`target` db or any). */
	private array $content_rules;

	/** @var array<int, array<string, mixed>> Signature rules for PHP code (the file scanner's set). */
	private array $code_rules;

	private string $rules_version;

	/** @var callable|null Test seam: returns the current time in seconds (float). */
	private $clock = null;

	/** @var int|null Test seam: fixed window size in ids. */
	private ?int $fixed_window = null;

	/** @var string[] Hosts allowed in <script src> / <iframe src> (this site plus KNOWN_HOSTS plus the filter). */
	private array $allowed_hosts;

	/**
	 * @param array<int, array<string, mixed>> $rules   Malware signature rules (bundled + feed). A
	 *                                                  rule applies to database content when its
	 *                                                  `target` is `db` or `any`; every rule not
	 *                                                  limited to `db` also applies to PHP code
	 *                                                  stored by snippet plugins.
	 * @param string                           $version Rules version (for findings).
	 */
	public function __construct( array $rules = array(), string $version = '' ) {
		$this->content_rules = array_values( array_filter( $rules, static fn( $r ) => is_array( $r ) && array_intersect( self::targets( $r ), array( 'db', 'any' ) ) ) );
		$this->code_rules    = array_values( array_filter( $rules, static fn( $r ) => is_array( $r ) && array_intersect( self::targets( $r ), array( 'file', 'any' ) ) ) );
		$this->rules_version = $version;

		$hosts = self::KNOWN_HOSTS;
		foreach ( array( home_url(), site_url(), content_url(), includes_url() ) as $url ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			if ( is_string( $host ) && '' !== $host ) {
				$hosts[] = strtolower( $host );
			}
		}
		/**
		 * Filters the hosts the database scan accepts in a stored <script src> or <iframe src>.
		 * A host also covers its subdomains.
		 *
		 * @since 1.5.0
		 *
		 * @param string[] $hosts Host names.
		 */
		$this->allowed_hosts = array_values( array_unique( array_map( 'strtolower', array_map( 'strval', (array) apply_filters( 'loyalsec_db_scan_allowed_hosts', $hosts ) ) ) ) );
	}

	/**
	 * Where a signature rule applies: its `target` as a list ('file' when absent).
	 *
	 * @param array<string, mixed> $rule Signature rule.
	 * @return string[]
	 */
	private static function targets( array $rule ): array {
		$target = $rule['target'] ?? 'file';
		$list   = array_filter( array_map( 'strtolower', array_map( 'strval', is_array( $target ) ? $target : array( $target ) ) ) );
		return $list ? $list : array( 'file' );
	}

	/**
	 * Whether a finding path is a database location rather than a file.
	 */
	public static function is_location( string $path ): bool {
		foreach ( self::LOCATION_PREFIXES as $prefix ) {
			if ( 0 === strpos( $path, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Run the whole database scan at once and return the findings. The scanner module runs it
	 * in steps instead ({@see scan_step()}); both give the same findings.
	 *
	 * @return Finding[]
	 */
	public function scan(): array {
		$findings = array();
		foreach ( $this->sources() as $source ) {
			$cursor = array();
			do {
				$step = $this->scan_step( $source, $cursor, INF );
				foreach ( $step['findings'] as $finding ) {
					$findings[] = $finding;
				}
				$cursor = $step['cursor'];
			} while ( ! $step['done'] );
		}
		return $findings;
	}

	/* ------------------------------ Content checks ------------------------------ */

	/**
	 * Every content check for one stored value.
	 *
	 * @param string $location Finding path (e.g. `post:12`).
	 * @param string $content  Stored value.
	 * @return Finding[]
	 */
	private function check_content( string $location, string $content ): array {
		if ( '' === $content ) {
			return array();
		}
		// Page builders and JSON settings store HTML with escaped slashes and quotes
		// (<script src=\"https:\/\/...), so undo that before matching.
		$content  = str_replace( array( '\\/', '\\"', "\\'" ), array( '/', '"', "'" ), $content );
		$findings = array();
		foreach ( self::PATTERNS as $p ) {
			if ( 1 === @preg_match( $p['regex'], $content ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a failed match on odd bytes is just "no match".
				$findings[] = new Finding( $location, $p['rule'], 'injection', (int) $p['score'], 0, self::pattern_label( $p['rule'], $p['desc'] ) );
			}
		}
		$findings = array_merge( $findings, $this->check_external_sources( $location, $content ) );
		if ( $this->content_rules ) {
			$findings = array_merge( $findings, ( new SignatureDb( $this->content_rules, $this->rules_version ) )->scan( $location, $content ) );
		}
		return $findings;
	}

	/**
	 * <script src> and <iframe src> pointing at a host that is neither this site nor a commonly
	 * embedded service. The most common modern injection is a single external script tag, which
	 * has no inline code for the other patterns to catch.
	 *
	 * @return Finding[]
	 */
	private function check_external_sources( string $location, string $content ): array {
		if ( false === stripos( $content, '<script' ) && false === stripos( $content, '<iframe' ) ) {
			return array();
		}
		$findings = array();
		if ( preg_match_all( '/<(script|iframe)\b[^>]*?\ssrc\s*=\s*["\']?\s*((?:https?:)?\/\/[^\s"\'>]+)/i', $content, $m, PREG_SET_ORDER ) ) {
			$seen = array();
			foreach ( $m as $match ) {
				$tag  = strtolower( $match[1] );
				$url  = $match[2];
				$host = wp_parse_url( 0 === strpos( $url, '//' ) ? 'https:' . $url : $url, PHP_URL_HOST );
				if ( ! is_string( $host ) || '' === $host || $this->host_allowed( $host ) || isset( $seen[ $tag . $host ] ) ) {
					continue;
				}
				$seen[ $tag . $host ] = true;
				$findings[]           = 'script' === $tag
					/* translators: %s: host name. */
					? new Finding( $location, 'db-external-script', 'injection', 20, 0, sprintf( __( 'Script loaded from an outside host: %s', 'loyal-security' ), $host ) )
					/* translators: %s: host name. */
					: new Finding( $location, 'db-external-iframe', 'injection', 12, 0, sprintf( __( 'Frame loaded from an outside host: %s', 'loyal-security' ), $host ) );
			}
		}
		return $findings;
	}

	private function host_allowed( string $host ): bool {
		$host = strtolower( rtrim( $host, '.' ) );
		foreach ( $this->allowed_hosts as $allowed ) {
			if ( $host === $allowed || substr( $host, -strlen( '.' . $allowed ) ) === '.' . $allowed ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * PHP stored in the database by a code-snippet plugin runs on every request, so it gets the
	 * same signatures as PHP files.
	 *
	 * @return Finding[]
	 */
	private function check_code( string $location, string $code ): array {
		if ( '' === $code || ! $this->code_rules ) {
			return array();
		}
		return ( new SignatureDb( $this->code_rules, $this->rules_version ) )->scan( $location, $code );
	}

	/* --------------------------------- Sources --------------------------------- */

	/**
	 * Tokens a row must contain (case-insensitively) to be read from PHP; every pattern above
	 * needs at least one of them. One list per source.
	 */
	private const TOKENS_POSTS     = array( '<script', '<iframe', 'eval(', 'atob(', 'unescape(', 'display:none', 'display: none', 'position:absolute', 'viagra', 'cialis', 'casino', 'payday', 'pills' );
	private const TOKENS_POSTMETA  = array( '<script', '<iframe', 'eval(', 'atob(', 'base64_decode' );
	private const TOKENS_TERMS     = array( '<script', '<iframe', 'eval(', '<a ' );
	private const TOKENS_META      = array( '<script', '<iframe', 'eval(', 'base64_decode' );
	private const TOKENS_COMMENTS  = array( '<script', '<iframe', 'eval(', '<a ', 'display:none', 'display: none' );

	/**
	 * The ids of the sources that run, in the order they run: those of {@see self::SOURCES} the
	 * `loyalsec_db_scan_sources` filter leaves in.
	 *
	 * @return string[]
	 */
	public function sources(): array {
		/**
		 * Filters which parts of the database the content scan reads. Each entry is one source:
		 * posts, postmeta, terms, termmeta, options, comments, usermeta, snippets, site_address,
		 * admins. They always run in that order; unknown entries are ignored.
		 *
		 * @since 1.6.0
		 *
		 * @param string[] $sources Source ids. Default all of them.
		 */
		$wanted = apply_filters( 'loyalsec_db_scan_sources', self::SOURCES );
		$wanted = is_array( $wanted ) ? array_filter( $wanted, 'is_string' ) : array();
		return array_values( array_intersect( self::SOURCES, $wanted ) );
	}

	/**
	 * Position of a source in {@see self::SOURCES} (-1 when it is not one).
	 */
	public static function source_index( string $source ): int {
		$at = array_search( $source, self::SOURCES, true );
		return false === $at ? -1 : (int) $at;
	}

	/**
	 * The first enabled source at or after $saved: $saved itself unless the filter turned it off
	 * (or it is not a known source, in which case the first enabled one). Null when none is left.
	 */
	public function resolve_source( string $saved ): ?string {
		return $this->enabled_from( max( 0, self::source_index( $saved ) ) );
	}

	/**
	 * The first enabled source after $source, or null after the last one.
	 */
	public function next_source( string $source ): ?string {
		return $this->enabled_from( self::source_index( $source ) + 1 );
	}

	private function enabled_from( int $index ): ?string {
		foreach ( $this->sources() as $source ) {
			if ( self::source_index( $source ) >= $index ) {
				return $source;
			}
		}
		return null;
	}

	/**
	 * Replace the clock and the window size (tests only).
	 *
	 * @internal
	 *
	 * @param callable|null $clock  Returns the time in seconds (float); null for the real clock.
	 * @param int|null      $window Fixed window size in ids (no adaptation); null for the adaptive one.
	 */
	public function set_runtime( ?callable $clock, ?int $window = null ): void {
		$this->clock        = $clock;
		$this->fixed_window = null === $window ? null : max( 1, $window );
	}

	/**
	 * Use the given clock for the deadline and the window timing (the scanner module hands its own over).
	 *
	 * @internal
	 *
	 * @param callable|null $clock Returns the time in seconds (float); null for the real clock.
	 */
	public function set_clock( ?callable $clock ): void {
		$this->clock = $clock;
	}

	private function now(): float {
		return null === $this->clock ? microtime( true ) : (float) ( $this->clock )();
	}

	/**
	 * One piece of the scan: continue reading $source from $cursor until it is finished or the
	 * clock passes $deadline (a window of rows is always completed, and a step also ends after
	 * a few thousand candidate rows, so memory stays small).
	 *
	 * The tables are read in windows of primary-key values (`id >= lo AND id <= hi`, `size` rows
	 * each), each query therefore touches a bounded number of rows however sparse the matches are, and
	 * every id (zero, negative or larger than a PHP integer) is reached. The cursor holds
	 * `last` (the last id passed, a decimal string), `matched` (candidate rows read, capped per
	 * source at MAX_ROWS) and `w` (the window size), plus `phase` for posts. Pass `array()` to
	 * start a source.
	 *
	 * @param string               $source   One of {@see self::SOURCES}.
	 * @param array<string, mixed> $cursor   Cursor from the previous call for this source.
	 * @param float                $deadline Time (as the clock reads) after which no new window starts.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	public function scan_step( string $source, array $cursor, float $deadline ): array {
		switch ( $source ) {
			case 'posts':
				return $this->step_posts( $cursor, $deadline );
			case 'postmeta':
				return $this->step_postmeta( $cursor, $deadline );
			case 'terms':
				return $this->step_terms( $cursor, $deadline );
			case 'termmeta':
				return $this->step_termmeta( $cursor, $deadline );
			case 'options':
				return $this->step_options( $cursor, $deadline );
			case 'comments':
				return $this->step_comments( $cursor, $deadline );
			case 'usermeta':
				return $this->step_usermeta( $cursor, $deadline );
			case 'snippets':
				return $this->step_snippets( $cursor, $deadline );
			case 'site_address':
				return array( 'findings' => $this->check_site_address(), 'cursor' => array(), 'done' => true );
			case 'admins':
				return array( 'findings' => $this->audit_admins(), 'cursor' => array(), 'done' => true );
		}
		return array( 'findings' => array(), 'cursor' => array(), 'done' => true );
	}

	/**
	 * Read one table window by window (a window is a run of at most `size` rows).
	 *
	 * Ids are never held in PHP integers: they are decimal strings all the way (an unsigned
	 * BIGINT can exceed the largest PHP integer, tables such as the snippets one have signed ids, and 32-bit
	 * PHP has a small integer), and the arithmetic is done by the database in DECIMAL. A window
	 * runs from the first row above the cursor to the `size`-th one, so it always holds real rows
	 * however far apart the ids are, gaps (and zero or negative ids) cost nothing, and every step
	 * strictly moves the cursor or ends the source.
	 *
	 * @param string        $table  Table name.
	 * @param string        $pk     Primary key column (always selected by $fetch).
	 * @param array         $cursor Cursor ({@see self::scan_step()}).
	 * @param callable      $fetch  fn( string $lo, string $hi, int $limit ): array|null, the candidate rows with
	 *                              `$lo <= pk <= $hi`, in key order, at most $limit.
	 * @param callable      $handle fn( array $row ): Finding[].
	 * @param callable|null $probe  fn( ?string $after, int $size ): array{lo: string, hi: string}|null, the ids of
	 *                              the first and last row of the next `$size` rows above $after (null: from the
	 *                              start; default: any row of the table).
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function walk( string $table, string $pk, array $cursor, float $deadline, callable $fetch, callable $handle, ?callable $probe = null ): array {
		$last    = isset( $cursor['last'] ) && self::is_id( (string) $cursor['last'] ) ? (string) $cursor['last'] : null;
		$matched = max( 0, (int) ( $cursor['matched'] ?? 0 ) );
		$size    = $this->window_size( $cursor );
		$found   = array();
		$taken   = 0;
		$done    = false;

		while ( true ) {
			if ( $matched >= self::MAX_ROWS ) {
				$done = true;
				break;
			}
			$started = $this->now();
			$window  = null === $probe ? $this->next_window( $table, $pk, $last, $size ) : $probe( $last, $size );
			if ( null === $window ) {
				$done = true; // No row above the cursor: the end of the table.
				break;
			}
			$limit = min( self::CHUNK, self::MAX_ROWS - $matched );
			$rows  = $fetch( $window['lo'], $window['hi'], $limit );
			if ( ! is_array( $rows ) ) {
				$done = true;
				break;
			}

			$n    = 0;
			$next = $window['hi'];
			foreach ( $rows as $row ) {
				$next = isset( $row[ $pk ] ) ? (string) $row[ $pk ] : $next;
				++$n;
				foreach ( $handle( $row ) as $finding ) {
					$found[] = $finding;
				}
			}
			$matched += $n;
			$taken   += $n;

			// A full chunk: there may be more in this window, so continue after its last row; otherwise the whole window is read.
			$next = $n >= $limit ? $next : $window['hi'];
			if ( ! self::is_id( $next ) || ( null !== $last && self::id_cmp( $next, $last ) <= 0 ) ) {
				$done = true; // Cannot happen with a sound database; never repeat a step.
				break;
			}
			$last = $next;

			$size = $this->adapt_window( $size, $this->now() - $started );
			if ( $taken >= self::STEP_ROWS || $this->now() >= $deadline ) {
				break;
			}
		}

		return array(
			'findings' => $found,
			'cursor'   => array( 'last' => $last, 'matched' => $matched, 'w' => $size ),
			'done'     => $done,
		);
	}

	/**
	 * Whether a value is a plain decimal integer of up to 20 digits (what the cursor and the
	 * window bounds may hold).
	 */
	private static function is_id( string $value ): bool {
		return 1 === preg_match( '/^-?[0-9]{1,20}$/', $value );
	}

	/**
	 * Compare two decimal integers given as strings (-1, 0, 1), whatever their size.
	 */
	private static function id_cmp( string $a, string $b ): int {
		$na = '-' === $a[0];
		$nb = '-' === $b[0];
		$a  = ltrim( ltrim( $a, '-' ), '0' );
		$b  = ltrim( ltrim( $b, '-' ), '0' );
		$na = $na && '' !== $a; // Minus zero is zero.
		$nb = $nb && '' !== $b;
		if ( $na !== $nb ) {
			return $na ? -1 : 1;
		}
		$by_size = strlen( $a ) <=> strlen( $b );
		$result  = 0 !== $by_size ? $by_size : strcmp( $a, $b ) <=> 0;
		return $na ? -$result : $result;
	}

	/**
	 * The result of {@see self::scan_step()} for a walk (no cursor once the source is done).
	 *
	 * @param array<string, mixed> $walk Result of {@see self::walk()}.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_result( array $walk, array $extra = array() ): array {
		return array(
			'findings' => $walk['findings'],
			'cursor'   => $walk['done'] ? array() : array_merge( $walk['cursor'], $extra ),
			'done'     => $walk['done'],
		);
	}

	private function window_size( array $cursor ): int {
		if ( null !== $this->fixed_window ) {
			return $this->fixed_window;
		}
		$size = isset( $cursor['w'] ) && is_numeric( $cursor['w'] ) ? (int) $cursor['w'] : self::WINDOW;
		return max( self::MIN_WINDOW, min( self::MAX_WINDOW, $size ) );
	}

	/**
	 * Halve the window after a slow one, double it after a fast one.
	 */
	private function adapt_window( int $size, float $took ): int {
		if ( null !== $this->fixed_window ) {
			return $size;
		}
		if ( $took > self::WINDOW_SECONDS ) {
			return max( self::MIN_WINDOW, intdiv( $size, 2 ) );
		}
		if ( $took < self::WINDOW_SECONDS / 4 ) {
			return min( self::MAX_WINDOW, $size * 2 );
		}
		return $size;
	}

	/**
	 * The next window of a table: the next `$size` rows above $after, as the ids of the first and the
	 * last of them (one index range read; it also ends a table and jumps over deleted ranges, and a
	 * table with widely spaced ids still takes `rows / size` windows). Null when no row is left.
	 *
	 * @return array{lo: string, hi: string}|null
	 */
	private function next_window( string $table, string $pk, ?string $after, int $size ): ?array {
		global $wpdb;
		// The very first window has no lower bound: a bound below every id of an unsigned column would be clamped and exclude id 0.
		$rows = null === $after
			? $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
				$wpdb->prepare( 'SELECT MIN(w.k) AS lo, MAX(w.k) AS hi FROM ( SELECT %i AS k FROM %i ORDER BY %i LIMIT %d ) w', $pk, $table, $pk, $size ),
				ARRAY_A
			)
			: $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
				$wpdb->prepare( 'SELECT MIN(w.k) AS lo, MAX(w.k) AS hi FROM ( SELECT %i AS k FROM %i WHERE %i > CAST(%s AS DECIMAL(21,0)) ORDER BY %i LIMIT %d ) w', $pk, $table, $pk, $after, $pk, $size ),
				ARRAY_A
			);
		return $this->window_from( $rows );
	}

	/**
	 * The window a probe query returned.
	 *
	 * @param mixed $rows Rows of the probe query.
	 * @return array{lo: string, hi: string}|null
	 */
	private function window_from( $rows ): ?array {
		$row = is_array( $rows ) && isset( $rows[0] ) && is_array( $rows[0] ) ? $rows[0] : array();
		if ( ! isset( $row['lo'], $row['hi'] ) || ! self::is_id( (string) $row['lo'] ) || ! self::is_id( (string) $row['hi'] ) ) {
			return null;
		}
		return array( 'lo' => (string) $row['lo'], 'hi' => (string) $row['hi'] );
	}

	/**
	 * `%value%` patterns for a LIKE prefilter.
	 *
	 * @param string[] $tokens Tokens.
	 * @return string[]
	 */
	private function like_patterns( array $tokens ): array {
		global $wpdb;
		$out = array();
		foreach ( $tokens as $token ) {
			$out[] = '%' . $wpdb->esc_like( $token ) . '%';
		}
		return $out;
	}

	/**
	 * Every post of every type and status except revisions, auto-drafts and trash. A second
	 * pass reads WPCode snippets (posts holding PHP) and checks their code, whether or not the
	 * first pass' prefilter matched them (a post can change between the two passes), so no
	 * finding is produced by both passes.
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_posts( array $cursor, float $deadline ): array {
		global $wpdb;

		if ( 'wpcode' === ( $cursor['phase'] ?? '' ) ) {
			$walk = $this->walk(
				$wpdb->posts,
				'ID',
				$cursor,
				$deadline,
				fn( string $lo, string $hi, int $limit ) => $this->fetch_wpcode( $lo, $hi, $limit ),
				fn( array $row ): array => $this->check_code( 'post:' . $row['ID'], (string) $row['post_content'] ),
				fn( ?string $after, int $size ) => $this->next_wpcode_window( $after, $size )
			);
			return $this->step_result( $walk, array( 'phase' => 'wpcode' ) );
		}

		$walk = $this->walk(
			$wpdb->posts,
			'ID',
			$cursor,
			$deadline,
			fn( string $lo, string $hi, int $limit ) => $this->fetch_posts( $lo, $hi, $limit ),
			// WPCode keeps its snippets as posts: the HTML checks run here, the PHP checks in the second pass for every such post.
			fn( array $row ): array => $this->check_content( 'post:' . $row['ID'], (string) $row['post_content'] )
		);
		if ( ! $walk['done'] ) {
			return $this->step_result( $walk );
		}
		// First pass over: on to the snippets.
		return array(
			'findings' => $walk['findings'],
			'cursor'   => array( 'phase' => 'wpcode', 'matched' => 0, 'w' => $walk['cursor']['w'] ),
			'done'     => false,
		);
	}

	/**
	 * @return array<int, array<string, mixed>>|null
	 */
	private function fetch_posts( string $lo, string $hi, int $limit ): ?array {
		global $wpdb;
		return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
			$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
				"SELECT ID, post_type, post_content FROM %i WHERE ID >= CAST(%s AS DECIMAL(21,0)) AND ID <= CAST(%s AS DECIMAL(21,0)) AND post_type <> 'revision' AND post_status NOT IN ('auto-draft','trash') AND (post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s OR post_content LIKE %s) ORDER BY ID ASC LIMIT %d",
				...array_merge( array( $wpdb->posts, $lo, $hi ), $this->like_patterns( self::TOKENS_POSTS ), array( $limit ) )
			),
			ARRAY_A
		);
	}

	/**
	 * The next window of WPCode posts above $after: found through the post type index, so a site
	 * without WPCode posts costs this one query.
	 *
	 * @return array{lo: string, hi: string}|null
	 */
	private function next_wpcode_window( ?string $after, int $size ): ?array {
		global $wpdb;
		$rows = null === $after
			? $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
				$wpdb->prepare( "SELECT MIN(w.k) AS lo, MAX(w.k) AS hi FROM ( SELECT ID AS k FROM %i WHERE post_type = 'wpcode' AND post_status NOT IN ('auto-draft','trash') ORDER BY ID LIMIT %d ) w", $wpdb->posts, $size ),
				ARRAY_A
			)
			: $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
				$wpdb->prepare( "SELECT MIN(w.k) AS lo, MAX(w.k) AS hi FROM ( SELECT ID AS k FROM %i WHERE post_type = 'wpcode' AND post_status NOT IN ('auto-draft','trash') AND ID > CAST(%s AS DECIMAL(21,0)) ORDER BY ID LIMIT %d ) w", $wpdb->posts, $after, $size ),
				ARRAY_A
			);
		return $this->window_from( $rows );
	}

	/**
	 * WPCode snippets in a window of ids.
	 *
	 * @return array<int, array<string, mixed>>|null
	 */
	private function fetch_wpcode( string $lo, string $hi, int $limit ): ?array {
		global $wpdb;
		return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
			$wpdb->prepare(
				"SELECT ID, post_content FROM %i WHERE ID >= CAST(%s AS DECIMAL(21,0)) AND ID <= CAST(%s AS DECIMAL(21,0)) AND post_type = 'wpcode' AND post_status NOT IN ('auto-draft','trash') ORDER BY ID ASC LIMIT %d",
				$wpdb->posts,
				$lo,
				$hi,
				$limit
			),
			ARRAY_A
		);
	}

	/**
	 * Post meta: page builders (Elementor, Divi, Beaver Builder...) keep page content here.
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_postmeta( array $cursor, float $deadline ): array {
		global $wpdb;
		return $this->step_result(
			$this->walk(
				$wpdb->postmeta,
				'meta_id',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb ): ?array {
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
							'SELECT meta_id, post_id, meta_key, meta_value FROM %i WHERE meta_id >= CAST(%s AS DECIMAL(21,0)) AND meta_id <= CAST(%s AS DECIMAL(21,0)) AND (meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s) ORDER BY meta_id ASC LIMIT %d',
							...array_merge( array( $wpdb->postmeta, $lo, $hi ), $this->like_patterns( self::TOKENS_POSTMETA ), array( $limit ) )
						),
						ARRAY_A
					);
				},
				fn( array $row ): array => $this->check_content( 'postmeta:' . $row['post_id'] . ':' . $row['meta_key'], (string) $row['meta_value'] )
			)
		);
	}

	/**
	 * Category, tag and other term descriptions (shown on archive pages).
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_terms( array $cursor, float $deadline ): array {
		global $wpdb;
		return $this->step_result(
			$this->walk(
				$wpdb->term_taxonomy,
				'term_taxonomy_id',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb ): ?array {
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
							'SELECT term_taxonomy_id, term_id, description FROM %i WHERE term_taxonomy_id >= CAST(%s AS DECIMAL(21,0)) AND term_taxonomy_id <= CAST(%s AS DECIMAL(21,0)) AND (description LIKE %s OR description LIKE %s OR description LIKE %s OR description LIKE %s) ORDER BY term_taxonomy_id ASC LIMIT %d',
							...array_merge( array( $wpdb->term_taxonomy, $lo, $hi ), $this->like_patterns( self::TOKENS_TERMS ), array( $limit ) )
						),
						ARRAY_A
					);
				},
				fn( array $row ): array => $this->check_content( 'term:' . $row['term_id'], (string) $row['description'] )
			)
		);
	}

	/**
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_termmeta( array $cursor, float $deadline ): array {
		global $wpdb;
		return $this->step_result(
			$this->walk(
				$wpdb->termmeta,
				'meta_id',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb ): ?array {
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
							'SELECT meta_id, term_id, meta_key, meta_value FROM %i WHERE meta_id >= CAST(%s AS DECIMAL(21,0)) AND meta_id <= CAST(%s AS DECIMAL(21,0)) AND (meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s) ORDER BY meta_id ASC LIMIT %d',
							...array_merge( array( $wpdb->termmeta, $lo, $hi ), $this->like_patterns( self::TOKENS_META ), array( $limit ) )
						),
						ARRAY_A
					);
				},
				fn( array $row ): array => $this->check_content( 'termmeta:' . $row['term_id'] . ':' . $row['meta_key'], (string) $row['meta_value'] )
			)
		);
	}

	/**
	 * Options, including widget content and header/footer-injection plugin settings.
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_options( array $cursor, float $deadline ): array {
		global $wpdb;
		return $this->step_result(
			$this->walk(
				$wpdb->options,
				'option_id',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb ): ?array {
					// Transients are caches of remote responses and rendered output, not configuration:
					// they are left out in SQL (by exact, case-sensitive prefix), so their large values are never read.
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
							'SELECT option_id, option_name, option_value FROM %i WHERE option_id >= CAST(%s AS DECIMAL(21,0)) AND option_id <= CAST(%s AS DECIMAL(21,0)) AND option_name NOT LIKE BINARY %s AND option_name NOT LIKE BINARY %s AND (option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s OR option_value LIKE %s) ORDER BY option_id ASC LIMIT %d',
							...array_merge(
								array( $wpdb->options, $lo, $hi, $wpdb->esc_like( '_transient_' ) . '%', $wpdb->esc_like( '_site_transient_' ) . '%' ),
								$this->like_patterns( self::TOKENS_META ),
								array( $limit )
							)
						),
						ARRAY_A
					);
				},
				function ( array $row ): array {
					$name = (string) $row['option_name'];
					// The same rule again in PHP.
					if ( 0 === strpos( $name, '_transient_' ) || 0 === strpos( $name, '_site_transient_' ) ) {
						return array();
					}
					return $this->check_content( 'option:' . $name, (string) $row['option_value'] );
				}
			)
		);
	}

	/**
	 * Comment bodies (approved and pending): comment injection is a common vector.
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_comments( array $cursor, float $deadline ): array {
		global $wpdb;
		return $this->step_result(
			$this->walk(
				$wpdb->comments,
				'comment_ID',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb ): ?array {
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
							"SELECT comment_ID, comment_content FROM %i WHERE comment_ID >= CAST(%s AS DECIMAL(21,0)) AND comment_ID <= CAST(%s AS DECIMAL(21,0)) AND comment_approved IN ('0','1') AND (comment_content LIKE %s OR comment_content LIKE %s OR comment_content LIKE %s OR comment_content LIKE %s OR comment_content LIKE %s OR comment_content LIKE %s) ORDER BY comment_ID ASC LIMIT %d",
							...array_merge( array( $wpdb->comments, $lo, $hi ), $this->like_patterns( self::TOKENS_COMMENTS ), array( $limit ) )
						),
						ARRAY_A
					);
				},
				fn( array $row ): array => $this->check_content( 'comment:' . $row['comment_ID'], (string) $row['comment_content'] )
			)
		);
	}

	/**
	 * User meta: malware sometimes stages payloads here to survive plugin and theme cleanups.
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_usermeta( array $cursor, float $deadline ): array {
		global $wpdb;
		return $this->step_result(
			$this->walk(
				$wpdb->usermeta,
				'umeta_id',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb ): ?array {
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( // phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber -- the placeholders are matched one for one by the fixed token list the arguments are spread from.
							'SELECT umeta_id, user_id, meta_key, meta_value FROM %i WHERE umeta_id >= CAST(%s AS DECIMAL(21,0)) AND umeta_id <= CAST(%s AS DECIMAL(21,0)) AND (meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s OR meta_value LIKE %s) ORDER BY umeta_id ASC LIMIT %d',
							...array_merge( array( $wpdb->usermeta, $lo, $hi ), $this->like_patterns( self::TOKENS_META ), array( $limit ) )
						),
						ARRAY_A
					);
				},
				fn( array $row ): array => $this->check_content( 'usermeta:' . $row['user_id'] . ':' . $row['meta_key'], (string) $row['meta_value'] )
			)
		);
	}

	/**
	 * The Code Snippets plugin's table: PHP that runs on every request.
	 *
	 * @param array<string, mixed> $cursor Cursor.
	 * @return array{findings: Finding[], cursor: array<string, int|string>, done: bool}
	 */
	private function step_snippets( array $cursor, float $deadline ): array {
		global $wpdb;
		$table = $wpdb->prefix . 'snippets';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- existence check for another plugin's table.
		if ( $table !== $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ) ) {
			return array( 'findings' => array(), 'cursor' => array(), 'done' => true );
		}
		return $this->step_result(
			$this->walk(
				$table,
				'id',
				$cursor,
				$deadline,
				function ( string $lo, string $hi, int $limit ) use ( $wpdb, $table ): ?array {
					return $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- one-off scan read.
						$wpdb->prepare( 'SELECT id, code FROM %i WHERE id >= CAST(%s AS DECIMAL(21,0)) AND id <= CAST(%s AS DECIMAL(21,0)) ORDER BY id ASC LIMIT %d', $table, $lo, $hi, $limit ),
						ARRAY_A
					);
				},
				function ( array $row ): array {
					$code = (string) ( $row['code'] ?? '' );
					$out  = $this->check_code( 'snippet:' . $row['id'], $code );
					foreach ( $this->check_content( 'snippet:' . $row['id'], $code ) as $finding ) {
						$out[] = $finding;
					}
					return $out;
				}
			)
		);
	}

	/**
	 * A changed `home` or `siteurl` sends every visitor (or the admin area) to another site. The
	 * addresses seen on the first scan are remembered; a later difference is reported until the
	 * owner changes the address in WordPress or marks the finding resolved. Skipped when
	 * WP_HOME / WP_SITEURL fix the addresses in wp-config.php (the database values are then unused).
	 *
	 * @return Finding[]
	 */
	private function check_site_address(): array {
		$current = self::site_address_hosts();
		$known   = get_option( self::SITE_ADDRESS_OPTION );
		if ( ! is_array( $known ) ) {
			update_option( self::SITE_ADDRESS_OPTION, $current, false );
			return array();
		}
		$findings = array();
		foreach ( $current as $name => $host ) {
			if ( '' === $host || ! isset( $known[ $name ] ) || $known[ $name ] === $host ) {
				continue;
			}
			$findings[] = new Finding(
				'option:' . $name,
				'db-site-address',
				'injection',
				30,
				0,
				/* translators: 1: option name (siteurl or home), 2: new host, 3: previous host. */
				sprintf( __( 'The site address "%1$s" now points to %2$s (it was %3$s). If you did not move the site, it has been hijacked.', 'loyal-security' ), $name, $host, $known[ $name ] )
			);
		}
		return $findings;
	}

	/** Option remembering the host of `home` and `siteurl` from the first scan. */
	public const SITE_ADDRESS_OPTION = 'loyalsec_known_site_address';

	/**
	 * Hosts of `home` and `siteurl` as stored in the database (constants excluded).
	 *
	 * @return array<string, string>
	 */
	public static function site_address_hosts(): array {
		global $wpdb;
		$out = array();
		foreach ( array( 'home' => 'WP_HOME', 'siteurl' => 'WP_SITEURL' ) as $name => $constant ) {
			if ( defined( $constant ) ) {
				continue;
			}
			// Read the stored value directly: get_option() can be filtered by other code.
			$value        = (string) $wpdb->get_var( $wpdb->prepare( 'SELECT option_value FROM %i WHERE option_name = %s', $wpdb->options, $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the raw stored value is the point.
			$host         = wp_parse_url( $value, PHP_URL_HOST );
			$out[ $name ] = is_string( $host ) ? strtolower( $host ) : '';
		}
		return $out;
	}

	/**
	 * Remember the current addresses as the expected ones (after the owner changed them in
	 * WordPress, or confirmed a reported change).
	 */
	public static function remember_site_address(): void {
		update_option( self::SITE_ADDRESS_OPTION, self::site_address_hosts(), false );
	}

	/* ---------------------------------- Users ---------------------------------- */

	/**
	 * Flag administrator accounts (so an operator can confirm none are rogue) and detect
	 * users created very recently with admin privileges.
	 *
	 * @return Finding[]
	 */
	private function audit_admins(): array {
		global $wpdb;
		$findings = array();
		$admins   = get_users( array( 'role' => 'administrator' ) );

		// The account created when WordPress was installed is the owner, not an intruder: on a
		// site set up today it is also "created within the last hour", which flagged every new
		// install's own admin as critical. Accounts made within ten minutes of the site's first
		// user count as that installer.
		$first_user = strtotime( (string) $wpdb->get_var( "SELECT MIN(user_registered) FROM {$wpdb->users}" ) . ' UTC' ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- core users table, no input.

		foreach ( $admins as $user ) {
			$registered  = strtotime( $user->user_registered . ' UTC' );
			$age         = time() - $registered;
			$installer   = $first_user && abs( $registered - $first_user ) < 10 * MINUTE_IN_SECONDS;
			$very_recent = $age < HOUR_IN_SECONDS && ! $installer;

			// Only genuinely suspicious admins are flagged: one created within the last hour (the
			// create-then-use window of a live attack) OR one whose login matches a known
			// attacker-created pattern. The previous "created in the last 7 days" trigger flagged
			// every legitimately-provisioned admin on agency/multi-author sites — pure noise —
			// so it was dropped in favour of these two high-signal conditions.
			$suspicious_slug = (bool) preg_match( '/^(admin\d+|wp[-_]?admin|root|support\d+|backup)$/i', (string) $user->user_login );

			if ( $very_recent || $suspicious_slug ) {
				$score      = $very_recent ? 30 : 18;
				$findings[] = new Finding(
					'user:' . $user->ID,
					'db-admin-audit',
					'suspicious',
					$score,
					0,
					$very_recent
						/* translators: 1: username, 2: registration date. */
						? sprintf( __( 'Administrator "%1$s" (registered %2$s) — created within the last hour', 'loyal-security' ), $user->user_login, $user->user_registered )
						/* translators: 1: username, 2: registration date. */
						: sprintf( __( 'Administrator "%1$s" (registered %2$s) — unusual admin login name', 'loyal-security' ), $user->user_login, $user->user_registered )
				);
			}
		}
		return $findings;
	}
}
