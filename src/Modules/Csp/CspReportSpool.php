<?php
/**
 * The spool of CSP violation reports the Optimized Mode prepend collects before WordPress loads.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Csp;

defined( 'ABSPATH' ) || exit;

/**
 * KAN-121. In Optimized Mode the pre-WordPress bootstrap answers a browser's CSP report itself (a
 * full WordPress boot per report is what made reports the largest share of PHP work on a busy
 * site) and appends the ones it keeps, one JSON line each, to `reports.spool` under the private
 * storage folder. This class is the plugin's side: {@see drain()} takes what has gathered and hands
 * every entry to the same code that handles a report arriving over REST
 * ({@see \LoyalSecurity\Rest\Controllers\CspController::process_report()}).
 *
 * The file names, the entry format and the size cap are a contract with the bootstrap template
 * (src/Setup/PrependBootstrapTemplate.php, step 1-csp), which cannot load this class:
 *   {"v":1,"t":<unix time>,"n":<sample factor>,"ip":"<canonical address>","b":"<base64 of the raw body>"}
 * The body travels base64-encoded so nothing in it can end the line, and the handler drops a full
 * spool instead of growing it ({@see MAX_BYTES}, counting the file being read as well).
 *
 * Safety of a drain, in order of importance:
 *  1. One consumer at a time: a non-blocking lock on `drain.lock`; a second run does nothing.
 *  2. The work is claimed before it is done: the spool is renamed to `reports.drain` (writers
 *     simply start a new spool), and the entries left over after this run's batch are written back
 *     BEFORE the batch is processed. A crash therefore loses at most one batch; it can never
 *     process an entry twice, nor loop on a bad one.
 *  3. A damaged line, a missing folder or an entry that throws costs that entry only.
 *  4. A report the firewall appends while the spool is being claimed is not lost (KAN-194): a writer that opened
 *     `reports.spool` just before the rename writes into the claimed file after it was read. The claimed file keeps a
 *     second name (`reports.late`) until the batch is done, and whatever was appended to it meanwhile goes back to
 *     the spool for the next run ({@see recover_late()}).
 */
class CspReportSpool {

	/** Folder under the private storage folder. */
	public const DIR_NAME = 'csp-spool';

	/** Where the bootstrap appends (see the template: it spells these names out). */
	public const SPOOL_FILE = 'reports.spool';

	/** The claimed spool, being worked off. */
	public const DRAIN_FILE = 'reports.drain';

	/** Held (non-blocking) by the one drain that is running. */
	public const LOCK_FILE = 'drain.lock';

	/** Second name of the file just claimed, read again after the batch for reports appended late. */
	public const LATE_FILE = 'reports.late';

	/** Most bytes waiting at once, spool plus the file being worked off; the bootstrap drops beyond it. */
	public const MAX_BYTES = 524288;

	/** Entries handled per drain; the rest wait for the next run. */
	public const BATCH = 200;

	/** Longest line read; a longer one is damaged (a 16 KB body is about 22 KB in base64). */
	private const MAX_LINE = 40000;

	private string $dir;

	/**
	 * Bytes read from the file claimed in this run (null: nothing to look at again).
	 *
	 * @var int|null
	 */
	private ?int $claimed_bytes = null;

	/**
	 * @param string $dir The spool folder ('' disables the spool).
	 */
	public function __construct( string $dir ) {
		$this->dir = '' === $dir ? '' : rtrim( $dir, '/\\' );
	}

	/**
	 * The spool folder inside a private storage folder.
	 *
	 * @param string $storage_dir The plugin's private storage folder ('' when unavailable).
	 */
	public static function dir_in( string $storage_dir ): string {
		return '' === $storage_dir ? '' : rtrim( $storage_dir, '/\\' ) . '/' . self::DIR_NAME;
	}

	/**
	 * Whether anything waits (two stat calls; nothing is locked or read).
	 */
	public function has_work(): bool {
		if ( '' === $this->dir || ! is_dir( $this->dir ) ) {
			return false;
		}
		clearstatcache();
		return is_file( $this->dir . '/' . self::DRAIN_FILE ) || (int) @filesize( $this->dir . '/' . self::SPOOL_FILE ) > 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}

	/**
	 * Work off one batch.
	 *
	 * @param callable $handler `fn( string $body, int $factor, string $ip, int $at ): void`, called once per readable
	 *                          entry ($at: when the firewall took the report, 0 when the entry does not say).
	 * @param int      $limit   Most entries to take (damaged lines count: the work per run is bounded).
	 * @return int Entries handed to the handler.
	 */
	public function drain( callable $handler, int $limit = self::BATCH ): int {
		if ( ! $this->has_work() ) {
			return 0;
		}
		$lock = @fopen( $this->dir . '/' . self::LOCK_FILE, 'c' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $lock ) {
			return 0;
		}
		if ( ! @flock( $lock, LOCK_EX | LOCK_NB ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			fclose( $lock ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- lock handle of a private state file.
			return 0; // Another run has it.
		}
		$this->claimed_bytes = null;
		try {
			$lines = $this->claim( max( 1, $limit ) );
		} catch ( \Throwable $e ) {
			$lines = array();
		}
		$done = 0;
		foreach ( $lines as $line ) {
			$entry = $this->parse( $line );
			if ( null === $entry ) {
				continue;
			}
			try {
				$handler( $entry['body'], $entry['factor'], $entry['ip'], $entry['at'] );
				++$done;
			} catch ( \Throwable $e ) {
				// One bad report must not stop the rest of the batch.
				unset( $e );
			}
		}
		try {
			$this->recover_late();
		} catch ( \Throwable $e ) {
			unset( $e );
		}
		@flock( $lock, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		fclose( $lock ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- lock handle of a private state file.
		return $done;
	}

	/**
	 * Take the next batch of lines off the claimed spool, writing the rest back first.
	 *
	 * @param int $limit Lines to take.
	 * @return string[] The batch (empty when nothing could be claimed safely).
	 */
	private function claim( int $limit ): array {
		$spool   = $this->dir . '/' . self::SPOOL_FILE;
		$drain   = $this->dir . '/' . self::DRAIN_FILE;
		$late    = $this->dir . '/' . self::LATE_FILE;
		$renamed = false;
		if ( ! is_file( $drain ) ) {
			clearstatcache();
			if ( (int) @filesize( $spool ) <= 0 ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
				return array(); // Nothing to take.
			}
			@unlink( $late ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- left by a run that stopped half-way; what it held was read then.
			if ( ! @rename( $spool, $drain ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.rename_rename -- a private state file.
				return array(); // The file could not be taken: next run.
			}
			$renamed = true;
		}
		$raw = @file_get_contents( $drain, false, null, 0, self::MAX_BYTES * 2 ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( false === $raw ) {
			return array();
		}
		// The file was the spool a moment ago, so a writer may still append to it. A second name keeps it (and what lands
		// in it later) reachable after `reports.drain` is replaced or removed below; recover_late() reads it after the batch.
		$keep_late = $renamed && @link( $drain, $late ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( $keep_late ) {
			// Whole lines only: a line a writer is still appending is read again, complete, by recover_late() (it starts
			// at the end of the last whole line taken here).
			$cut = strrpos( $raw, "\n" );
			$raw = false === $cut ? '' : substr( $raw, 0, $cut + 1 );
		}
		$all   = array_values( array_filter( explode( "\n", $raw ), static fn( $l ) => '' !== trim( (string) $l ) ) );
		$batch = array_slice( $all, 0, $limit );
		$rest  = array_slice( $all, $limit );
		// The rest goes back before the batch is worked, so a crash cannot make the batch run twice. When that
		// cannot be done nothing is worked at all (the next run tries again).
		if ( $rest ) {
			$tmp = $drain . '.tmp';
			if ( false === @file_put_contents( $tmp, implode( "\n", $rest ) . "\n", LOCK_EX ) || ! @rename( $tmp, $drain ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
				@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink
				if ( $keep_late ) {
					@unlink( $late ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- nothing was taken: `reports.drain` still holds it all.
				}
				return array();
			}
		} elseif ( ! @unlink( $drain ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink
			if ( $keep_late ) {
				@unlink( $late ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
			return array();
		}
		if ( $keep_late ) {
			$this->claimed_bytes = strlen( $raw );
		}
		return $batch;
	}

	/**
	 * After a batch: what a writer appended to the file this run claimed, after it was read, goes back to the spool.
	 * Running the batch takes long enough for a writer that opened the spool just before the claim to finish.
	 */
	private function recover_late(): void {
		if ( null === $this->claimed_bytes ) {
			return;
		}
		$late                = $this->dir . '/' . self::LATE_FILE;
		$from                = $this->claimed_bytes;
		$this->claimed_bytes = null;
		$h                   = @fopen( $late, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen, WordPress.PHP.NoSilencedErrors
		if ( ! $h ) {
			return;
		}
		$extra = '';
		if ( @flock( $h, LOCK_SH ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors -- waits for a write in progress (writers hold LOCK_EX).
			clearstatcache();
			$size = (int) @filesize( $late ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( $size > $from && 0 === fseek( $h, $from ) ) {
				$extra = (string) fread( $h, min( $size - $from, self::MAX_BYTES ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			}
			@flock( $h, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		fclose( $h ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		@unlink( $late ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink
		// Whole lines only (a writer appends one complete line per report).
		$cut = strrpos( $extra, "\n" );
		if ( false === $cut ) {
			return;
		}
		@file_put_contents( $this->dir . '/' . self::SPOOL_FILE, substr( $extra, 0, $cut + 1 ), FILE_APPEND | LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
	}

	/**
	 * Throw away everything that waits, unread (the site takes no reports now). Two stat calls when nothing waits.
	 */
	public function discard(): void {
		if ( ! $this->has_work() ) {
			return;
		}
		$lock = @fopen( $this->dir . '/' . self::LOCK_FILE, 'c' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $lock ) {
			return;
		}
		if ( @flock( $lock, LOCK_EX | LOCK_NB ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			foreach ( array( self::SPOOL_FILE, self::DRAIN_FILE, self::DRAIN_FILE . '.tmp', self::LATE_FILE ) as $name ) {
				@unlink( $this->dir . '/' . $name ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.unlink_unlink -- private state files.
			}
			@flock( $lock, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		}
		fclose( $lock ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- lock handle of a private state file.
	}

	/**
	 * Read one spool line.
	 *
	 * @param string $line One line.
	 * @return array{body:string, at:int, factor:int, ip:string}|null Null for a blank or damaged line.
	 */
	private function parse( string $line ): ?array {
		$line = trim( $line );
		if ( '' === $line || strlen( $line ) > self::MAX_LINE ) {
			return null;
		}
		$e = json_decode( $line, true );
		if ( ! is_array( $e ) || ! isset( $e['b'] ) || ! is_string( $e['b'] ) ) {
			return null;
		}
		$body = base64_decode( $e['b'], true );
		if ( false === $body || '' === $body ) {
			return null;
		}
		return array(
			'body'   => $body,
			// When the firewall took the report (the plugin dates the violation with it; 0 when the entry does not say).
			'at'     => max( 0, (int) ( $e['t'] ?? 0 ) ),
			// One entry stands for this many reports (the endpoint sample); never trusted beyond the largest choice.
			'factor' => min( 100, max( 1, (int) ( $e['n'] ?? 1 ) ) ),
			// An entry the firewall step marked as coming from an unresolved address or an untrusted proxy (`sh`) shares one
			// bucket (KAN-126 item 5) instead of spending the proxy's own address.
			'ip'     => ! empty( $e['sh'] ) ? CspReportThrottle::SHARED : ( is_string( $e['ip'] ?? null ) ? $e['ip'] : '' ),
		);
	}
}
