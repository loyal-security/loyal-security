<?php
/**
 * Per-IP throttle for noisy audit events, shared by both write paths.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps an outside client from filling the audit log with repeats of one event. Each listed
 * event type gets at most {@see LIMITS} rows per client IP per {@see WINDOW} seconds; the rest
 * are only counted, and once the window has closed one summary ("suppressed X similar events")
 * is handed back so the caller can write it.
 *
 * Only volume signals are listed: a rate-limit or flood response, repeat requests from an
 * already banned or locked-out address, probes a guard already turned away. A real block
 * (`waf.block`, `waf.vpatch`), a new ban, a login, a honeypot hit and every other type are never
 * throttled, and the first rows of every window are always written, so the first sign of an
 * attack always reaches the log and the alert hook.
 *
 * State lives in a FIXED set of {@see BUCKETS} small JSON files under `<storage>/throttle/`
 * (chosen by hash of type + IP), each holding at most {@see BUCKET_ENTRIES} per-IP windows,
 * locked with flock(): one fopen + flock per event, and the storage cannot grow with the number
 * of attacking addresses (rotating IPv6 included). Closed windows are removed from a bucket the
 * next time it is touched (their summaries handed back) and by {@see flush_closed()}. When a
 * bucket is full of open windows, further new addresses for that type share one overflow window
 * in the bucket, so their events are still throttled and counted, never stored one by one.
 * This class also runs in the pre-WordPress firewall (no database, no APCu assumed); both sides
 * share the files, so one window covers both.
 */
class EventThrottle {

	/** Window length in seconds. */
	public const WINDOW = 600;

	/** Number of state files (fixed). */
	public const BUCKETS = 64;

	/** Per-IP windows kept in one bucket file before addresses share the overflow window. */
	public const BUCKET_ENTRIES = 64;

	/** Overflow window id prefix (shared by every address that found its bucket full). */
	private const OVERFLOW = '*';

	/**
	 * Rows kept per IP per window, by throttle key. `waf.ban.added:active_ban` is the request of
	 * an IP that is already banned (the ban itself is logged with another reason and is never
	 * throttled).
	 *
	 * @var array<string, int>
	 */
	public const LIMITS = array(
		'waf.ratelimit'                     => 10,
		'waf.query_cardinality'             => 10,
		'waf.filter_cap'                    => 10,
		'waf.campaign_limit'                => 10,
		'waf.ddos'                          => 10,
		'waf.ban.added:active_ban'          => 10,
		'waf.bot.block'                     => 20,
		'waf.geo.block'                     => 20,
		'auth.login.blocked'                => 20,
		'hardening.xmlrpc.probe'            => 20,
		'hardening.author_enum.blocked'     => 20,
		'hardening.login_url.probe_blocked' => 20,
		'hardening.cors.blocked'            => 20,
		'http.ajax.nopriv'                  => 20,
		// Already one row per namespace per hour (RestApiGuard); this stops random namespaces.
		'hardening.rest.learning'           => 20,
	);

	private string $dir;

	/**
	 * @param string $storage_dir The plugin's private storage directory (uploads/loyal-security).
	 */
	public function __construct( string $storage_dir ) {
		$this->dir = '' === $storage_dir ? '' : rtrim( $storage_dir, '/\\' ) . '/throttle';
	}

	/**
	 * The throttle key for an event, or '' when the event is never throttled.
	 *
	 * @param string               $type    Event type.
	 * @param array<string, mixed> $context Event context.
	 */
	public static function key( string $type, array $context = array() ): string {
		if ( 'waf.ban.added' === $type ) {
			return ( isset( $context['reason'] ) && 'active_ban' === $context['reason'] ) ? 'waf.ban.added:active_ban' : '';
		}
		return isset( self::LIMITS[ $type ] ) ? $type : '';
	}

	/**
	 * Count one occurrence and decide whether it may be written.
	 *
	 * Fails open: when the state file cannot be opened the event is written as before.
	 *
	 * @param string               $type    Event type.
	 * @param string               $ip      Client IP.
	 * @param array<string, mixed> $context Event context.
	 * @param int|null             $now     Clock override (tests).
	 * @return array{allow:bool, summaries:array<int, array<string, mixed>>} `summaries` are closed
	 *         windows (of any address in the same bucket) with suppressed events, for the caller
	 *         to write.
	 */
	public function check( string $type, string $ip, array $context = array(), ?int $now = null ): array {
		$key = self::key( $type, $context );
		// An unresolved client IP (the shared 0.0.0.0 sentinel) would pool every such visitor
		// into one bucket, so those events are always written.
		if ( '' === $key || '' === $ip || '0.0.0.0' === $ip || '' === $this->dir ) {
			return array( 'allow' => true, 'summaries' => array() );
		}
		$now = $now ?? time();

		if ( ! is_dir( $this->dir ) ) {
			$this->make_dir();
		}
		$hash = sha1( $key . '|' . $ip );
		$fh   = @fopen( $this->dir . '/b' . ( hexdec( substr( $hash, 0, 4 ) ) % self::BUCKETS ) . '.json', 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return array( 'allow' => true, 'summaries' => array() );
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors

		$entries   = json_decode( (string) stream_get_contents( $fh ), true );
		$entries   = is_array( $entries ) ? $entries : array();
		$summaries = self::close_windows( $entries, $now );

		$id = $hash;
		if ( ! isset( $entries[ $id ] ) ) {
			$open = count( array_filter( array_keys( $entries ), static fn( $k ) => 0 !== strpos( (string) $k, self::OVERFLOW ) ) );
			if ( $open >= self::BUCKET_ENTRIES ) {
				$id = self::OVERFLOW . $key;
				$ip = '';
			}
		}
		if ( ! isset( $entries[ $id ] ) ) {
			$entries[ $id ] = array(
				'type'       => $type,
				'key'        => $key,
				'ip'         => $ip,
				'start'      => $now,
				'count'      => 0,
				'suppressed' => 0,
				'last'       => $now,
			);
		}

		// A window of requests that were only watched is reported as such; one blocked request ends that.
		$watched                    = ! empty( $context['audit_only'] ) || ! empty( $context['detection_only'] );
		$entries[ $id ]['watching'] = $watched && ( 0 === (int) $entries[ $id ]['count'] || ! empty( $entries[ $id ]['watching'] ) );

		$entries[ $id ]['count'] = (int) $entries[ $id ]['count'] + 1;
		$allow                   = $entries[ $id ]['count'] <= self::LIMITS[ $key ];
		if ( ! $allow ) {
			$entries[ $id ]['suppressed'] = (int) $entries[ $id ]['suppressed'] + 1;
			$entries[ $id ]['last']       = $now;
		}

		self::rewrite( $fh, $entries );

		return array( 'allow' => $allow, 'summaries' => $summaries );
	}

	/**
	 * Collect the summaries of windows that have closed with suppressed events (so a flood that
	 * simply stops is still reported) and drop every closed window. At most {@see BUCKETS}
	 * files, so one call is cheap and complete.
	 *
	 * @param int|null $now Clock override (tests).
	 * @return array<int, array<string, mixed>>
	 */
	public function flush_closed( ?int $now = null ): array {
		if ( '' === $this->dir || ! is_dir( $this->dir ) ) {
			return array();
		}
		$now   = $now ?? time();
		$files = self::bucket_files( $this->dir );
		if ( ! $files ) {
			return array();
		}

		$out = array();
		foreach ( $files as $file ) {
			$fh = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
			if ( ! $fh ) {
				continue;
			}
			@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$entries = json_decode( (string) stream_get_contents( $fh ), true );
			$entries = is_array( $entries ) ? $entries : array();
			$before  = count( $entries );
			$out     = array_merge( $out, self::close_windows( $entries, $now ) );
			if ( count( $entries ) !== $before ) {
				self::rewrite( $fh, $entries );
			} else {
				@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
				fclose( $fh );
			}
			// Emptied buckets are kept, not unlinked: there are only BUCKETS of them, and an
			// unlink could race a writer that already opened the file.
		}
		return $out;
	}

	/**
	 * Remove closed windows from a bucket, returning the summaries of those that suppressed
	 * anything.
	 *
	 * @param array<string, array<string, mixed>> $entries Bucket contents (modified).
	 * @param int                                 $now     Current time.
	 * @return array<int, array<string, mixed>>
	 */
	private static function close_windows( array &$entries, int $now ): array {
		$out = array();
		foreach ( $entries as $id => $state ) {
			if ( ! is_array( $state ) || ( $now - (int) ( $state['start'] ?? 0 ) ) >= self::WINDOW ) {
				$summary = is_array( $state ) ? self::summary_of( $state ) : null;
				if ( null !== $summary ) {
					$out[] = $summary;
				}
				unset( $entries[ $id ] );
			}
		}
		return $out;
	}

	/**
	 * Write the bucket back, unlock and close it.
	 *
	 * @param resource                            $fh      Locked handle.
	 * @param array<string, array<string, mixed>> $entries Bucket contents.
	 */
	/**
	 * The bucket files (`*.json`) of the throttle folder, in name order. Not glob(), which reads `[`, `]`, `*`,
	 * `?` and `{` in the folder path as pattern characters (KAN-142). Kept here rather than calling
	 * FileStore::files_in(): an update can load this class next to the previous version's FileStore, which
	 * lacks that method (KAN-237).
	 *
	 * @param string $dir Throttle folder.
	 * @return string[]
	 */
	private static function bucket_files( string $dir ): array {
		$out = array();
		try {
			foreach ( new \DirectoryIterator( $dir ) as $entry ) {
				$name = $entry->getFilename();
				if ( ! $entry->isDot() && '.' !== $name[0] && $entry->isFile() && '.json' === substr( $name, -5 ) ) {
					$out[] = $dir . '/' . $name;
				}
			}
		} catch ( \Throwable $e ) {
			unset( $e );
			return array();
		}
		sort( $out, SORT_STRING );
		return $out;
	}

	private static function rewrite( $fh, array $entries ): void {
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite, WordPress.WP.AlternativeFunctions.json_encode_json_encode -- shared with the pre-WordPress prepend; WP_Filesystem and wp_json_encode() are unavailable there.
		fwrite( $fh, (string) json_encode( $entries ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		fclose( $fh );
	}

	/**
	 * Create the state directory with an index.php stub, like the plugin's other storage
	 * folders (the parent's .htaccess already denies web access).
	 */
	private function make_dir(): void {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_mkdir -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
		@mkdir( $this->dir, 0750, true );
		if ( ! is_file( $this->dir . '/index.php' ) ) {
			// phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- shared with the pre-WordPress prepend; WP_Filesystem is unavailable there.
			@file_put_contents( $this->dir . '/index.php', "<?php // Silence is golden.\n" );
		}
	}

	/**
	 * Context of a summary row, from a window's state.
	 *
	 * @param array<string, mixed> $state Window state.
	 * @return array<string, mixed>|null Null when nothing was suppressed.
	 */
	private static function summary_of( array $state ): ?array {
		$suppressed = (int) ( $state['suppressed'] ?? 0 );
		if ( $suppressed < 1 ) {
			return null;
		}
		$start = (int) ( $state['start'] ?? 0 );
		$last  = (int) ( $state['last'] ?? $start );
		$ip    = (string) ( $state['ip'] ?? '' );
		return array(
			'type'    => (string) ( $state['type'] ?? '' ),
			'ip'      => $ip,
			'ts'      => gmdate( 'Y-m-d H:i:s', $last ),
			'context' => array(
				'throttle_summary' => true,
				'throttle_key'     => (string) ( $state['key'] ?? '' ),
				// Overflow window: many addresses that shared one counter.
				'many_addresses'   => '' === $ip,
				'suppressed'       => $suppressed,
				'kept'             => self::LIMITS[ (string) ( $state['key'] ?? '' ) ] ?? 0,
				'window_start'     => gmdate( 'Y-m-d H:i:s', $start ),
				'window_end'       => gmdate( 'Y-m-d H:i:s', $last ),
			) + ( empty( $state['watching'] ) ? array() : array( 'audit_only' => true ) ),
		);
	}
}
