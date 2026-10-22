<?php
/**
 * Append-only file logger for the pre-WordPress WAF layer.
 *
 * Events recorded here (before $wpdb exists) are reconciled into the audit `events` table
 * by the Firewall module on the next WordPress request.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Waf;

defined( 'ABSPATH' ) || exit;

class Logger {

	/**
	 * Throttle-able (volume) events stop being appended once the pending file reaches this size
	 * (about 10,000 events); they are only counted until the next import empties it.
	 */
	public const MAX_BYTES = 5242880;

	/** Hard ceiling for every event type, real blocks included. */
	public const HARD_MAX_BYTES = 8388608;

	private string $dir;

	private string $file;

	public function __construct( string $dir ) {
		$this->dir  = rtrim( $dir, '/\\' );
		$this->file = $this->dir . '/waf-events.log';
	}

	/**
	 * Append one event as a JSON line. Repeats of a noisy event from one IP are throttled
	 * ({@see EventThrottle}), and nothing is appended once the file has reached {@see MAX_BYTES}.
	 *
	 * @param string               $type    Event type.
	 * @param RequestContext       $req     Request context.
	 * @param array<string, mixed> $context Extra structured context.
	 */
	public function record( string $type, RequestContext $req, array $context = array() ): void {
		$lines = array();

		$verdict = ( new EventThrottle( $this->dir ) )->check( $type, (string) $req->ip, $context );
		foreach ( $verdict['summaries'] as $summary ) {
			$lines[] = self::summary_line( $summary );
		}
		if ( $verdict['allow'] ) {
			// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- runs before WordPress loads; wp_json_encode() is unavailable there.
			$lines[] = json_encode(
				array(
					'ts'      => gmdate( 'Y-m-d H:i:s' ),
					'type'    => $type,
					'ip'      => $req->ip,
					'method'  => $req->method,
					'uri'     => substr( $req->uri, 0, 512 ),
					'ua'      => substr( $req->user_agent, 0, 256 ),
					'context' => $context,
				)
			);
		}
		$lines = array_filter( $lines );
		if ( ! $lines ) {
			return;
		}

		// Volume signals stop at MAX_BYTES; real blocks and every other type keep their own
		// headroom up to HARD_MAX_BYTES, so a backlog of floods cannot crowd out new blocks.
		$cap = '' === EventThrottle::key( $type, $context ) ? self::HARD_MAX_BYTES : self::MAX_BYTES;
		clearstatcache( true, $this->file );
		if ( is_file( $this->file ) && (int) @filesize( $this->file ) >= $cap ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors
			$this->count_dropped( count( $lines ) );
			return;
		}

		@file_put_contents( // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
			$this->file,
			implode( "\n", $lines ) . "\n",
			FILE_APPEND | LOCK_EX
		);
	}

	/**
	 * Read and remove up to $max pending events (used by the WP-side reconciler). Anything past
	 * $max stays in the file, in order, for the next run.
	 *
	 * @param int $max Most events to return; 0 = all.
	 * @return array<int, array<string, mixed>>
	 */
	public function drain( int $max = 0 ): array {
		if ( ! is_file( $this->file ) ) {
			return array();
		}
		$fh = @fopen( $this->file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return array();
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$raw   = (string) stream_get_contents( $fh );
		$lines = array_values( array_filter( array_map( 'trim', explode( "\n", $raw ) ), 'strlen' ) );
		$take  = $max > 0 ? array_slice( $lines, 0, $max ) : $lines;
		$rest  = $max > 0 ? array_slice( $lines, $max ) : array();
		ftruncate( $fh, 0 );
		if ( $rest ) {
			rewind( $fh );
			// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
			fwrite( $fh, implode( "\n", $rest ) . "\n" );
		}
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
		fclose( $fh );

		$events = array();
		foreach ( $take as $line ) {
			$decoded = json_decode( $line, true );
			if ( is_array( $decoded ) ) {
				$events[] = $decoded;
			}
		}
		return $events;
	}

	/**
	 * Size in bytes of the events still waiting for import (0 when the file is empty or missing).
	 */
	public function pending_bytes(): int {
		clearstatcache( true, $this->file );
		return is_file( $this->file ) ? (int) @filesize( $this->file ) : 0; // phpcs:ignore WordPress.PHP.NoSilencedErrors
	}

	/**
	 * Return and reset the number of events dropped because the file was full.
	 */
	public function take_dropped(): int {
		return $this->dropped_counter( 0, true );
	}

	/**
	 * Add to the dropped-events counter.
	 *
	 * @param int $n Events dropped.
	 */
	private function count_dropped( int $n ): void {
		$this->dropped_counter( $n, false );
	}

	/**
	 * Locked read-modify-write of the dropped-events counter file.
	 *
	 * @param int  $add   Amount to add.
	 * @param bool $reset Reset to zero after reading.
	 * @return int The value before any reset.
	 */
	private function dropped_counter( int $add, bool $reset ): int {
		$file = $this->dir . '/waf-events.dropped';
		if ( $reset && ! is_file( $file ) ) {
			return 0;
		}
		$fh = @fopen( $file, 'c+' ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors
		if ( ! $fh ) {
			return 0;
		}
		@flock( $fh, LOCK_EX ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		$value = (int) trim( (string) stream_get_contents( $fh ) ) + $add;
		ftruncate( $fh, 0 );
		rewind( $fh );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
		fwrite( $fh, (string) ( $reset ? 0 : $value ) );
		@flock( $fh, LOCK_UN ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- this WAF kernel class is shared with the pre-WordPress prepend bootstrapper; WP_Filesystem is unavailable there.
		fclose( $fh );
		return $value;
	}

	/**
	 * A throttle summary as a pending-file line.
	 *
	 * @param array<string, mixed> $summary From {@see EventThrottle}.
	 */
	private static function summary_line( array $summary ): string {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode -- runs before WordPress loads; wp_json_encode() is unavailable there.
		return (string) json_encode(
			array(
				'ts'      => (string) $summary['ts'],
				'type'    => (string) $summary['type'],
				'ip'      => (string) $summary['ip'],
				'method'  => '',
				'uri'     => '',
				'ua'      => '',
				'context' => (array) $summary['context'],
			)
		);
	}
}
