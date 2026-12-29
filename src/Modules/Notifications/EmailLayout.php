<?php
/**
 * The one HTML layout of the plugin's emails.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Notifications;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Support\Brand;

/**
 * The frame (brand, title, footer) the alert emails use, and a small set of blocks for other messages, also those of
 * add-ons. {@see self::render()} and {@see self::send()} take plain values and escape all of them.
 */
class EmailLayout {

	/** Accent colour per level. */
	private const ACCENTS = array(
		'critical' => '#c0392b',
		'warning'  => '#e67e22',
		'info'     => '#2980b9',
	);

	/** File extensions that are not mistaken for the end of a domain name. */
	private const FILE_ENDINGS = 'php|phtml|phar|js|mjs|css|html|htm|json|xml|txt|log|md|ini|yml|yaml|sql|bak|old|png|jpg|jpeg|gif|svg|ico|webp|pdf|htaccess';

	/** Set while one of the plugin's own emails is being handed to wp_mail(). */
	private static bool $own = false;

	/**
	 * Hand one of the plugin's own emails to wp_mail(), marked, so that the watch on the site's mail leaves it alone: an
	 * alert about outgoing mail that was watched itself would feed on itself.
	 *
	 * @param string          $to      Recipient.
	 * @param string          $subject Subject.
	 * @param string          $body    Message.
	 * @param string|string[] $headers Headers.
	 */
	public static function send_own( string $to, string $subject, string $body, $headers = array() ): bool {
		self::$own = true;
		try {
			return (bool) wp_mail( $to, $subject, $body, $headers );
		} finally {
			self::$own = false;
		}
	}

	/** Whether the message wp_mail() is filtering is one of the plugin's own. Answered once for each. */
	public static function take_own(): bool {
		$own       = self::$own;
		self::$own = false;
		return $own;
	}

	/**
	 * Send a message in this layout, with its plain text as the alternative part. Should the layout fail, the plain text
	 * is sent on its own, so a code or a link is never lost to it.
	 *
	 * @param string               $to      Recipient.
	 * @param string               $subject Subject.
	 * @param array<string, mixed> $message See render().
	 * @param string               $plain   The same message as plain text.
	 */
	public static function send( string $to, string $subject, array $message, string $plain ): bool {
		try {
			$html = self::render( $message );
		} catch ( \Throwable $e ) {
			\LoyalSecurity\Support\Debug::log( 'email layout not used: ' . $e->getMessage() );
			return self::send_own( $to, $subject, $plain );
		}
		$alt = static function ( $phpmailer ) use ( $plain, &$alt ) {
			$phpmailer->AltBody = $plain; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer property.
			// This message only: another one sent while it goes out (from a mail hook) must not carry this text.
			remove_action( 'phpmailer_init', $alt );
		};
		add_action( 'phpmailer_init', $alt );
		try {
			return self::send_own( $to, $subject, $html, array( 'Content-Type: text/html; charset=UTF-8' ) );
		} finally {
			remove_action( 'phpmailer_init', $alt );
		}
	}

	/**
	 * Send a ready HTML email with a plain-text part made from it.
	 *
	 * @param string $to      Recipient.
	 * @param string $subject Subject.
	 * @param string $html    The message.
	 */
	public static function send_html( string $to, string $subject, string $html ): bool {
		$plain = self::plain_of( $html );
		$alt   = static function ( $phpmailer ) use ( $plain, &$alt ) {
			$phpmailer->AltBody = $plain; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer property.
			remove_action( 'phpmailer_init', $alt );
		};
		add_action( 'phpmailer_init', $alt );
		try {
			return self::send_own( $to, $subject, $html, array( 'Content-Type: text/html; charset=UTF-8' ) );
		} finally {
			remove_action( 'phpmailer_init', $alt );
		}
	}

	/** The readable text of one of this class's messages: headings, rows as "label: value", links with their address. */
	public static function plain_of( string $html ): string {
		$text = str_replace( array( "\r", "\n" ), ' ', $html );
		$text = (string) preg_replace_callback(
			'#<a\s[^>]*href="([^"]*)"[^>]*>(.*?)</a>#i',
			static function ( array $m ): string {
				$label = wp_strip_all_tags( $m[2] );
				return $label === $m[1] ? $label : $label . ' (' . $m[1] . ')';
			},
			$text
		);
		$text = (string) preg_replace( '#<h[12][^>]*>#i', "\n\n", $text );
		$text = (string) preg_replace( '#</td>\s*<td[^>]*>#i', ': ', $text );
		$text = (string) preg_replace( '#<li[^>]*>#i', "\n- ", $text );
		$text = (string) preg_replace( '#</(h1|h2|p|div|tr|table|ol|pre)>|<br\s*/?>#i', "\n", $text );
		$text = html_entity_decode( wp_strip_all_tags( $text ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		$text = (string) preg_replace( "/[ \t]+/", ' ', $text );
		$text = (string) preg_replace( "/ ?\n ?/", "\n", $text );
		return trim( (string) preg_replace( "/\n{3,}/", "\n\n", $text ) ) . "\n";
	}

	/**
	 * A whole HTML email.
	 *
	 * @param array<string, mixed> $message `title`; optional `icon`, `level` (critical|warning|info), `blocks`,
	 *                                      `button` and `footer_link` (each `label`, `url`). A block is one of:
	 *                                      `heading`, `text` (plain text; blank lines part paragraphs, lines indented by
	 *                                      four spaces are shown as code), `code` (a one-time code), `pre` (a snippet to
	 *                                      copy), `steps` (list of strings) or `table` (rows of `label`, `value` and
	 *                                      optionally `path` => true for a file path).
	 */
	public static function render( array $message ): string {
		$accent = self::ACCENTS[ $message['level'] ?? 'info' ] ?? self::ACCENTS['info'];
		$html   = '';
		foreach ( (array) ( $message['blocks'] ?? array() ) as $block ) {
			if ( isset( $block['heading'] ) ) {
				$html .= '<h2 style="font-size:15px;margin:0 0 6px;color:#333;">' . esc_html( (string) $block['heading'] ) . '</h2>';
			} elseif ( isset( $block['text'] ) ) {
				$html .= self::text( wp_check_invalid_utf8( (string) $block['text'], true ), $accent );
			} elseif ( isset( $block['code'] ) ) {
				$html .= '<div style="margin:0 0 18px;padding:14px;text-align:center;background:#f2f4f6;border-radius:6px;font-family:Consolas,Menlo,monospace;font-size:30px;font-weight:bold;letter-spacing:6px;">' . esc_html( (string) $block['code'] ) . '</div>';
			} elseif ( isset( $block['pre'] ) ) {
				$html .= self::pre( (string) $block['pre'] );
			} elseif ( isset( $block['steps'] ) ) {
				$items = '';
				foreach ( (array) $block['steps'] as $step ) {
					$items .= '<li style="margin:4px 0;">' . esc_html( (string) $step ) . '</li>';
				}
				$html .= '<ol style="margin:0 0 18px;padding-left:20px;line-height:1.5;color:#444;">' . $items . '</ol>';
			} elseif ( isset( $block['table'] ) ) {
				$html .= self::table( (array) $block['table'] );
			}
		}

		if ( ! empty( $message['button']['url'] ) ) {
			$html .= '<div style="margin:22px 0 6px;"><a href="' . esc_url( (string) $message['button']['url'] ) . '" style="background:' . $accent . ';color:#fff;padding:10px 18px;text-decoration:none;border-radius:5px;font-size:14px;display:inline-block;">' . esc_html( (string) $message['button']['label'] ) . '</a></div>';
		}

		$footer = empty( $message['footer_link']['url'] ) ? ''
			: ' <a href="' . esc_url( (string) $message['footer_link']['url'] ) . '" style="color:#999;">' . esc_html( (string) $message['footer_link']['label'] ) . '</a>';
		$title  = trim( (string) ( $message['icon'] ?? '' ) . ' ' . (string) ( $message['title'] ?? '' ) );

		return self::frame( $accent, esc_html( $title ), '', $html, $footer );
	}

	/**
	 * The frame around a message. Every argument except the accent colour is ready-made, escaped HTML.
	 *
	 * @param string $accent      Colour.
	 * @param string $title_html  Heading.
	 * @param string $badge_html  Shown under the heading.
	 * @param string $body_html   The message.
	 * @param string $footer_html Added after "Sent by ... for ...".
	 */
	public static function frame( string $accent, string $title_html, string $badge_html, string $body_html, string $footer_html = '' ): string {
		$blog     = esc_html( (string) get_option( 'blogname' ) );
		$blog_url = esc_url( (string) home_url() );

		return '<html><body style="margin:0;background:#f2f4f6;padding:24px 0;">'
			. '<div style="font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#222;max-width:620px;margin:auto;background:#fff;border-radius:8px;overflow:hidden;border:1px solid #e2e6ea;">'

			/* Header */
			. '<div style="border-left:6px solid ' . $accent . ';padding:18px 22px;background:#fafbfc;">'
			. '<div style="font-size:13px;color:#888;letter-spacing:.5px;text-transform:uppercase;">' . esc_html( Brand::name() ) . ' · ' . $blog . '</div>'
			. '<h1 style="margin:6px 0 8px;font-size:20px;line-height:1.3;">' . $title_html . '</h1>'
			. $badge_html
			. '</div>'

			. '<div style="padding:22px;">' . $body_html . '</div>'

			/* Footer */
			. '<div style="padding:14px 22px;background:#fafbfc;border-top:1px solid #eee;font-size:11px;color:#999;">'
			. sprintf(
				/* translators: 1: plugin name, 2: link to the site. */
				esc_html__( 'Sent by %1$s for %2$s.', 'loyal-security' ),
				esc_html( Brand::name() ),
				'<a href="' . $blog_url . '" style="color:#999;">' . $blog . '</a>'
			)
			. $footer_html
			. '</div>'

			. '</div></body></html>';
	}

	private static function pre( string $text ): string {
		return '<pre style="margin:0 0 18px;padding:12px;background:#f2f4f6;border-radius:6px;font-family:Consolas,Menlo,monospace;font-size:12px;white-space:pre-wrap;word-break:break-all;">' . esc_html( $text ) . '</pre>';
	}

	/** Plain text as paragraphs, with its web addresses as links. */
	private static function text( string $text, string $accent ): string {
		$html = '';
		foreach ( (array) preg_split( "/\n[ \t]*\n/", trim( str_replace( "\r\n", "\n", $text ), "\n" ) ) as $chunk ) {
			if ( preg_match( '/\A( {4}[^\n]*(\n|\z))+\z/', (string) $chunk ) ) {
				$html .= self::pre( (string) preg_replace( '/^ {4}/m', '', (string) $chunk ) );
				continue;
			}
			$linked = preg_replace_callback(
				'#https?://(?:&amp;|[^\s<>&"\'])+(?<![.,;:!?)])#',
				static function ( array $m ) use ( $accent ): string {
					return '<a href="' . esc_url( str_replace( '&amp;', '&', $m[0] ) ) . '" style="color:' . $accent . ';">' . $m[0] . '</a>';
				},
				esc_html( (string) $chunk )
			);
			$html  .= '<p style="margin:0 0 14px;line-height:1.5;color:#444;">' . nl2br( (string) $linked ) . '</p>';
		}
		return $html;
	}

	/**
	 * @param array<int, array<string, mixed>> $rows Rows of label and value.
	 */
	private static function table( array $rows ): string {
		$html = '';
		foreach ( array_values( $rows ) as $i => $row ) {
			$value = esc_html( wp_check_invalid_utf8( (string) $row['value'], true ) );
			if ( ! empty( $row['path'] ) ) {
				$value = self::unlinkable( $value );
			}
			$html .= '<tr' . ( 0 === $i % 2 ? ' style="background:#f7f9fa;"' : '' ) . '>'
				. '<td style="padding:7px 10px;font-weight:600;color:#555;width:150px;vertical-align:top;border-bottom:1px solid #eee;">' . esc_html( (string) $row['label'] ) . '</td>'
				. '<td style="padding:7px 10px;color:#333;border-bottom:1px solid #eee;word-break:break-word;">' . $value . '</td>'
				. '</tr>';
		}
		return '<table style="border-collapse:collapse;width:100%;font-size:13px;border:1px solid #eee;margin:0 0 6px;">' . $html . '</table>';
	}

	/**
	 * Keep mail programs from making a link of a domain name inside a file path: its dots are wrapped, which leaves the
	 * text the same when read or copied. File names such as `index.php` are left alone.
	 *
	 * @param string $escaped Escaped text.
	 */
	private static function unlinkable( string $escaped ): string {
		return (string) preg_replace_callback(
			'/(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9_-]+\.)+(?!(?:' . self::FILE_ENDINGS . ')(?![A-Za-z0-9_-]))[A-Za-z]{2,}(?![A-Za-z0-9_-])/i',
			static function ( array $m ): string {
				return str_replace( '.', '<span>.</span>', $m[0] );
			},
			$escaped
		);
	}
}
