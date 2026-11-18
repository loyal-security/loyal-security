<?php
/**
 * Runtime directory / enumeration protection.
 *
 * @package LoyalSecurity
 */

namespace LoyalSecurity\Modules\Hardening;

defined( 'ABSPATH' ) || exit;

use LoyalSecurity\Modules\Audit\EventCatalog;
use LoyalSecurity\Modules\Audit\Logger;

/**
 * Blocks user/author enumeration via `?author=N` and the REST/oEmbed author probes.
 * Directory browsing itself is disabled at the server level by {@see ServerRules}.
 */
class DirectoryGuard {

	/** Author-archive modes. 'allow' leaves WordPress's own behaviour alone. */
	public const ARCHIVE_MODES = array( 'allow', 'home', 'page', '404' );

	/**
	 * Blocks rendered by the block editor whose entire purpose is to print the author.
	 * Dropping them is the only theme-independent way to remove a byline from a block theme,
	 * where there is no `the_author` call to filter.
	 */
	private const AUTHOR_BLOCKS = array( 'core/post-author', 'core/post-author-name', 'core/post-author-biography' );

	private ?Logger $logger;
	private bool $block_enum;
	private string $archive_mode;
	private string $archive_target;
	private bool $hide_names;

	/**
	 * @param ?Logger $logger         Audit logger, or null.
	 * @param bool    $block_enum     Block `?author=N` and hide empty author archives.
	 * @param string  $archive_mode   One of self::ARCHIVE_MODES.
	 * @param string  $archive_target Destination when the mode is 'page': a page ID, a slug, or
	 *                                a site-relative path.
	 * @param bool    $hide_names     Replace author names in bylines, feeds and author blocks
	 *                                with the site name.
	 */
	public function __construct( ?Logger $logger = null, bool $block_enum = true, string $archive_mode = 'allow', string $archive_target = '', bool $hide_names = false ) {
		$this->logger         = $logger;
		$this->block_enum     = $block_enum;
		$this->archive_mode   = in_array( $archive_mode, self::ARCHIVE_MODES, true ) ? $archive_mode : 'allow';
		$this->archive_target = $archive_target;
		$this->hide_names     = $hide_names;
	}

	public function register(): void {
		if ( $this->block_enum ) {
			add_action( 'template_redirect', array( $this, 'block_author_enum' ) );
			add_action( 'init', array( $this, 'block_author_query' ) );
		}
		if ( 'allow' !== $this->archive_mode ) {
			// Priority 5, ahead of block_author_enum()'s 10: when archives are switched off
			// entirely there is nothing for the empty-archive 404 to decide.
			add_action( 'template_redirect', array( $this, 'guard_author_archives' ), 5 );
			// An author archive that no longer resolves must not stay in the sitemap WordPress
			// hands to search engines — that is also the one place the login name was still
			// published after ?author=N was blocked.
			add_filter( 'wp_sitemaps_add_provider', array( $this, 'drop_users_sitemap' ), 10, 2 );
		}
		if ( $this->hide_names ) {
			// Classic themes and the feeds both end up in get_the_author(), so one filter covers
			// "Posted on <date> by <name>" and <dc:creator> alike.
			foreach ( array( 'the_author', 'get_the_author_display_name', 'the_modified_author' ) as $hook ) {
				add_filter( $hook, array( $this, 'mask_author_name' ) );
			}
			add_filter( 'author_link', array( $this, 'mask_author_link' ) );
			// Block themes render the byline through blocks, with no author function to filter.
			add_filter( 'render_block', array( $this, 'drop_author_blocks' ), 10, 2 );
		}
	}

	/**
	 * Replace an author's name with the site name.
	 *
	 * Not an empty string: a theme that prints "by %s" would be left with a dangling "by", and
	 * feed readers treat an empty creator as malformed. Never applied in wp-admin, where the
	 * owner needs to see who actually wrote a post.
	 *
	 * @param mixed $name The display name WordPress was about to print.
	 * @return mixed The site name, or the original value in wp-admin.
	 */
	public function mask_author_name( $name ) {
		if ( is_admin() ) {
			return $name;
		}
		$site = get_bloginfo( 'name' );
		return '' !== $site ? $site : $name;
	}

	/**
	 * Point an author link at wherever author archives now go, so a theme that links the byline
	 * does not keep publishing the login name in an href.
	 *
	 * @param mixed $link The author archive URL.
	 * @return mixed
	 */
	public function mask_author_link( $link ) {
		if ( is_admin() ) {
			return $link;
		}
		return 'allow' === $this->archive_mode ? home_url( '/' ) : $this->archive_destination();
	}

	/**
	 * Remove the block editor's author blocks from the rendered page.
	 *
	 * @param mixed $content The block's rendered HTML.
	 * @param mixed $block   The parsed block, with its `blockName`.
	 * @return mixed Empty string for an author block, otherwise the content unchanged.
	 */
	public function drop_author_blocks( $content, $block ) {
		if ( is_admin() ) {
			return $content;
		}
		$name = is_array( $block ) ? (string) ( $block['blockName'] ?? '' ) : '';
		return in_array( $name, self::AUTHOR_BLOCKS, true ) ? '' : $content;
	}

	/**
	 * Take `/author/<name>/` (and its feed) out of service.
	 *
	 * Applies to every visitor, administrators included, so that what the owner sees while
	 * checking the setting is exactly what a visitor gets. The redirect is a 302: a 301 would be
	 * cached by browsers for a long time and the owner could not take it back by switching the
	 * setting off again.
	 */
	public function guard_author_archives(): void {
		// register() only hooks this when the mode is not 'allow', but the check is repeated
		// here so the method is inert on its own terms however it ends up being called.
		if ( 'allow' === $this->archive_mode || ! $this->is_author_request() ) {
			return;
		}

		$this->log_probe( (string) get_query_var( 'author_name' ) ?: (string) get_query_var( 'author' ) );

		if ( '404' === $this->archive_mode ) {
			global $wp_query;
			$wp_query->set_404();
			status_header( 404 );
			nocache_headers();
			return;
		}

		nocache_headers();
		wp_safe_redirect( $this->archive_destination(), 302 );
		exit;
	}

	/**
	 * Whether this request was aimed at the author surface, whether or not the author exists.
	 *
	 * Matching only `is_author()` leaks the very thing the setting exists to hide: WordPress
	 * resolves `/author/johnadmin/` to a real archive (which we would redirect) but 404s
	 * `/author/johnadmin2/`, so the two different answers tell an attacker which login name is
	 * real. Treating a 404 that was aimed at the author surface the same way makes every name,
	 * real or invented, produce an identical response.
	 *
	 * The 404 branch is deliberately narrow: without `is_404()` this would hijack a genuine page
	 * or post that happens to live under the author base.
	 */
	private function is_author_request(): bool {
		if ( is_author() ) {
			return true;
		}
		if ( ! is_404() ) {
			return false;
		}
		// A 404 whose query was still parsed as an author lookup.
		if ( '' !== (string) get_query_var( 'author_name' ) || '' !== (string) get_query_var( 'author' ) ) {
			return true;
		}
		// WordPress clears the query vars for some 404s, so fall back to the path itself.
		// The path as sent (a cleaned copy would delete the characters an attacker adds), and as
		// WordPress decodes it for rewrite matching.
		$raw = \LoyalSecurity\Support\RequestVars::raw_path();
		if ( '' === $raw ) {
			return false;
		}
		$pattern = '#/' . preg_quote( $this->author_base(), '#' ) . '/#i';
		return 1 === preg_match( $pattern, trailingslashit( $raw ) ) || 1 === preg_match( $pattern, trailingslashit( rawurldecode( $raw ) ) );
	}

	/**
	 * Resolve where an author archive should go. Falls back to the home page whenever the
	 * configured target cannot be resolved, so a deleted or unpublished page can never turn the
	 * setting into a broken link — and `wp_validate_redirect()` has the last word, so a target
	 * someone manages to point off-site cannot make this an open redirect.
	 */
	private function archive_destination(): string {
		$home   = home_url( '/' );
		$target = trim( $this->archive_target );

		if ( 'page' !== $this->archive_mode || '' === $target ) {
			return $home;
		}

		$url = '';
		if ( preg_match( '/^\d+$/', $target ) ) {
			$permalink = get_permalink( (int) $target );
			$url       = is_string( $permalink ) ? $permalink : '';
		} elseif ( 0 === strpos( $target, '//' ) ) {
			// Protocol-relative ("//evil.example/x"). Prefixing home_url() would turn it into a
			// nonsense path on this site rather than an off-site redirect, so it is not a hole,
			// but it is never what the owner meant either: fall through to the home page.
			$url = '';
		} elseif ( '/' === $target[0] ) {
			$url = home_url( $target );
		} else {
			$page = get_page_by_path( $target );
			if ( $page instanceof \WP_Post ) {
				$permalink = get_permalink( $page );
				$url       = is_string( $permalink ) ? $permalink : '';
			}
		}

		if ( '' === $url ) {
			return $home;
		}

		// Never redirect back to an author archive: that would loop until the browser gives up.
		if ( false !== strpos( $url, '/' . $this->author_base() . '/' ) ) {
			return $home;
		}

		return wp_validate_redirect( $url, $home );
	}

	/**
	 * The author permalink base ("author" unless the site has changed it).
	 */
	private function author_base(): string {
		global $wp_rewrite;
		$base = isset( $wp_rewrite->author_base ) ? (string) $wp_rewrite->author_base : 'author';
		return '' !== $base ? $base : 'author';
	}

	/**
	 * Drop the users sitemap while author archives are out of service.
	 *
	 * @param mixed  $provider The provider instance WordPress is about to register.
	 * @param string $name     Provider name ('posts', 'taxonomies', 'users').
	 * @return mixed False to skip this provider, otherwise the provider unchanged.
	 */
	public function drop_users_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Block `/?author=N` numeric enumeration for non-privileged requests.
	 * Returns 403 (not a redirect) so the username is never leaked via the Location header.
	 */
	public function block_author_query(): void {
		// Not wp-admin, and not REST: there `author` is a post filter (the block editor's Query
		// Loop and Latest Posts blocks send it), and the users endpoint has its own guard.
		if ( is_admin() || $this->is_rest_request() || current_user_can( 'edit_posts' ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification
		$author = isset( $_REQUEST['author'] ) ? sanitize_text_field( wp_unslash( (string) $_REQUEST['author'] ) ) : '';
		if ( '' !== $author && preg_match( '/^\d+$/', $author ) && ! current_user_can( 'list_users' ) ) {
			$this->log_probe( $author );
			status_header( 403 );
			nocache_headers();
			exit;
		}
	}

	/**
	 * Hide the archive of an account that has published nothing. Author pages of people who
	 * publish are public on purpose (bylines link to them, and they matter for SEO), so they
	 * stay; an empty archive only confirms that a login name exists, so it answers 404 like a
	 * name that does not.
	 */
	public function block_author_enum(): void {
		if ( ! is_author() || is_user_logged_in() ) {
			return;
		}
		$author = get_queried_object();
		if ( $author instanceof \WP_User && count_user_posts( $author->ID, get_post_types( array( 'public' => true ) ), true ) > 0 ) {
			return;
		}
		global $wp_query;
		$this->log_probe( (string) get_query_var( 'author_name' ) ?: (string) get_query_var( 'author' ) );
		$wp_query->set_404();
		status_header( 404 );
		nocache_headers();
	}

	/**
	 * Whether this is a REST API request. Runs on `init`, before WordPress defines REST_REQUEST,
	 * so it makes the two tests core's rest_api_loaded() makes: a non-empty string `rest_route`
	 * query parameter, or a path under the REST prefix (also as `/index.php/wp-json/`, and with
	 * the prefix percent-encoded, which WordPress urldecodes before routing).
	 *
	 * A substring test on the raw query string (`rest_route=` anywhere in it) let `/?author=1&x=rest_route=`
	 * pass as REST, and the author redirect then leaked the login name this guard exists to hide.
	 */
	private function is_rest_request(): bool {
		// Both readings are the ones WordPress acts on: `rest_route` from $_GET (not from a cleaned
		// copy of the URI: esc_url_raw() removes %0a and `{`, so `?rest_route%0a=x` read as REST here
		// while WordPress saw another parameter and served the page), the path from the raw URI.
		if ( '' !== \LoyalSecurity\Support\RequestVars::rest_route() ) {
			return true;
		}
		$uri    = \LoyalSecurity\Support\RequestVars::raw_uri();
		$prefix = (string) wp_parse_url( get_rest_url(), PHP_URL_PATH );
		if ( '' === $prefix ) {
			return false;
		}
		$prefix   = trailingslashit( $prefix );
		$prefixes = array( $prefix );
		$slug     = '/' . trim( rest_get_url_prefix(), '/' ) . '/';
		if ( strlen( $prefix ) >= strlen( $slug ) && substr( $prefix, -strlen( $slug ) ) === $slug ) {
			$prefixes[] = substr( $prefix, 0, -strlen( $slug ) ) . '/index.php' . $slug; // The no-rewrite spelling.
		}
		// WordPress trims the leading slashes of the path, so `//wp-json/...` is REST too.
		$path = '/' . ltrim( substr( $uri, 0, strcspn( $uri, '?#' ) ), '/' );
		foreach ( array( $path, '/' . ltrim( rawurldecode( $path ), '/' ) ) as $candidate ) {
			$candidate = trailingslashit( $candidate );
			foreach ( $prefixes as $p ) {
				if ( 0 === strpos( $candidate, $p ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Record the probe so it shows up in the Audit Log with an actionable IP — previously this
	 * guard blocked silently, leaving no trail to ban the source from.
	 */
	private function log_probe( string $probed ): void {
		if ( null === $this->logger ) {
			return;
		}
		$this->logger->log(
			EventCatalog::AUTHOR_ENUM_BLOCKED,
			array( 'probed' => $probed, 'ip' => \LoyalSecurity\Modules\Firewall\IpResolver::request_ip() ) // phpcs:ignore WordPress.Security.NonceVerification
		);
	}
}
