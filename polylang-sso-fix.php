<?php
/**
 * Plugin Name: Polylang Pro Single-Sign-On Fix
 * Description: Fixes cross-domain preview SSO and adds seamless frontend language-switch SSO for Polylang Pro language domains.
 * Version:     2.1.0
 * Author:      Milenco Mulder
 * Requires at least: 6.5
 * Requires PHP: 8.3
 * Tested up to: 6.9.4
 *
 * What this plugin does
 * ─────────────────────
 * Polylang Pro's built-in SSO only triggers on *language switches* via
 * JavaScript. This plugin adds reliable server-side SSO for two cases:
 *
 * 1. PREVIEW SSO
 *    When a user opens a preview URL on a secondary domain, there is no
 *    language switch, so Polylang's SSO never fires → 404.
 *    Fix: bounce through main domain to propagate auth.
 *    .com/preview → .nl/sso_bounce → .com/pll_xdata_set → .com/preview
 *
 * 2. LANGUAGE SWITCH SSO
 *    When a logged-in user clicks a language switcher link to another
 *    domain, Polylang's JS-based SSO can be unreliable (caching, CSP,
 *    cookie issues). This plugin modifies language switcher links for
 *    logged-in users to route through a server-side SSO bounce.
 *    Click on .com → .com/sso_bounce → .de/pll_xdata_set → .de/page
 *
 * Debug logging:
 *   define( 'PLL_SSO_FIX_DEBUG', true ) in wp-config.php to enable.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Class Polylang_SSO_Fix
 *
 * Adds cross-domain SSO support for Polylang Pro language domains.
 */
final class Polylang_SSO_Fix {

	/** @var string[]|null Cached list of Polylang language domain hosts. */
	private $language_hosts = null;

	/** @var self|null Singleton instance. */
	private static $instance = null;

	/**
	 * Boot the plugin (singleton).
	 */
	public static function init(): void {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
	}

	private function __construct() {
		// Allow cross-domain redirects in the SSO bounce chain.
		add_filter( 'allowed_redirect_hosts', [ $this, 'allow_polylang_redirect_hosts' ] );

		// Preview SSO: detect previews on secondary domains.
		add_action( 'template_redirect', [ $this, 'handle_cross_domain_preview' ], 0 );

		// SSO bounce endpoints (used by both preview and language switch).
		add_action( 'wp_ajax_polylang_sso_fix_bounce', [ $this, 'sso_bounce' ] );
		add_action( 'wp_ajax_nopriv_polylang_sso_fix_bounce', [ $this, 'sso_bounce_nopriv' ] );

		// Language switch SSO: modify language switcher links for logged-in users.
		add_filter( 'pll_the_language_link', [ $this, 'sso_language_link' ], 10, 3 );
	}

	// ╔════════════════════════════════════════════════════════════════════╗
	// ║  LANGUAGE SWITCH SSO                                              ║
	// ╚════════════════════════════════════════════════════════════════════╝

	/**
	 * Modify language switcher links for logged-in users to route through
	 * an SSO bounce on the current domain (where the user IS authenticated).
	 *
	 * This ensures the user is automatically logged in on the target domain
	 * without relying on Polylang's JavaScript-based SSO.
	 *
	 * @param string|null $url    The translation URL, null if none.
	 * @param string      $slug   The language code.
	 * @param string      $locale The language locale.
	 * @return string|null Modified URL with SSO bounce, or original.
	 */
	public function sso_language_link( ?string $url, string $slug, string $locale ): ?string {
		if ( ! is_user_logged_in() || empty( $url ) ) {
			return $url;
		}

		$target_host  = wp_parse_url( $url, PHP_URL_HOST );
		$current_host = $_SERVER['HTTP_HOST'] ?? '';

		// Only modify cross-domain links.
		if ( ! $target_host || $target_host === $current_host ) {
			return $url;
		}

		// Only add SSO for known Polylang language domains.
		if ( ! in_array( $target_host, $this->get_language_hosts(), true ) ) {
			return $url;
		}

		// Build bounce URL on the current domain (where user IS logged in).
		// Note: admin_url() may be forced to the main domain by Polylang,
		// so we extract just the path and combine with the current host.
		$ajax_path  = wp_parse_url( admin_url( 'admin-ajax.php' ), PHP_URL_PATH );
		$bounce_url = set_url_scheme( 'https://' . $current_host . $ajax_path );

		return add_query_arg( [
			'action'      => 'polylang_sso_fix_bounce',
			'redirect_to' => rawurlencode( $url ),
			'token'       => $this->create_bounce_token( $url ),
		], $bounce_url );
	}

	// ╔════════════════════════════════════════════════════════════════════╗
	// ║  CROSS-DOMAIN PREVIEW SSO BOUNCE                                  ║
	// ╚════════════════════════════════════════════════════════════════════╝

	/**
	 * Add Polylang language domain hosts to the redirect allow-list.
	 *
	 * @param string[] $hosts Existing allowed redirect hosts.
	 * @return string[] Modified list.
	 */
	public function allow_polylang_redirect_hosts( array $hosts ): array {
		return array_unique( array_merge( $hosts, $this->get_language_hosts() ) );
	}

	/**
	 * Detect preview requests on a secondary domain where the user is not
	 * logged in, and redirect through the main domain to propagate SSO.
	 *
	 * Flow: .com/preview → .nl/sso_bounce → .com/pll_xdata_set → .com/preview
	 */
	public function handle_cross_domain_preview(): void {
		// Only preview requests.
		if ( empty( $_GET['preview'] ) && empty( $_GET['preview_id'] ) ) {
			return;
		}

		// Already logged in → nothing to do.
		if ( is_user_logged_in() ) {
			return;
		}

		// Prevent infinite redirect if SSO was already attempted.
		if ( ! empty( $_GET['_pll_sso'] ) ) {
			return;
		}

		// Need at least two language domains for cross-domain SSO.
		$hosts = $this->get_language_hosts();
		if ( count( $hosts ) < 2 ) {
			return;
		}

		$current_host = $_SERVER['HTTP_HOST'] ?? '';

		// Determine the main (default language) domain from Polylang options.
		$main_domain = $this->get_main_domain();
		if ( ! $main_domain ) {
			return;
		}

		$main_host = wp_parse_url( $main_domain, PHP_URL_HOST );

		// Only bounce if we're NOT already on the main domain.
		if ( ! $main_host || $main_host === $current_host ) {
			return;
		}

		// Build bounce URL on the main domain.
		$bounce_url = trailingslashit( $main_domain ) . 'wp-admin/admin-ajax.php';

		// Build current URL and add safety flag to prevent loops.
		$current_url = set_url_scheme( 'http://' . $current_host . $_SERVER['REQUEST_URI'] );
		$current_url = add_query_arg( '_pll_sso', '1', $current_url );

		$bounce_url = add_query_arg( [
			'action'      => 'polylang_sso_fix_bounce',
			'redirect_to' => rawurlencode( $current_url ),
			'token'       => $this->create_bounce_token( $current_url ),
		], $bounce_url );

		$this->log( "Preview SSO bounce: {$current_host} → {$main_host}" );

		wp_safe_redirect( $bounce_url );
		exit;
	}

	// ╔════════════════════════════════════════════════════════════════════╗
	// ║  SSO BOUNCE HANDLERS                                              ║
	// ╚════════════════════════════════════════════════════════════════════╝

	/**
	 * SSO bounce handler (logged-in user).
	 *
	 * Creates a Polylang-compatible xdata session via PLL_Xdata_Session_Manager
	 * and redirects to pll_xdata_set on the target domain, which sets auth cookies.
	 */
	public function sso_bounce(): void {
		$redirect_to = isset( $_GET['redirect_to'] )
			? sanitize_url( rawurldecode( $_GET['redirect_to'] ) )
			: '';

		if ( ! $this->verify_bounce_token( $redirect_to ) ) {
			wp_die( 'Invalid or expired token.', 'SSO Error', [ 'response' => 403 ] );
		}

		if ( empty( $redirect_to ) ) {
			wp_die( 'Missing redirect URL.', 'SSO Error', [ 'response' => 400 ] );
		}

		// Validate the target host is a known Polylang language domain.
		$target_host = wp_parse_url( $redirect_to, PHP_URL_HOST );
		if ( ! $target_host || ! in_array( $target_host, $this->get_language_hosts(), true ) ) {
			wp_die( 'Invalid redirect target.', 'SSO Error', [ 'response' => 403 ] );
		}

		// Build session data matching Polylang's own format.
		// Note: user_id is NOT included — the session manager stores it
		// via user_meta ownership, and xdata_set derives it on retrieval.
		$data = apply_filters( 'pll_get_xdata', [] );
		$data['token']    = wp_get_session_token();
		$data['redirect'] = $redirect_to;
		$data['time']     = time();

		$key = wp_hash( wp_json_encode( $data ) );

		// Use Polylang's session manager for full compatibility.
		/** @var string $session_manager_class */
		$session_manager_class = apply_filters( 'pll_xdata_session_manager', 'PLL_Xdata_Session_Manager' );

		if ( class_exists( $session_manager_class ) ) {
			$session_manager = new $session_manager_class();
			$session_manager->set( $key, $data );
		} else {
			// Fallback if Polylang's session manager class is not available.
			update_option( 'pll_xdata_' . $key, $data, false );
		}

		// Build the target domain's pll_xdata_set URL.
		$ajax_path  = wp_parse_url( admin_url( 'admin-ajax.php' ), PHP_URL_PATH );
		$target_url = 'https://' . $target_host . $ajax_path;
		$target_url = add_query_arg( [
			'action' => 'pll_xdata_set',
			'key'    => $key,
		], $target_url );

		$this->log( "SSO bounce: user " . get_current_user_id() . " → {$target_host}, key={$key}" );

		wp_safe_redirect( $target_url );
		exit;
	}

	/**
	 * SSO bounce handler for users not logged in.
	 *
	 * Redirects to the login page. After login, the redirect chain
	 * will bring the user back to the preview → bounce → SSO.
	 */
	public function sso_bounce_nopriv(): void {
		$redirect_to = isset( $_GET['redirect_to'] )
			? sanitize_url( rawurldecode( $_GET['redirect_to'] ) )
			: '';

		if ( ! $this->verify_bounce_token( $redirect_to ) ) {
			wp_die( 'Invalid or expired token.', 'SSO Error', [ 'response' => 403 ] );
		}

		// Strip the _pll_sso flag so the bounce can trigger again after login.
		$clean_redirect = remove_query_arg( '_pll_sso', $redirect_to ?: admin_url() );

		wp_safe_redirect( wp_login_url( $clean_redirect ) );
		exit;
	}

	// ╔════════════════════════════════════════════════════════════════════╗
	// ║  INTERNAL HELPERS                                                 ║
	// ╚════════════════════════════════════════════════════════════════════╝

	/**
	 * Get all Polylang language domain hosts (e.g. ['example.nl', 'example.com']).
	 *
	 * @return string[]
	 */
	private function get_language_hosts(): array {
		if ( null !== $this->language_hosts ) {
			return $this->language_hosts;
		}

		$domains = [];

		if ( function_exists( 'PLL' ) && PLL() && isset( PLL()->options['domains'] ) ) {
			$domains = PLL()->options['domains'];
		} else {
			$options = get_option( 'polylang' );
			if ( is_array( $options ) && ! empty( $options['domains'] ) ) {
				$domains = $options['domains'];
			}
		}

		$this->language_hosts = [];
		foreach ( $domains as $url ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			if ( $host ) {
				$this->language_hosts[] = $host;
			}
		}

		$this->language_hosts = array_unique( $this->language_hosts );

		return $this->language_hosts;
	}

	/**
	 * Get the URL of the main (default language) domain.
	 *
	 * @return string|null The main domain URL, or null.
	 */
	private function get_main_domain(): ?string {
		$default_lang = null;
		$domains      = [];

		if ( function_exists( 'PLL' ) && PLL() && isset( PLL()->options ) ) {
			$default_lang = PLL()->options['default_lang'] ?? null;
			$domains      = PLL()->options['domains'] ?? [];
		} else {
			$options = get_option( 'polylang' );
			if ( is_array( $options ) ) {
				$default_lang = $options['default_lang'] ?? null;
				$domains      = $options['domains'] ?? [];
			}
		}

		if ( $default_lang && ! empty( $domains[ $default_lang ] ) ) {
			return untrailingslashit( $domains[ $default_lang ] );
		}

		return null;
	}

	/**
	 * Get the time-dependent variable for nonce-style token creation.
	 *
	 * Uses a 12-hour half-life (24h total window), matching Polylang's
	 * own nonce mechanism. This gives tokens a generous validity window,
	 * avoiding issues with pages left open before clicking language links.
	 *
	 * @return float
	 */
	private function nonce_tick(): float {
		return ceil( time() / ( DAY_IN_SECONDS / 2 ) );
	}

	/**
	 * Create a nonce-style HMAC token for the SSO bounce URL.
	 *
	 * Uses wp_hash() which relies on WordPress salts from wp-config.php.
	 * Both domains share the same database and therefore the same salts,
	 * so the token can be created on .com and verified on .nl.
	 *
	 * @param string $url The redirect URL to sign.
	 * @return string The HMAC token (10 chars).
	 */
	private function create_bounce_token( string $url ): string {
		$i = $this->nonce_tick();
		return substr( wp_hash( 'polylang_sso_fix|' . $url . '|' . $i, 'nonce' ), -12, 10 );
	}

	/**
	 * Verify the HMAC token from a bounce request.
	 *
	 * Accepts the current and previous nonce time periods, giving a
	 * 12-24 hour validity window (same as WordPress nonces).
	 *
	 * @param string $redirect_to The redirect URL from the request.
	 * @return bool Whether the token is valid.
	 */
	private function verify_bounce_token( string $redirect_to ): bool {
		$token = $_GET['token'] ?? '';

		if ( empty( $token ) ) {
			return false;
		}

		$i = $this->nonce_tick();

		// Check current time period.
		$expected = substr( wp_hash( 'polylang_sso_fix|' . $redirect_to . '|' . $i, 'nonce' ), -12, 10 );
		if ( hash_equals( $expected, $token ) ) {
			return true;
		}

		// Check previous time period.
		$expected = substr( wp_hash( 'polylang_sso_fix|' . $redirect_to . '|' . ( $i - 1 ), 'nonce' ), -12, 10 );
		return hash_equals( $expected, $token );
	}

	/**
	 * Log a message when PLL_SSO_FIX_DEBUG is enabled.
	 *
	 * @param string $message Message to log.
	 */
	private function log( string $message ): void {
		if ( defined( 'PLL_SSO_FIX_DEBUG' ) && PLL_SSO_FIX_DEBUG ) {
			error_log( '[Polylang SSO Fix] ' . $message );
		}
	}
}

// Boot the plugin.
Polylang_SSO_Fix::init();
