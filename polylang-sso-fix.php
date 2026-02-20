<?php
/**
 * Plugin Name: Polylang Pro Single-Sign-On Fix
 * Description: Fixes cross-domain preview SSO for Polylang Pro language domains via an SSO bounce mechanism.
 * Version:     2.0.0
 * Author:      Milenco Mulder
 * Requires at least: 6.2
 * Requires PHP: 8.3
 * Tested up to: 6.9.1
 * 
 * What this plugin does
 * ─────────────────────
 * Polylang Pro's built-in SSO only triggers on *language switches*.
 * When a user is logged in on the main domain (.nl) and opens a
 * preview URL on a secondary domain (.com), there is no language
 * switch, so SSO never fires and the preview returns a 404.
 *
 * This plugin fixes that with an SSO bounce chain:
 *   .com/preview → .nl/admin-ajax.php?action=polylang_sso_fix_bounce
 *   → creates a Polylang xdata session
 *   → .com/admin-ajax.php?action=pll_xdata_set (logs the user in)
 *   → .com/preview (now authenticated)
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
 * Adds cross-domain preview SSO support for Polylang Pro language domains.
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
		// wp_safe_redirect() rejects hosts not in this list.
		add_filter( 'allowed_redirect_hosts', [ $this, 'allow_polylang_redirect_hosts' ] );

		// Detect preview requests on secondary domains and bounce
		// through the main domain to propagate authentication.
		add_action( 'template_redirect', [ $this, 'handle_cross_domain_preview' ], 0 );
		add_action( 'wp_ajax_polylang_sso_fix_bounce', [ $this, 'sso_bounce' ] );
		add_action( 'wp_ajax_nopriv_polylang_sso_fix_bounce', [ $this, 'sso_bounce_nopriv' ] );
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

		$ts = time();
		$bounce_url = add_query_arg( [
			'action'      => 'polylang_sso_fix_bounce',
			'redirect_to' => rawurlencode( $current_url ),
			'ts'          => $ts,
			'token'       => $this->create_bounce_token( $current_url, $ts ),
		], $bounce_url );

		$this->log( "Preview SSO bounce: {$current_host} → {$main_host}" );

		wp_safe_redirect( $bounce_url );
		exit;
	}

	/**
	 * SSO bounce handler (logged-in user on main domain).
	 *
	 * Creates a Polylang-compatible xdata session and redirects to the
	 * target domain's pll_xdata_set endpoint, which sets auth cookies.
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

		// Build session data compatible with Polylang's pll_xdata_set.
		$data = apply_filters( 'pll_get_xdata', [] );
		$data['user_id']  = get_current_user_id();
		$data['token']    = wp_get_session_token();
		$data['redirect'] = $redirect_to;
		$data['time']     = time();

		$key = wp_hash( wp_json_encode( $data ) );

		// Store in wp_options (NOT user_meta!) so pll_xdata_set can
		// retrieve it on the target domain where user is not yet logged in.
		update_option( 'pll_xdata_' . $key, $data, false );

		// Clean up stale sessions older than 5 minutes.
		$this->cleanup_stale_xdata();

		// Build the target domain's pll_xdata_set URL.
		$ajax_path  = wp_parse_url( admin_url( 'admin-ajax.php' ), PHP_URL_PATH );
		$target_url = 'https://' . $target_host . $ajax_path;
		$target_url = add_query_arg( [
			'action' => 'pll_xdata_set',
			'key'    => $key,
		], $target_url );

		$this->log( "SSO bounce: user {$data['user_id']} → {$target_host}, key={$key}" );

		wp_safe_redirect( $target_url );
		exit;
	}

	/**
	 * SSO bounce handler for users not logged in on the main domain.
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
	 * @return string|null The main domain URL (e.g. 'https://www.futureliferesearch.nl'), or null.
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
	 * Create an HMAC token for the SSO bounce URL.
	 *
	 * Uses wp_hash() which relies on WordPress salts from wp-config.php.
	 * Both domains share the same database and therefore the same salts,
	 * so the token can be created on .com and verified on .nl.
	 *
	 * @param string $url The redirect URL to sign.
	 * @param int    $ts  Timestamp for TTL verification.
	 * @return string The HMAC token.
	 */
	private function create_bounce_token( string $url, int $ts ): string {
		return wp_hash( 'polylang_sso_fix|' . $url . '|' . $ts );
	}

	/**
	 * Verify the HMAC token from a bounce request.
	 *
	 * Checks that the token matches the redirect URL and that the
	 * timestamp is no older than 5 minutes.
	 *
	 * @param string $redirect_to The redirect URL from the request.
	 * @return bool Whether the token is valid.
	 */
	private function verify_bounce_token( string $redirect_to ): bool {
		$token = $_GET['token'] ?? '';
		$ts    = (int) ( $_GET['ts'] ?? 0 );

		if ( ! $token || ! $ts ) {
			return false;
		}

		// Reject tokens older than 5 minutes.
		if ( abs( time() - $ts ) > 5 * MINUTE_IN_SECONDS ) {
			return false;
		}

		$expected = $this->create_bounce_token( $redirect_to, $ts );

		return hash_equals( $expected, $token );
	}

	/**
	 * Remove stale pll_xdata_ options older than 5 minutes.
	 *
	 * These are created during SSO bounces and should be consumed
	 * immediately by pll_xdata_set. If they linger, they're orphaned.
	 */
	private function cleanup_stale_xdata(): void {
		global $wpdb;

		$rows = $wpdb->get_results(
			"SELECT option_name, option_value FROM {$wpdb->options} WHERE option_name LIKE 'pll_xdata_%' LIMIT 50"
		);

		if ( ! $rows ) {
			return;
		}

		$ttl = 5 * MINUTE_IN_SECONDS;

		foreach ( $rows as $row ) {
			$data = maybe_unserialize( $row->option_value );
			if ( is_array( $data ) && isset( $data['time'] ) && ( time() - $data['time'] ) > $ttl ) {
				delete_option( $row->option_name );
			}
		}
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
