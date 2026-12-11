<?php
/**
 * Plugin Name: WP Audit Vulnerable Fixture
 * Description: Intentionally insecure fixture plugin for static analysis testing only. Never execute.
 * Version: 0.1.0
 *
 * @package WPAudit\Fixtures
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * 1. Missing nonce verification + 2. Unescaped output.
 */
function wp_audit_vuln_save_note() {
	if ( isset( $_POST['wp_audit_note'] ) ) {
		$note = $_POST['wp_audit_note'];
		echo '<div class="notice"><p>Saved: ' . $note . '</p></div>';
	}
}
add_action( 'admin_init', 'wp_audit_vuln_save_note' );

/**
 * 3. Unprepared $wpdb SQL query.
 */
function wp_audit_vuln_get_note() {
	global $wpdb;

	if ( isset( $_GET['note_id'] ) ) {
		$note_id = $_GET['note_id'];
		return $wpdb->get_row( "SELECT * FROM {$wpdb->prefix}audit_notes WHERE id = " . $note_id );
	}

	return null;
}

/**
 * 4. Unauthenticated AJAX handler (wp_ajax_nopriv) without capability check.
 */
function wp_audit_vuln_ajax_export() {
	global $wpdb;

	$rows = $wpdb->get_results( "SELECT id, title FROM {$wpdb->prefix}posts LIMIT 10" );
	wp_send_json_success( $rows );
}
add_action( 'wp_ajax_nopriv_wp_audit_export', 'wp_audit_vuln_ajax_export' );

/**
 * 5. REST API route with overly permissive permission_callback returning true.
 */
function wp_audit_vuln_rest_update( WP_REST_Request $request ) {
	update_option( 'wp_audit_mode', $request->get_param( 'mode' ) );
	return rest_ensure_response( array( 'updated' => true ) );
}

add_action(
	'rest_api_init',
	function () {
		register_rest_route(
			'wp-audit/v1',
			'/settings',
			array(
				'methods'             => 'POST',
				'callback'            => 'wp_audit_vuln_rest_update',
				'permission_callback' => '__return_true',
			)
		);
	}
);
