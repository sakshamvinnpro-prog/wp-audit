<?php
/**
 * Plugin Name: WP Audit Clean Fixture
 * Description: Baseline fixture plugin following WordPress security practices. Never execute.
 * Version: 0.1.0
 *
 * @package WPAudit\Fixtures
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Saves a note with capability, nonce, sanitization, and output escaping.
 */
function wp_audit_clean_save_note() {
	if ( ! current_user_can( 'manage_options' ) ) {
		return;
	}

	if ( ! isset( $_POST['wp_audit_nonce'] ) ) {
		return;
	}

	$nonce = sanitize_text_field( wp_unslash( $_POST['wp_audit_nonce'] ) );
	if ( ! wp_verify_nonce( $nonce, 'wp_audit_save_note' ) ) {
		return;
	}

	if ( isset( $_POST['wp_audit_note'] ) ) {
		$note = sanitize_text_field( wp_unslash( $_POST['wp_audit_note'] ) );
		update_option( 'wp_audit_note', $note );
		echo '<div class="notice"><p>' . esc_html( $note ) . '</p></div>';
	}
}
add_action( 'admin_init', 'wp_audit_clean_save_note' );

/**
 * Queries a note safely using $wpdb->prepare().
 *
 * @param int $note_id Note ID.
 * @return object|null
 */
function wp_audit_clean_get_note( $note_id ) {
	global $wpdb;

	$clean_id = absint( $note_id );
	if ( $clean_id <= 0 ) {
		return null;
	}

	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	return $wpdb->get_row(
		$wpdb->prepare(
			"SELECT id, title FROM {$wpdb->prefix}posts WHERE ID = %d",
			$clean_id
		)
	);
}

/**
 * Authenticated AJAX handler protected by nonce and capability check.
 */
function wp_audit_clean_ajax_export() {
	check_ajax_referer( 'wp_audit_export', 'nonce' );

	if ( ! current_user_can( 'manage_options' ) ) {
		wp_send_json_error( array( 'message' => 'Forbidden' ), 403 );
	}

	wp_send_json_success( array( 'exported' => true ) );
}
add_action( 'wp_ajax_wp_audit_export', 'wp_audit_clean_ajax_export' );

/**
 * Checks whether the current user can update plugin settings via REST.
 *
 * @return bool
 */
function wp_audit_clean_rest_permission() {
	return current_user_can( 'manage_options' );
}

/**
 * Updates plugin mode via REST after permission check and sanitization.
 *
 * @param WP_REST_Request $request Incoming REST request.
 * @return WP_REST_Response
 */
function wp_audit_clean_rest_update( WP_REST_Request $request ) {
	$mode = sanitize_key( (string) $request->get_param( 'mode' ) );
	update_option( 'wp_audit_mode', $mode );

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
				'callback'            => 'wp_audit_clean_rest_update',
				'permission_callback' => 'wp_audit_clean_rest_permission',
			)
		);
	}
);
