import { describe, it } from "vitest";

/**
 * Custom scanner rule roadmap.
 *
 * PHP_CodeSniffer / WPCS focuses on syntactic security sniffs (nonces, escaping,
 * sanitization, prepared SQL) and does not reliably flag architectural auth gaps
 * such as unauthenticated AJAX hooks or permissive REST permission callbacks.
 */
describe("custom scanner rules roadmap", () => {
  it.todo("flags wp_ajax_nopriv_* handlers registered without capability or nonce checks");
  it.todo("flags register_rest_route() calls with permission_callback returning true");
});
