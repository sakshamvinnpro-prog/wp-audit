import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { classifyPhpcsSniff, normalizePhpcsReport, parsePhpcsJson } from "./normalizer.js";

const FIXTURES_ROOT = resolve(import.meta.dirname, "../../../fixtures");

function loadPhpcsFixture(filename: string): string {
  return readFileSync(resolve(FIXTURES_ROOT, "phpcs-output", filename), "utf8");
}

function loadPluginFixture(dir: string, filename: string): string {
  return readFileSync(resolve(FIXTURES_ROOT, dir, filename), "utf8");
}

describe("normalizePhpcsReport", () => {
  it("normalizes real CI output, strips /scan/ prefix, drops Squiz rules, and groups per line", () => {
    const rawJson = loadPhpcsFixture("vulnerable-plugin.json");
    const source = loadPluginFixture("vulnerable-plugin", "vulnerable-plugin.php");

    const findings = normalizePhpcsReport(rawJson, {
      fileSources: {
        "vulnerable-plugin.php": source,
      },
    });

    // Real CI output has 15 raw messages across lines 18, 19 (3), 20, 31, 32 (3), 33 (3), 45 (2), 50 (Squiz).
    // After dropping line 50 (Squiz.*) and grouping by (file, line), 7 findings remain.
    expect(findings).toHaveLength(7);

    // Every finding strips `/scan/` from `file`.
    for (const finding of findings) {
      expect(finding.file).toBe("vulnerable-plugin.php");
      expect(finding.file.startsWith("/scan/")).toBe(false);
    }

    // Squiz.Commenting.FunctionComment.MissingParamTag on line 50 is dropped.
    expect(findings.some((f) => f.ruleIds.some((id) => id.startsWith("Squiz.")))).toBe(false);
    expect(findings.some((f) => f.line === 50)).toBe(false);

    // Three messages on line 19 collapse into one finding with sorted ruleIds.
    const line19 = findings.find((f) => f.line === 19);
    expect(line19).toEqual({
      ruleIds: [
        "WordPress.Security.NonceVerification.Missing",
        "WordPress.Security.ValidatedSanitizedInput.InputNotSanitized",
        "WordPress.Security.ValidatedSanitizedInput.MissingUnslash",
      ],
      file: "vulnerable-plugin.php",
      line: 19,
      severity: "high",
      confidence: "high",
      message:
        "$_POST['wp_audit_note'] not unslashed before sanitization. Use wp_unslash() or similar | Detected usage of a non-sanitized input variable: $_POST['wp_audit_note'] | Processing form data without nonce verification.",
      snippet: "$note = $_POST['wp_audit_note'];",
    });

    // Line 20: unescaped output.
    const line20 = findings.find((f) => f.line === 20);
    expect(line20).toEqual({
      ruleIds: ["WordPress.Security.EscapeOutput.OutputNotEscaped"],
      file: "vulnerable-plugin.php",
      line: 20,
      severity: "high",
      confidence: "high",
      message:
        "All output should be run through an escaping function (see the Security sections in the WordPress Developer Handbooks), found '$note'.",
      snippet: "echo '<div class=\"notice\"><p>Saved: ' . $note . '</p></div>';",
    });

    // Line 33: DirectQuery + NoCaching + NotPrepared -> critical/medium with sorted ruleIds.
    const line33 = findings.find((f) => f.line === 33);
    expect(line33).toEqual({
      ruleIds: [
        "WordPress.DB.DirectDatabaseQuery.DirectQuery",
        "WordPress.DB.DirectDatabaseQuery.NoCaching",
        "WordPress.DB.PreparedSQL.NotPrepared",
      ],
      file: "vulnerable-plugin.php",
      line: 33,
      severity: "critical",
      confidence: "medium",
      message:
        "Use of a direct database call is discouraged. | Direct database call without caching detected. Consider using wp_cache_get() / wp_cache_set() or wp_cache_delete(). | Use placeholders and $wpdb->prepare(); found $note_id",
      snippet:
        'return $wpdb->get_row( "SELECT * FROM {$wpdb->prefix}audit_notes WHERE id = " . $note_id );',
    });

    // Line 45: DirectDatabaseQuery rules only -> info severity.
    const line45 = findings.find((f) => f.line === 45);
    expect(line45).toEqual({
      ruleIds: [
        "WordPress.DB.DirectDatabaseQuery.DirectQuery",
        "WordPress.DB.DirectDatabaseQuery.NoCaching",
      ],
      file: "vulnerable-plugin.php",
      line: 45,
      severity: "info",
      confidence: "medium",
      message:
        "Use of a direct database call is discouraged. | Direct database call without caching detected. Consider using wp_cache_get() / wp_cache_set() or wp_cache_delete().",
      snippet:
        '$rows = $wpdb->get_results( "SELECT id, title FROM {$wpdb->prefix}posts LIMIT 10" );',
    });
  });

  it("maps NotPrepared to critical/medium, keeps unclassified security rules visible, and drops non-allowlisted rules", () => {
    // Unmatched rule defaults to info / low when classifier is called directly.
    expect(classifyPhpcsSniff("Custom.Unknown.Rule")).toEqual({
      severity: "info",
      confidence: "low",
    });

    // NotPrepared lowers confidence to medium while staying critical.
    expect(classifyPhpcsSniff("WordPress.DB.PreparedSQL.NotPrepared")).toEqual({
      severity: "critical",
      confidence: "medium",
    });

    // Unclassified WordPress.Security.* sniffs stay visible at medium / low.
    expect(classifyPhpcsSniff("WordPress.Security.SafeRedirect.Example")).toEqual({
      severity: "medium",
      confidence: "low",
    });

    // Longest matching prefix wins over the broader WordPress.Security fallback.
    expect(classifyPhpcsSniff("WordPress.Security.NonceVerification.SomethingNew")).toEqual({
      severity: "high",
      confidence: "medium",
    });

    // Existing specific rules are unaffected by the WordPress.Security prefix fallback.
    expect(classifyPhpcsSniff("WordPress.Security.NonceVerification.Missing")).toEqual({
      severity: "high",
      confidence: "high",
    });
    expect(classifyPhpcsSniff("WordPress.Security.EscapeOutput.OutputNotEscaped")).toEqual({
      severity: "high",
      confidence: "high",
    });
    expect(classifyPhpcsSniff("WordPress.Security.ValidatedSanitizedInput.MissingUnslash")).toEqual(
      {
        severity: "low",
        confidence: "high",
      },
    );

    const report = JSON.stringify({
      totals: { errors: 3, warnings: 0, fixable: 0 },
      files: {
        "/scan/plugin.php": {
          errors: 3,
          warnings: 0,
          messages: [
            {
              message: "Unclassified security rule check",
              source: "WordPress.Security.SafeRedirect.Example",
              severity: 5,
              type: "ERROR",
              line: 10,
            },
            {
              message: "Placeholder mismatch",
              source: "WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber",
              severity: 5,
              type: "ERROR",
              line: 20,
            },
            {
              message: "Doc comment missing",
              source: "Squiz.Commenting.FunctionComment.Missing",
              severity: 5,
              type: "ERROR",
              line: 30,
            },
          ],
        },
      },
    });

    const findings = normalizePhpcsReport(report);
    expect(findings).toEqual([
      {
        ruleIds: ["WordPress.Security.SafeRedirect.Example"],
        file: "plugin.php",
        line: 10,
        severity: "medium",
        confidence: "low",
        message: "Unclassified security rule check",
        snippet: "",
      },
      {
        ruleIds: ["WordPress.DB.PreparedSQLPlaceholders.ReplacementsWrongNumber"],
        file: "plugin.php",
        line: 20,
        severity: "high",
        confidence: "medium",
        message: "Placeholder mismatch",
        snippet: "",
      },
    ]);
  });

  it("returns an empty array for the real CI clean-plugin output", () => {
    const rawJson = loadPhpcsFixture("clean-plugin.json");
    expect(normalizePhpcsReport(rawJson)).toEqual([]);
  });

  it("handles phpcs emitting files as an empty array []", () => {
    const rawJson = JSON.stringify({
      totals: { errors: 0, warnings: 0, fixable: 0 },
      files: [],
    });

    expect(normalizePhpcsReport(rawJson)).toEqual([]);
  });

  it("throws a descriptive error on malformed JSON", () => {
    expect(() => normalizePhpcsReport("{not valid json")).toThrow(/Malformed phpcs JSON output/);
    expect(() => normalizePhpcsReport("   ")).toThrow(/Malformed phpcs JSON output/);
  });

  it("throws a descriptive error when JSON lacks the expected phpcs structure", () => {
    expect(() => parsePhpcsJson('{"totals":{"errors":0}}')).toThrow(
      /Invalid phpcs JSON report structure/,
    );
    expect(() => parsePhpcsJson('{"files":["unexpected-entry"]}')).toThrow(
      /Invalid phpcs JSON report structure/,
    );
    expect(() => parsePhpcsJson('{"files":{"bad.php":{"messages":"not-an-array"}}}')).toThrow(
      /Invalid phpcs JSON report structure/,
    );
    expect(() =>
      parsePhpcsJson('{"files":{"bad.php":{"messages":[{"source":"Rule.Id"}]}}}'),
    ).toThrow(/Invalid phpcs JSON report structure/);
  });
});
