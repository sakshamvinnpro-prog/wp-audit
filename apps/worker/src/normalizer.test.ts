import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { normalizePhpcsReport, parsePhpcsJson } from "./normalizer.js";

const FIXTURES_DIR = resolve(import.meta.dirname, "../../../fixtures/phpcs-output");

function loadFixture(filename: string): string {
  return readFileSync(resolve(FIXTURES_DIR, filename), "utf8");
}

describe("normalizePhpcsReport", () => {
  it("normalizes WordPress security sniffs with mapped severity, confidence, and snippets", () => {
    const rawJson = loadFixture("sample-findings.json");
    const findings = normalizePhpcsReport(rawJson, {
      fileSources: {
        "/scan/admin-actions.php": Array.from({ length: 25 }, (_, index) => {
          const lineNumber = index + 1;
          if (lineNumber === 12) {
            return "    $note = $_POST['note'];";
          }
          if (lineNumber === 24) {
            return "    $tab = $_GET['tab'];";
          }
          return `// line ${lineNumber}`;
        }).join("\n"),
        "/scan/render-and-db.php": Array.from({ length: 20 }, (_, index) => {
          const lineNumber = index + 1;
          if (lineNumber === 8) {
            return "    echo $note;";
          }
          if (lineNumber === 19) {
            return '    $wpdb->query( "DELETE FROM {$wpdb->prefix}notes WHERE id = " . $id );';
          }
          return `// line ${lineNumber}`;
        }).join("\n"),
      },
    });

    expect(findings).toHaveLength(6);

    expect(findings[0]).toEqual({
      ruleId: "WordPress.Security.NonceVerification.Missing",
      file: "/scan/admin-actions.php",
      line: 12,
      severity: "high",
      confidence: "high",
      message: "Processing form data without nonce verification.",
      snippet: "$note = $_POST['note'];",
    });

    expect(findings[1]).toEqual({
      ruleId: "WordPress.Security.ValidatedSanitizedInput.InputNotSanitized",
      file: "/scan/admin-actions.php",
      line: 12,
      severity: "medium",
      confidence: "high",
      message: "Detected usage of a non-sanitized input variable: $_POST['note']",
      snippet: "$note = $_POST['note'];",
    });

    expect(findings[2]).toEqual({
      ruleId: "WordPress.Security.NonceVerification.Recommended",
      file: "/scan/admin-actions.php",
      line: 24,
      severity: "medium",
      confidence: "medium",
      message: "Processing form data without nonce verification.",
      snippet: "$tab = $_GET['tab'];",
    });

    expect(findings[3]).toEqual({
      ruleId: "WordPress.Security.EscapeOutput.OutputNotEscaped",
      file: "/scan/render-and-db.php",
      line: 8,
      severity: "high",
      confidence: "high",
      message:
        "All output should be run through an escaping function (see the Security sections in the WordPress Developer Handbooks), found '$note'.",
      snippet: "echo $note;",
    });

    expect(findings[4]).toEqual({
      ruleId: "WordPress.DB.PreparedSQL.NotPrepared",
      file: "/scan/render-and-db.php",
      line: 19,
      severity: "critical",
      confidence: "high",
      message: "Use placeholders and $wpdb->prepare(); found $sql",
      snippet: '$wpdb->query( "DELETE FROM {$wpdb->prefix}notes WHERE id = " . $id );',
    });

    expect(findings[5]).toEqual({
      ruleId: "Generic.WhiteSpace.DisallowSpaceIndent.SpacesUsed",
      file: "/scan/render-and-db.php",
      line: 3,
      severity: "info",
      confidence: "low",
      message: "Tabs must be used to indent lines; spaces are not allowed",
      snippet: "// line 3",
    });
  });

  it("defaults snippet to an empty string when fileSources are not provided", () => {
    const rawJson = loadFixture("sample-findings.json");
    const findings = normalizePhpcsReport(rawJson);

    expect(findings.length).toBeGreaterThan(0);
    for (const finding of findings) {
      expect(finding.snippet).toBe("");
    }
  });

  it("returns an empty array for an empty phpcs result", () => {
    const rawJson = loadFixture("empty-result.json");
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
    expect(() => parsePhpcsJson('{"files":{"bad.php":{"messages":"not-an-array"}}}')).toThrow(
      /Invalid phpcs JSON report structure/,
    );
    expect(() =>
      parsePhpcsJson('{"files":{"bad.php":{"messages":[{"source":"Rule.Id"}]}}}'),
    ).toThrow(/Invalid phpcs JSON report structure/);
  });
});
