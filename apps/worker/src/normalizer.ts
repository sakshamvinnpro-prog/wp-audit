import type { FindingConfidence, FindingSeverity } from "@wp-audit/db";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

type AssertExact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : never) : never;

function assertExactType<T extends true>(): T | undefined {
  return undefined;
}

// Compile-time guard: fails `tsc` if worker normalizer types drift from DB enums.
assertExactType<AssertExact<Severity, FindingSeverity>>();
assertExactType<AssertExact<Confidence, FindingConfidence>>();

export interface NormalizedFinding {
  ruleIds: string[];
  file: string;
  line: number;
  severity: Severity;
  confidence: Confidence;
  message: string;
  snippet: string;
}

export interface PhpcsMessage {
  message: string;
  source: string;
  severity?: number;
  fixable?: boolean;
  type: string;
  line: number;
  column?: number;
}

export interface PhpcsFileReport {
  errors?: number;
  warnings?: number;
  messages: PhpcsMessage[];
}

export interface PhpcsReport {
  totals?: {
    errors: number;
    warnings: number;
    fixable?: number;
  };
  files: Record<string, PhpcsFileReport> | never[];
}

export interface NormalizeOptions {
  /** Optional map of file path to raw source text used to extract line snippets. */
  fileSources?: Record<string, string>;
}

interface Classification {
  severity: Severity;
  confidence: Confidence;
}

interface RuleClassificationEntry {
  pattern: string;
  match: "exact" | "prefix";
  severity: Severity;
  confidence: Confidence;
}

const DEFAULT_CLASSIFICATION: Classification = {
  severity: "info",
  confidence: "low",
};

/**
 * Only rules matching these WPCS prefixes are reported as security/audit findings.
 * Non-security style sniffs (e.g. `Squiz.*`, `Generic.*`) are dropped.
 */
export const SECURITY_RULE_PREFIXES: ReadonlyArray<string> = [
  "WordPress.Security.",
  "WordPress.DB.PreparedSQL.",
  "WordPress.DB.PreparedSQLPlaceholders.",
  "WordPress.DB.DirectDatabaseQuery.",
];

/**
 * Single explicit mapping from WPCS rule IDs (`source`) to WP Audit severity
 * and confidence. Specific rules must precede broader prefixes.
 * PHPCS's own `severity` field (always 5) and `type` are intentionally ignored.
 */
export const RULE_CLASSIFICATION_TABLE: ReadonlyArray<RuleClassificationEntry> = [
  {
    pattern: "WordPress.DB.PreparedSQL.NotPrepared",
    match: "exact",
    severity: "critical",
    confidence: "medium",
  },
  {
    pattern: "WordPress.DB.PreparedSQL.InterpolatedNotPrepared",
    match: "exact",
    severity: "critical",
    confidence: "medium",
  },
  {
    pattern: "WordPress.DB.PreparedSQL",
    match: "prefix",
    severity: "critical",
    confidence: "medium",
  },
  {
    pattern: "WordPress.DB.PreparedSQLPlaceholders",
    match: "prefix",
    severity: "high",
    confidence: "medium",
  },
  {
    pattern: "WordPress.Security.EscapeOutput.OutputNotEscaped",
    match: "exact",
    severity: "high",
    confidence: "high",
  },
  {
    pattern: "WordPress.Security.EscapeOutput.UnsafePrintingFunction",
    match: "exact",
    severity: "high",
    confidence: "high",
  },
  {
    pattern: "WordPress.Security.EscapeOutput",
    match: "prefix",
    severity: "high",
    confidence: "medium",
  },
  {
    pattern: "WordPress.Security.NonceVerification.Missing",
    match: "exact",
    severity: "high",
    confidence: "high",
  },
  {
    pattern: "WordPress.Security.NonceVerification.Recommended",
    match: "exact",
    severity: "medium",
    confidence: "medium",
  },
  {
    pattern: "WordPress.Security.NonceVerification",
    match: "prefix",
    severity: "high",
    confidence: "medium",
  },
  {
    pattern: "WordPress.Security.ValidatedSanitizedInput.InputNotSanitized",
    match: "exact",
    severity: "medium",
    confidence: "high",
  },
  {
    pattern: "WordPress.Security.ValidatedSanitizedInput.MissingUnslash",
    match: "exact",
    severity: "low",
    confidence: "high",
  },
  {
    pattern: "WordPress.Security.ValidatedSanitizedInput",
    match: "prefix",
    severity: "medium",
    confidence: "medium",
  },
  {
    pattern: "WordPress.Security",
    match: "prefix",
    severity: "medium",
    confidence: "low",
  },
  {
    pattern: "WordPress.DB.DirectDatabaseQuery",
    match: "prefix",
    severity: "info",
    confidence: "medium",
  },
];

const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const CONFIDENCE_RANK: Record<Confidence, number> = {
  high: 2,
  medium: 1,
  low: 0,
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isValidPhpcsMessage(value: unknown): value is PhpcsMessage {
  if (!isPlainRecord(value)) {
    return false;
  }
  return (
    typeof value.message === "string" &&
    typeof value.source === "string" &&
    typeof value.type === "string" &&
    typeof value.line === "number" &&
    Number.isInteger(value.line)
  );
}

/**
 * Returns true when a phpcs rule ID matches the WP Audit security allowlist.
 */
export function isAllowedSecurityRule(ruleId: string): boolean {
  return SECURITY_RULE_PREFIXES.some((prefix) => ruleId.startsWith(prefix));
}

/**
 * Classifies a WordPress/PHPCS sniff rule ID (`source`) into a normalized severity
 * and confidence. Exact matches take priority over prefixes; among matching prefixes,
 * the longest pattern always wins regardless of table order.
 * PHPCS's own numeric `severity` field is intentionally ignored.
 */
export function classifyPhpcsSniff(ruleId: string): Classification {
  let bestPrefixMatch: RuleClassificationEntry | null = null;

  for (const entry of RULE_CLASSIFICATION_TABLE) {
    if (entry.match === "exact" && ruleId === entry.pattern) {
      return { severity: entry.severity, confidence: entry.confidence };
    }
    if (
      entry.match === "prefix" &&
      (ruleId === entry.pattern || ruleId.startsWith(`${entry.pattern}.`))
    ) {
      if (!bestPrefixMatch || entry.pattern.length > bestPrefixMatch.pattern.length) {
        bestPrefixMatch = entry;
      }
    }
  }

  if (bestPrefixMatch) {
    return {
      severity: bestPrefixMatch.severity,
      confidence: bestPrefixMatch.confidence,
    };
  }

  return DEFAULT_CLASSIFICATION;
}

/**
 * Strips the container mount prefix (`/scan/`) from reported phpcs file paths.
 */
export function normalizeFilePath(filePath: string): string {
  return filePath.replace(/^\/scan\//, "");
}

/**
 * Extracts a single trimmed source line for a finding when source text is available.
 */
export function extractSnippet(
  file: string,
  line: number,
  fileSources?: Record<string, string>,
): string {
  const normalizedFile = normalizeFilePath(file);
  const source = fileSources?.[normalizedFile] ?? fileSources?.[file];
  if (!source || line < 1) {
    return "";
  }
  const lines = source.split(/\r?\n/);
  return (lines[line - 1] ?? "").trim();
}

/**
 * Parses and validates raw `phpcs --report=json` output.
 */
export function parsePhpcsJson(rawJson: string): PhpcsReport {
  if (!rawJson.trim()) {
    throw new Error("Malformed phpcs JSON output: input is empty.");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`Malformed phpcs JSON output: ${detail}`);
  }

  if (!isPlainRecord(parsed)) {
    throw new Error("Invalid phpcs JSON report structure: expected a top-level JSON object.");
  }

  // phpcs emits `"files": []` instead of `{}` when no files/issues were recorded.
  if (Array.isArray(parsed.files)) {
    if (parsed.files.length === 0) {
      return {
        ...(parsed as Omit<PhpcsReport, "files">),
        files: {},
      };
    }
    throw new Error(
      "Invalid phpcs JSON report structure: 'files' array must be empty when present.",
    );
  }

  if (!isPlainRecord(parsed.files)) {
    throw new Error("Invalid phpcs JSON report structure: expected an object with a 'files' map.");
  }

  for (const [filePath, fileReport] of Object.entries(parsed.files)) {
    if (!isPlainRecord(fileReport) || !Array.isArray(fileReport.messages)) {
      throw new Error(
        `Invalid phpcs JSON report structure: file '${filePath}' must contain a 'messages' array.`,
      );
    }

    for (const message of fileReport.messages) {
      if (!isValidPhpcsMessage(message)) {
        throw new Error(
          `Invalid phpcs JSON report structure: malformed message entry in '${filePath}'.`,
        );
      }
    }
  }

  return parsed as unknown as PhpcsReport;
}

interface GroupedFindingBuilder {
  ruleSet: Set<string>;
  file: string;
  line: number;
  severity: Severity;
  confidence: Confidence;
  messages: string[];
  snippet: string;
}

/**
 * Normalizes a `phpcs --report=json` string or parsed report into WP Audit findings,
 * grouped by `(file, line)` with sorted `ruleIds`.
 */
export function normalizePhpcsReport(
  input: string | PhpcsReport,
  options: NormalizeOptions = {},
): NormalizedFinding[] {
  const report = typeof input === "string" ? parsePhpcsJson(input) : input;
  const filesMap = Array.isArray(report.files) ? {} : report.files;
  const grouped = new Map<string, GroupedFindingBuilder>();

  for (const [rawFile, fileReport] of Object.entries(filesMap)) {
    const file = normalizeFilePath(rawFile);
    for (const msg of fileReport.messages) {
      if (!isAllowedSecurityRule(msg.source)) {
        continue;
      }

      const { severity, confidence } = classifyPhpcsSniff(msg.source);
      const groupKey = `${file}\0${msg.line}`;
      const existing = grouped.get(groupKey);

      if (!existing) {
        grouped.set(groupKey, {
          ruleSet: new Set([msg.source]),
          file,
          line: msg.line,
          severity,
          confidence,
          messages: [msg.message],
          snippet: extractSnippet(rawFile, msg.line, options.fileSources),
        });
        continue;
      }

      existing.ruleSet.add(msg.source);
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = severity;
      }
      if (CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[existing.confidence]) {
        existing.confidence = confidence;
      }
      if (!existing.messages.includes(msg.message)) {
        existing.messages.push(msg.message);
      }
    }
  }

  return Array.from(grouped.values(), (entry) => ({
    ruleIds: Array.from(entry.ruleSet).sort(),
    file: entry.file,
    line: entry.line,
    severity: entry.severity,
    confidence: entry.confidence,
    message: entry.messages.join(" | "),
    snippet: entry.snippet,
  }));
}
