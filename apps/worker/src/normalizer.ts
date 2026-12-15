export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "high" | "medium" | "low";

export interface NormalizedFinding {
  ruleId: string;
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
  files: Record<string, PhpcsFileReport>;
}

export interface NormalizeOptions {
  /** Optional map of file path to raw source text used to extract line snippets. */
  fileSources?: Record<string, string>;
}

interface Classification {
  severity: Severity;
  confidence: Confidence;
}

const EXACT_SNIFF_CLASSIFICATIONS: Record<string, Classification> = {
  "WordPress.DB.PreparedSQL.NotPrepared": { severity: "critical", confidence: "high" },
  "WordPress.DB.PreparedSQL.InterpolatedNotPrepared": {
    severity: "critical",
    confidence: "high",
  },
  "WordPress.Security.EscapeOutput.OutputNotEscaped": { severity: "high", confidence: "high" },
  "WordPress.Security.EscapeOutput.UnsafePrintingFunction": {
    severity: "high",
    confidence: "high",
  },
  "WordPress.Security.NonceVerification.Missing": { severity: "high", confidence: "high" },
  "WordPress.Security.NonceVerification.Recommended": { severity: "medium", confidence: "medium" },
  "WordPress.Security.ValidatedSanitizedInput.InputNotSanitized": {
    severity: "medium",
    confidence: "high",
  },
};

const PREFIX_SNIFF_CLASSIFICATIONS: ReadonlyArray<{
  prefix: string;
  classification: Classification;
}> = [
  {
    prefix: "WordPress.DB.PreparedSQL",
    classification: { severity: "critical", confidence: "medium" },
  },
  {
    prefix: "WordPress.Security.EscapeOutput",
    classification: { severity: "high", confidence: "medium" },
  },
  {
    prefix: "WordPress.Security.NonceVerification",
    classification: { severity: "high", confidence: "medium" },
  },
  {
    prefix: "WordPress.Security.ValidatedSanitizedInput",
    classification: { severity: "medium", confidence: "medium" },
  },
];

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
 * Classifies a WordPress/PHPCS sniff rule ID into a normalized severity and confidence.
 */
export function classifyPhpcsSniff(ruleId: string, messageType = "ERROR"): Classification {
  const exact = EXACT_SNIFF_CLASSIFICATIONS[ruleId];
  if (exact) {
    return exact;
  }

  for (const entry of PREFIX_SNIFF_CLASSIFICATIONS) {
    if (ruleId === entry.prefix || ruleId.startsWith(`${entry.prefix}.`)) {
      return entry.classification;
    }
  }

  return messageType.toUpperCase() === "ERROR"
    ? { severity: "low", confidence: "low" }
    : { severity: "info", confidence: "low" };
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

  if (!isPlainRecord(parsed) || !isPlainRecord(parsed.files)) {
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

/**
 * Normalizes a `phpcs --report=json` string or parsed report into WP Audit findings.
 */
export function normalizePhpcsReport(
  input: string | PhpcsReport,
  options: NormalizeOptions = {},
): NormalizedFinding[] {
  const report = typeof input === "string" ? parsePhpcsJson(input) : input;
  const findings: NormalizedFinding[] = [];

  for (const [rawFile, fileReport] of Object.entries(report.files)) {
    const file = normalizeFilePath(rawFile);
    for (const msg of fileReport.messages) {
      const { severity, confidence } = classifyPhpcsSniff(msg.source, msg.type);
      findings.push({
        ruleId: msg.source,
        file,
        line: msg.line,
        severity,
        confidence,
        message: msg.message,
        snippet: extractSnippet(rawFile, msg.line, options.fileSources),
      });
    }
  }

  return findings;
}
