# Architecture Decisions

This document records key architectural and tooling decisions for **WP Audit**.

---

## ADR-001: npm Workspaces Monorepo Structure

- **Status:** Accepted
- **Context:** WP Audit consists of a Next.js web application (`apps/web`) and a standalone Node.js/TypeScript background scanner worker (`apps/worker`), alongside shared test fixtures (`fixtures/`) and documentation (`docs/`).
- **Decision:** Use a single repository managed with **npm workspaces** (`apps/*`), a shared `tsconfig.base.json`, and root-level ESLint + Prettier configuration.
- **Consequences:**
  - Single `npm install` manages dependencies across all apps.
  - No extra package manager installation required beyond Node.js/npm.
  - Shared packages (such as a future `@wp-audit/scanner` library) can be added under `packages/` later without restructuring.

## ADR-002: Static-Only Analysis of Untrusted Plugin Code

- **Status:** Accepted
- **Context:** Users will upload third-party WordPress plugin ZIPs/files that may contain malicious or broken PHP code.
- **Decision:** PHP runs `phpcs` inside the worker container solely to tokenize and inspect the plugin's source files statically. Uploaded plugin code is never executed, `eval`'d, or `include`d.
- **Consequences:**
  - Eliminates remote code execution (RCE) risk from uploaded plugins during scanning.
  - Findings are deterministic and fast to test against `fixtures/`.

## ADR-003: Core Stack Choices

- **Status:** Accepted
- **Context:** Project goals emphasize learning full-stack TypeScript, Docker, Git, and CI/CD with zero paid services.
- **Decision:**
  - **Language:** TypeScript everywhere (`apps/web`, `apps/worker`).
  - **Web:** Next.js (App Router) + Tailwind CSS.
  - **Database (upcoming):** PostgreSQL + Drizzle ORM.
  - **Infra & CI:** Docker is used in GitHub Actions CI (worker image builds, fixture scans, and GHCR publishing). Local development uses a local PostgreSQL installation rather than Docker Compose because Docker Desktop is not available on the development machine.

## ADR-004: Rule-ID-Based Severity and Confidence Classification

- **Status:** Accepted
- **Context:** Real `phpcs --report=json` output assigns `"severity": 5` to virtually every WordPress Coding Standards message regardless of security impact (for example, missing SQL preparation, unescaped output, and missing docblock `@param` tags all report `severity: 5`). Using `phpcs`'s numeric `severity` or `ERROR`/`WARNING` type directly would misrank critical vulnerabilities alongside formatting noise.
- **Decision:** Ignore `phpcs`'s `severity` and `type` fields in the normalizer and classify findings strictly from `source` (`ruleId`) using one explicit lookup table (`RULE_CLASSIFICATION_TABLE` in `apps/worker/src/normalizer.ts`), matching exact rules first and then the longest matching prefix, defaulting unknown rules to `info` / `low`:

  | Rule ID / Prefix                                                             | Match    | Severity   | Confidence | Reasoning                                                                                                                                                                             |
  | ---------------------------------------------------------------------------- | -------- | ---------- | ---------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | `WordPress.DB.PreparedSQL.NotPrepared`, `InterpolatedNotPrepared`            | exact    | `critical` | `medium`   | Direct SQL injection vector (`$wpdb` query without `prepare()`), flagged at `medium` confidence because the sniff flags any variable in a query—including safe ones like table names. |
  | `WordPress.DB.PreparedSQL`                                                   | prefix   | `critical` | `medium`   | Other unprepared SQL sniffs carry high impact with moderate pattern certainty.                                                                                                        |
  | `WordPress.DB.PreparedSQLPlaceholders`                                       | prefix   | `high`     | `medium`   | Mismatched or unsafe `$wpdb->prepare()` placeholders can break query safety.                                                                                                          |
  | `WordPress.Security.EscapeOutput.OutputNotEscaped`, `UnsafePrintingFunction` | exact    | `high`     | `high`     | Direct reflected/stored XSS sink when echoing unescaped variables.                                                                                                                    |
  | `WordPress.Security.EscapeOutput`                                            | prefix   | `high`     | `medium`   | Other output-escaping sniffs likely indicate XSS exposure.                                                                                                                            |
  | `WordPress.Security.NonceVerification.Missing`                               | exact    | `high`     | `high`     | Form/state-changing input (`$_POST`) processed without CSRF protection.                                                                                                               |
  | `WordPress.Security.NonceVerification.Recommended`                           | exact    | `medium`   | `medium`   | Read-only superglobal (`$_GET`) may be intentional (e.g., search/pagination).                                                                                                         |
  | `WordPress.Security.NonceVerification`                                       | prefix   | `high`     | `medium`   | Other nonce sniffs indicate probable CSRF gaps.                                                                                                                                       |
  | `WordPress.Security.ValidatedSanitizedInput.InputNotSanitized`               | exact    | `medium`   | `high`     | Input used without sanitization; exact exploitability depends on sink.                                                                                                                |
  | `WordPress.Security.ValidatedSanitizedInput.MissingUnslash`                  | exact    | `low`      | `high`     | Data corruption/bypass edge case when `wp_unslash()` is omitted before sanitizing.                                                                                                    |
  | `WordPress.Security.ValidatedSanitizedInput`                                 | prefix   | `medium`   | `medium`   | General input validation/sanitization hygiene gap.                                                                                                                                    |
  | `WordPress.Security`                                                         | prefix   | `medium`   | `low`      | Fallback for unclassified `WordPress.Security.*` sniffs so new or unmapped security rules stay visible rather than dropping to `info`.                                                |
  | `WordPress.DB.DirectDatabaseQuery`                                           | prefix   | `info`     | `medium`   | Informational signal (direct DB / uncached query), not a vulnerability by itself.                                                                                                     |
  | Any unknown rule                                                             | fallback | `info`     | `low`      | Conservative default prevents unmapped rules from inflating high-severity counts.                                                                                                     |

- **Consequences:**
  - Findings are ranked by real security risk rather than PHPCS style defaults.
  - All severity/confidence tuning lives in one auditable table.

## ADR-005: phpcs Scope

- **Status:** Accepted
- **Context:** Uploaded WordPress plugins often bundle third-party dependencies (`vendor/`, `node_modules/`) or non-PHP assets alongside first-party plugin PHP files. Scanning dependency trees produces noisy third-party findings and slows analysis.
- **Decision:** Configure `phpcs` to scan `.php` files only (`--extensions=php`) and skip `vendor/` and `node_modules/`.
- **Consequences:**
  - Scans stay fast and focused on first-party plugin PHP code.
  - Vulnerabilities inside bundled third-party libraries (e.g., outdated Composer packages under `vendor/` or JS packages under `node_modules/`) are **not** reported by `phpcs`. This limitation must be stated explicitly in the product's "What we don't cover" section later.

## ADR-006: PostgreSQL as the Job Queue (`scans` Table)

- **Status:** Accepted
- **Context:** WP Audit needs an asynchronous queue so `apps/web` can enqueue uploaded plugin scan jobs and `apps/worker` can claim and process them without blocking HTTP requests. Introducing Redis/BullMQ would add an extra stateful service to operate in local development and production.
- **Decision:** Use PostgreSQL as the job queue by storing queue metadata directly on the `scans` table (`status`, `attempts`, `run_after`, `locked_at`, `started_at`, `finished_at`) with a composite index on `(status, run_after)`. Workers claim jobs transactionally using `SELECT ... FOR UPDATE SKIP LOCKED`.
- **Consequences:**
  - Zero extra queue infrastructure or paid services—everything lives in one PostgreSQL database.
  - Scan job state transitions and inserted `findings` share ACID transactional guarantees.
  - High-throughput scaling is bounded by Postgres polling/row locking, which is well within WP Audit's expected workload (and easy to revisit if volume grows).
  - **Data retention & deletion:** Because `findings.snippet` stores excerpts of uploaded customer code, a data retention and deletion policy (both automated expiry and user-triggered deletion) must be implemented before accepting third-party uploads in production.
