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
- **Decision:** Never execute uploaded plugin code (no PHP runtime execution, no `eval`, no `include`). The worker only parses and analyzes source text statically.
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
  - **Infra & CI (upcoming):** Docker Compose for local development and GitHub Actions for automated checks.
