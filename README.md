# WP Audit

**WP Audit** is a static security scanner for WordPress plugins. It inspects uploaded plugin source code (without ever executing it) for common security issues—missing nonces, unescaped output, unsafe SQL queries, and weak permission checks—and produces severity-ranked findings (with optional LLM-written patch suggestions planned in a later phase).

## Architecture

```mermaid
flowchart LR
  User["User (Browser)"] --> Web["apps/web\nNext.js (App Router) + Tailwind"]
  Web -->|"Store scan job & findings"| DB[("PostgreSQL\n(Drizzle ORM)")]
  Web -->|"Enqueue scan job"| Worker["apps/worker\nNode.js + TypeScript\n(Static Analyzer)"]
  Worker -->|"Read untrusted source (no exec)"| Fixtures["Uploaded Plugin / fixtures/"]
  Worker -->|"Save severity-ranked findings"| DB
```

## Repository Structure

```text
wp-audit/
├── apps/
│   ├── web/        # Next.js (App Router) + TypeScript + Tailwind CSS
│   └── worker/     # Node.js + TypeScript static scanner worker
├── fixtures/       # Sample WordPress plugin fixtures for scanner tests
├── docs/           # Architecture decision records and project docs
├── .github/        # PR template and GitHub Actions workflows
├── PROJECT_RULES.md
├── package.json    # Root npm workspaces configuration
└── tsconfig.base.json
```

## Getting Started

```bash
# Install all workspace dependencies
npm install

# Run checks across workspaces
npm run typecheck
npm run lint
npm run format:check

# Start the Next.js web app
npm run dev:web

# Start the worker
npm run dev:worker
```
