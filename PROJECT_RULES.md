Project: "WP Audit" — a scanner for WordPress plugin security issues
(missing nonces, unescaped output, unsafe SQL, weak permission checks),
with severity-ranked findings and later LLM-written patch suggestions.

About me: I'm learning full-stack, Docker, Git and CI/CD by building this.
Explain as you go.

Rules:
- Before coding any task, show a short plan and wait for my approval.
- After each task: explain in 5–10 lines what you did, name the concept it
  teaches, and give me one small thing to try myself.
- One concern per task, one commit per task, Conventional Commits
  (feat:, fix:, chore:, ci:, docs:).
- Treat uploaded plugin code as untrusted. Never execute it, only analyze it.
- Tests are required for scanner logic.
- No paid services. No secrets in the repo; commit only .env.example.
- Ask before adding any dependency, and say why it's needed.
- Stack: TypeScript everywhere, Next.js (App Router) + Tailwind,
  PostgreSQL + Drizzle, Docker Compose, GitHub Actions.