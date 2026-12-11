## Summary

<!-- Describe what this PR changes and why. -->

## Type of Change

- [ ] `feat:` New feature or rule
- [ ] `fix:` Bug fix
- [ ] `chore:` Tooling, dependencies, or config
- [ ] `ci:` CI/CD workflow changes
- [ ] `docs:` Documentation updates
- [ ] `test:` Tests only

## Checklist

- [ ] Follows one concern per PR and uses Conventional Commits
- [ ] Added or updated unit tests (required for scanner logic)
- [ ] Untrusted plugin code is only statically analyzed—never executed
- [ ] No secrets committed (`.env.example` updated if new env vars were added)
- [ ] `npm run typecheck`, `npm run lint`, `npm run format:check`, and tests pass locally
