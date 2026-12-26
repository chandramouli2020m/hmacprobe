## Summary

Describe the change and why it is needed.

## Checklist

- [ ] Zero runtime dependencies preserved (stdlib only).
- [ ] Loopback-only default guardrails and redirect blocking preserved.
- [ ] No plaintext secrets logged, printed, or persisted.
- [ ] `ruff check src tests examples` passes.
- [ ] `ruff format --check src tests examples` passes.
- [ ] `mypy src` passes.
- [ ] `pytest -q` passes.
- [ ] Documentation updated (`README.md`, `CHANGELOG.md`, `AGENTS.md` if applicable).
