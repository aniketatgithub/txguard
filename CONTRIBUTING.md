# Contributing

Thanks for looking. txguard is stdlib-only Python on purpose: the
enforcement layer should not add a supply chain of its own.

## Run the tests

```bash
python -m unittest discover -s tests -v
python -m txguard demo
```

No dependencies to install. Python 3.10+.

## Ground rules

- Deterministic only. No model calls in the enforcement path. A rule that
  sometimes blocks is not a rule.
- Every new rule ships with an attack test (must block) and a benign test
  (must allow). False blocks are bugs, not caution.
- Honest scope. If an action cannot be undone, gate it and say so. Never
  fake a rollback.
- Keep the public API small: `Guard`, `Policy`, `Budget`, `Tool`,
  `Transaction`.

## Good first contributions

Check the `good first issue` label. Adapters are the most wanted: SQLite
and Postgres snapshot/compensate, a git-backed file journal, and an MCP
stdio proxy that pins tool descriptions at connect time.

## Commits

Sign off your commits (DCO): `git commit -s`.
