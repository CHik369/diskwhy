# Contributing

Contributions are welcome. Keep changes small, explain the storage behavior being modeled, and preserve the default scan-only workflow.

```bash
uv sync --extra dev
uv run pytest
uv run ruff check .
```

Rule changes should follow `docs/rules.md`. Do not add filesystem mutation, executable rule hooks, process control, telemetry, privileged helpers, or remote uploads. Human action must remain outside the program.
