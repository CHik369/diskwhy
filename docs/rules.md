# Rule Contributions

Rules live in `src/diskwhy/data/rules.json`. A useful rule explains storage ownership and lifecycle, not merely a path.

Required fields:

```json
{
  "id": "vendor-cache",
  "name": "Vendor cache",
  "category": "Developer Tools",
  "path": "~/Library/Caches/Vendor",
  "risk": "REVIEW",
  "recommendation": "review",
  "description": "What the data contains.",
  "reason": "Why this risk and recommendation are correct."
}
```

Optional fields:

- `regenerates`: whether the app recreates or downloads the data again.
- `prevention`: how to prevent repeated growth or download.
- `manual_action`: a supported vendor command or UI workflow the user may choose.
- `owner_apps`: known application bundle locations used to identify uninstall leftovers.
- `process_names`: applications the user should close before manually changing the files.

## Review checklist

- Use only a `~/...` path. Never include a username.
- Cite upstream behavior in the pull request when possible.
- Prefer `vendor` when the application provides a repair, cache invalidation, prune, or uninstall workflow.
- Use `PROTECTED` with `keep` for settings, credentials, profiles, plugins, databases, sessions, Local History, activation state, or user files.
- Use `REVIEW` when manual deletion causes a large download, destroys intentional models, or interrupts active work.
- Use `SAFE` only for unambiguous, rebuildable caches, logs, and build intermediates.
- Add a regression test for new path or classification behavior.

Rules must never contain executable cleanup hooks.
