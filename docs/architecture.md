# Architecture

DiskWhy separates storage knowledge, measurement, and presentation. It intentionally has no mutation layer.

## Modules

- `rules.py` validates the JSON knowledge base and rejects absolute, traversing, or duplicate paths.
- `scanner.py` expands rules against the current home directory and measures allocated blocks without following symlinks.
- `models.py` defines immutable rule and result types.
- `report.py` renders terminal or JSON output. Rich is optional when running directly from a checkout.
- `system_info.py` reports filesystem capacity and local Time Machine snapshot counts.
- `cli.py` exposes one default scan with optional `--deep`, `--explain`, and `--json` modes.

## Read-only boundary

The package contains no cleaner module and exposes no command that deletes, moves, renames, truncates, repairs, prunes, or sends files to Trash. Rules carry recommendations only:

- `review`: show the path, size, lifecycle, and risks for human review.
- `vendor`: recommend the application's supported maintenance command or UI.
- `keep`: identify user or application state that should not be touched.

`process_names` is advisory text telling the user which application to close before making a manual change. It does not control processes.

## Storage accounting

The default scanner sums `st_blocks * 512`, which measures allocated blocks on macOS. It tracks `(device, inode)` pairs to avoid counting hard-linked content twice. Symlinks are ignored. `--logical` instead sums `st_size`.

The scanner deliberately does not claim to reproduce macOS Storage categories. Those categories are semantic and cached; APFS snapshots, clones, purgeable space, other volumes, and privacy restrictions can all produce different totals.

## IDE policy

IDE configuration, plugins, preferences, Local History, account state, and activation-related parent directories are marked `PROTECTED` with a `keep` recommendation. PhpStorm caches point to JetBrains' own Repair IDE and Invalidate Caches workflows.
