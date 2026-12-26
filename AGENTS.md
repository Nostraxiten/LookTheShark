# LookTheShark — Project Rules

## Semantic Versioning (Mandatory on Every Change)

Whenever you modify code, behavior, docs, or tests in this repository, you MUST bump the version appropriately following Semantic Versioning (`MAJOR.MINOR.PATCH`):

- **PATCH** (`x.y.Z`): bug fixes, refactors, performance tweaks, or small polish without new features.
- **MINOR** (`x.Y.0`): new features, new protocol support/parsers, CLI flags, presentation upgrades, or significant enhancements (backwards-compatible).
- **MAJOR** (`X.0.0`): breaking changes to CLI, report schema, or public module APIs.

Always update **all** version locations together in the same turn:
1. `ui/banner.py`: `VERSION` and `RELEASE` (note: `modules/report_builder.py` reads these dynamically for Markdown/HTML/JSON reports).
2. `README.md`:
   - Top title (`# LookTheShark <version>`)
   - `**Current release: LookTheShark <version>.**`
   - New changelog entry `### LookTheShark <version>` at the top of `## Changelog` describing what changed.
3. Version-pinned tests:
   - `tests/test_bluetooth_botnet.py` (`test_release_name_is_exact`)
   - `tests/test_reports_numbered.py` (`test_report_version_metadata_is_current`)

## Temporary Test PCAPs

When generating temporary `.pcap`/`.pcapng` files or test report folders solely for ad-hoc verification, delete those temporary artifacts once testing is complete (unless the user explicitly asks to keep them in the repository, e.g., under `tests/fixtures/`).

## Git Commit Message Suggestion (Every Version Bump)

Whenever you bump the version, also include in your final reply a ready-to-paste **GitHub Desktop** commit message:
- **Summary (required)** in English (short, clear, including the version number).
- **Description** in English (concise bullet list of changes).
- A **Spanish translation** of both `Summary` and `Description` directly underneath.
