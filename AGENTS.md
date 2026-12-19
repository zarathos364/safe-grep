# AGENTS.md

Guidance for AI agents modifying this repository. Readers who only want to
*use* safe-grep: the README is enough.

## Invariants (do not break)

- Glob order is the security mechanism: policy allow-list first, then
  `!**/.*`, then the secret baseline last. Ripgrep honors the last matching
  glob; reordering silently re-opens hidden files or secrets.
- Ignore files are not a filter layer. A positive `--glob` (the type
  allow-list) is a ripgrep whitelist that overrides all ignore logic,
  `.gitignore` included. safe-grep therefore runs `--no-ignore`, and the
  allow-list, hidden, and secret globs are the only filters. Do not add
  `.gitignore` support; it cannot coexist with the positive-glob allow-list.
- Every failure path denies. New code must fail closed: missing policy,
  unreadable path, unresolvable root. Never fall through to "search anyway".
- Exit codes are a contract: 0 search OK, 1 denial, 2 usage error.
- The wrapper is installed as a copy to /usr/local/bin. Editing the source
  changes nothing at runtime until the operator runs `make install`. Do not
  reference the installed path or the operator's policy file in tests.

## Workflow

- Use the Makefile for everything: `make test`, `make lint`, `make install`.
  Makefile is the single entry point and stays the source of truth for how
  the project is built and checked.
- `make test` must pass before you consider a change done. Add a canary case
  for every security property you touch.
- Style: follow the Google Shell Style Guide
  (https://google.github.io/styleguide/shellguide.html), which is what the
  wrapper already uses: `####` header blocks above every function, with
  Globals/Arguments/Outputs/Returns sections.
- SECURITY.md owns the layer numbering (L1-L4). Do not copy that numbering
  into code or tests.
- Docs live in README.md (usage) and SECURITY.md (threat model). Do not
  duplicate content between them.
