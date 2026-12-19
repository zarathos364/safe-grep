# Security model

safe-grep is a hardened, deny-by-default wrapper around ripgrep. It exists
because OpenCode's built-in `grep` checks permissions against the search
*pattern*, not the matched file *path* (anomalyco/opencode#17073), so
path-based allow/deny never fires for it. safe-grep enforces a declarative
policy instead, and is meant to be the sanctioned search tool for an agent
that must not read arbitrary files.

Read this before trusting safe-grep near secrets. It states what the tool
blocks and, just as important, what it does not.

## Threat model

Goal: let an agent search approved source trees while making it hard, by
construction and not by asking nicely, to read files that hold secrets or
live outside the approved area.

In scope:

- Path confinement: an agent cannot search outside the approved roots.
- File-type confinement: within a root, only the file types the policy allows
  are searched.
- Secret-name baseline: credential-like file names are never returned, even
  when their type is allowed.
- Injection through the search pattern or a path argument.

Out of scope (see Known gaps):

- Secrets inside innocuously named, allowed files.
- A policy authored wrongly by the operator.

## Enforcement layers

Numbered from the cheapest to the strongest control. The numbering is used in
this document only; the code stays free of it.

### Layer 1: shell permission (lives outside this repo)

Only the safe-grep wrapper's command path is allowed by the agent's shell
permission rules; raw `rg` and `grep` stay denied. This layer lives in the
agent config (e.g. `~/.config/opencode/opencode.jsonc`), not in this script,
which is why the code starts at layer 2.

Layer 1 has one edge the wrapper cannot close by itself. It reads the policy
path from `$SAFE_GREP_POLICY`, an override the canary suite needs, so the
wrapper keeps it. An agent that can set environment variables could point it
at a permissive policy it wrote and weaken confinement on purpose. Closing
this edge is the harness's job: OpenCode's prefix-matching shell rules happen
to block it, since `SAFE_GREP_POLICY=... safe-grep` does not match the allowed
`safe-grep *` rule. Other harnesses may not, so deny `SAFE_GREP_POLICY=*` if
your agent can set the environment.

### Layer 2: path confinement

Every path argument is resolved with `realpath` (which follows symlinks) and
must live under an approved root from the policy, after resolution. A path,
or a symlink inside a root, that resolves outside is rejected. Nothing is
searched until every path passes this check.

Explicit file arguments are also checked by name against the
hidden-file rule, the secret baseline, and the type allow-list. Ripgrep
applies no globs to explicitly passed paths, so without this check
`safe-grep <pattern> .env` would search the file the baseline excludes.
Directory arguments need no name check: ripgrep applies its globs to the
files it discovers inside them.

### Layer 3: command hardening

Globs are ordered so the most restrictive rule wins; ripgrep honors the last
matching glob.

1. The policy's file-type allow-list (positive globs).
2. A hidden-file exclusion, `!**/.*` (negative). It is explicit because a
   positive `--glob` makes ripgrep re-include hidden files that match it, so
   not passing `--hidden` is not enough on its own. Hidden directories are not
   affected; ripgrep does not descend into them even with a glob present.
3. The built-in secret baseline (negative), last, so a secret name is excluded
   even when its type is allowed.

Other hardening:

- `--no-ignore` disables `.gitignore`/`.ignore`, so results never depend on
  ignore files.
- The pattern is passed with `-e`, so `-uu` is inert text, not flags. Search
  paths are resolved to absolute, so neither can be misread as a flag.
- Output is capped (`--max-count`, `--max-columns`). The caps default to 200
  and the policy may tighten them (`max_count`, `max_columns`); there is no
  environment override, so the agent cannot inflate its own cap.

### Layer 4: optional sandbox

When `bwrap` (bubblewrap) is on PATH, the ripgrep subprocess runs inside a
minimal sandbox: only the system runtime directories and the approved roots
are bind-mounted read-only, so forbidden directories are invisible to the
process, not merely filtered. When `bwrap` is absent, safe-grep falls back
to layers 2 and 3.

## Policy

The policy is a declarative file at `$DEFAULT_POLICY_DIR/policy.conf`, where
`DEFAULT_POLICY_DIR` is `${XDG_CONFIG_HOME:-$HOME/.config}/safe-grep`, matching
the wrapper's own default. Override the file with `$SAFE_GREP_POLICY`. It is
deny-by-default: nothing is searchable unless explicitly allowed.

- `root <path>`: an approved root; the hard boundary.
- `allow <glob>`: an approved file type within the roots. Mandatory: with no
  `allow` entries, nothing is searchable.
- `max_count <n>` / `max_columns <n>`: output caps (default 200). Positive
  integers; the policy may tighten them, not remove them. An invalid value
  fails closed.

A missing, unreadable, or empty policy denies everything (fail-closed). The
policy may narrow access but never widen it beyond the built-in baseline. The
caps are operator-controlled; there is no environment override, so the agent
cannot change them.

### Built-in secret baseline

The wrapper compiles in a list of credential-like names (`SECRET_EXCLUDES`)
that is always excluded, even when the file type is on the allow-list. The
policy cannot remove these entries. The array in the wrapper is the single
source of truth for the list.

The dotfile entries are redundant with the hidden-file exclusion (`!**/.*`),
which already skips every dotfile; they are kept as defense-in-depth and to
document intent. The non-hidden entries are the ones that do real work: they
exclude a secret-named file even when its type is on the allow-list.

## Known gaps

State these plainly; do not oversell safe-grep.

- Name-based filtering cannot catch a secret inside an allowed file. A token
  hardcoded in `config.ts` is invisible to any name or pattern filter. Root
  confinement limits the blast radius; content-level scrubbing (a secret
  scanner) or a credential proxy are the only controls that held in every
  tested scenario.
- Without layer 4, safety rests on flag correctness and path validation. That
  is auditable, but weaker than a boundary the operating system enforces.
- The policy is only as good as its author. A typo that widens a root or an
  `allow` glob defeats the confinement. Review the policy like code.

## Validation

`test/canary.sh` exercises the properties above with fake canary tokens. Run
it with `make test`; re-run after any change to the wrapper or policy.
