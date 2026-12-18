# safe-grep

A hardened, deny-by-default wrapper around ripgrep. An agent can search only
the roots and file types you approve; everything else is denied.

OpenCode's grep policies suck. That's why I wrote this tool. It's a plain shell
utility, so any agent that can run a command can use it. SECURITY.md covers the
threat model, the enforcement layers, and the known gaps.

## Install

```
make install
```

Requires ripgrep (`rg`) and bash; bubblewrap (`bwrap`) is optional and enables
the sandbox. It copies the wrapper to `/usr/local/bin/safe-grep`; run
`make install` with `sudo` if that directory is not yours. Then allow your
agent to run `/usr/local/bin/safe-grep` in its permission settings.

## Usage

```
safe-grep <PATTERN> [PATH...]
```

`PATTERN` is a regular expression. `PATH` is one or more files or directories,
or every approved root when you omit it.

```
safe-grep "TODO" src/
safe-grep "password" ~/.local/src/myproject
```

## Configure

Copy `policy.example` to `policy.conf` inside the policy directory and edit it.
The directory defaults to `${XDG_CONFIG_HOME:-$HOME/.config}/safe-grep`
(usually `~/.config/safe-grep`); override it with `$SAFE_GREP_POLICY`. The
policy is deny-by-default: it lists the approved `root` directories and
`allow` file-type globs, and nothing outside them is searched.

## Test

```
make test
```

Runs `test/canary.sh`, which checks confinement and hardening with fake tokens
in a temp dir. Run it after any change to the wrapper or policy.

> [!WARNING]
> Read SECURITY.md before trusting safe-grep: it states what the tool blocks and
> what it does not.

> [!IMPORTANT]
> Configure your harness (agent instructions, system prompt, or tool description)
> so the model knows safe-grep exists and uses it for searching instead of raw
> grep. Deny-by-default only holds if the agent is told to go through it.

> [!NOTE]
> This repository was written with AI assistance.
