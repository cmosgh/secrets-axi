# Beyond the hook: keeping secrets out of agent transcripts and argv (2026-12-17)

The question: the Guard is a static analysis of the command line, so it cannot see paths built at run time, scripts on disk, or variables exported by the shell profile. What else can keep secret values out of the transcript and out of argv? Sources are the official docs as fetched on 2026-12-17. I re-checked `sandbox.credentials`, `updatedToolOutput` and the env-scrub caveats against `settings-reference.md` and `hooks.md` myself.

## TL;DR (ranked)

1. **`setup` writes Claude Code's `sandbox.credentials` (low effort).** It closes the exported-secret gap and the runtime-path, script and interpreter gaps at the OS level.
   - `envVars` `deny` removes a variable from sandboxed commands. `mask` gives them a sentinel and the sandbox proxy swaps in the real value on egress.
   - `files` and `filesystem.denyRead` block `.env` for Bash and every child process.
   - There is also a `sandbox.credentials.preset` (`"standard"`).
2. **Run `secrets-axi run *` outside the sandbox (low effort).** Add it to `sandbox.excludedCommands` and set `allowUnsandboxedCommands: false`. The trusted Runner reads `.env`; the agent's Bash cannot.
3. **PostToolUse redaction via `updatedToolOutput` (medium effort).** It masks known values (`.env` values and the listed exported variables) in Bash output before Claude sees it. This is Claude Code only.
4. **Env scrub (low effort, blunt).** `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1` in Claude Code, `shell_environment_policy` in Codex. The scrub works by name and value shape and has side effects (below).
5. **argv hygiene (low effort).** Hints use `curl -H @-` / `-K -` fed by `run` on stdin.
6. **Credential proxy (high effort).** The sandbox `mask` already is one for HTTP, so there is nothing to build yet.

## 1. Claude Code mechanisms

- **Sandbox scope.**
  - It is off until enabled.
  - It covers Bash, PowerShell and Monitor. Read, Edit and Write run outside it, and so do hooks and local MCP servers.
  - The docs say it is not a security boundary against a malicious repo, which can retry a command unsandboxed. `sandbox.allowUnsandboxedCommands: false` forbids that retry.
  - Sources: [sandboxing](https://code.claude.com/docs/en/sandboxing.md), [sandbox-setup](https://code.claude.com/docs/en/sandbox-setup.md).
- **Default reads.**
  - Commands read most files by default.
  - Hidden by default: `~/.ssh`, `~/.aws`, gcloud, azure, `~/.vault-token`, gnupg and others.
  - Not hidden: environment variables, the Keychain, other credential files.
  - Source: [sandbox-reference](https://code.claude.com/docs/en/sandbox-reference.md).
- **Files.**
  - `sandbox.filesystem.denyRead` takes globs such as `~/**/.env`, and `allowRead` re-opens paths.
  - Project and local settings cannot re-open the locations hidden by default.
  - `sandbox.credentials.files` has `deny` and `mask` modes. On macOS `mask` degrades to `deny`.
  - `deny` belongs to the filesystem layer, so it is not enforced when `filesystem.disabled` is set.
  - Source: [settings-reference](https://code.claude.com/docs/en/settings-reference.md).
- **Environment variables.**
  - `sandbox.credentials.envVars` takes `[{name, mode: deny|mask, injectHosts, extract, decode}]` and works from any settings file. The docs' example is `{ "name": "GITHUB_TOKEN", "mode": "deny" }`.
  - `mask` sets a per-session sentinel and the proxy substitutes the real value. It needs `network.tlsTerminate` (experimental) and is honoured only from user, managed or `--settings` files, not project files.
  - Without `injectHosts`, the real value can go to any allowed host.
  - `envVars` entries still apply when filesystem isolation is off.
  - Source: [settings-reference](https://code.claude.com/docs/en/settings-reference.md).
- **Excluded commands.**
  - `sandbox.excludedCommands` takes `Bash(...)`-style patterns; matching commands run unsandboxed.
  - Chained forms like `a && docker …` may stay sandboxed.
  - On Linux and WSL2 the list is ignored while the env scrub is on.
  - Sources: [settings-reference](https://code.claude.com/docs/en/settings-reference.md), [sandbox-setup](https://code.claude.com/docs/en/sandbox-setup.md).
- **Permission deny rules.**
  - `Read(./.env)` rules are best-effort for the built-in file tools.
  - `Read` deny rules also apply to sandboxed commands, not to unsandboxed ones.
  - Bash rules match the command text only.
  - Source: [permissions](https://code.claude.com/docs/en/permissions.md).
- **Hooks.**
  - Hooks run outside the sandbox.
  - PreToolUse can `allow` with `updatedInput`.
  - Source: [hooks](https://code.claude.com/docs/en/hooks.md).
- **Settings `env` block.**
  - It overrides shell exports but cannot unset a variable.
  - A `""` value blanks the export, and subprocesses inherit the empty value.
  - Source: [settings-reference](https://code.claude.com/docs/en/settings-reference.md).
- **`CLAUDE_CODE_SUBPROCESS_ENV_SCRUB=1`.**
  - It strips credentials, recognised by name or value shape, from Bash, hook and stdio MCP environments.
  - It leaves `GITHUB_TOKEN`, `GH_TOKEN` and proxy variables in place.
  - Side effects on Linux and WSL2: it turns off auto-allow, the hidden-credentials list and `excludedCommands`.
  - Source: [env-vars](https://code.claude.com/docs/en/env-vars.md).
- **Shell snapshot.** There is no official doc on it. GitHub issues show the Bash tool replays a snapshot of the user's shell state, e.g. [#91600](https://github.com/anthropics/claude-code/issues/91600). **UNVERIFIED:** whether `~/.zshrc` exports re-enter after `envVars: deny`.

## 2. Output redaction

- **Claude Code.**
  - PostToolUse `hookSpecificOutput.updatedToolOutput` "replaces the tool's output with the provided value before it is sent to Claude". The value must match the tool's output shape; for Bash that is `{stdout, stderr, interrupted, isImage}`.
  - `decision: "block"` only adds a reason, and Claude still sees the original.
  - OTel telemetry captures the original output before the hook runs.
  - Source: [hooks#posttooluse-decision-control](https://code.claude.com/docs/en/hooks.md).
  - **UNVERIFIED:** whether the session transcript on disk stores the original or the replaced output, and the output shapes for Read and Grep.
- **Codex.**
  - Its PostToolUse can add context, or replace the result with feedback via `decision: block` / `continue: false`.
  - `updatedMCPToolOutput` is parsed but unsupported.
  - Hooks are "a useful guardrail, not a complete enforcement boundary".
  - Source: [codex hooks](https://learn.chatgpt.com/docs/hooks.md).

## 3. OS-level enforcement

- **sandbox-runtime (`srt`).**
  - This is what Claude Code builds on. It uses `sandbox-exec` with generated Seatbelt profiles on macOS and bubblewrap on Linux.
  - Reads are deny-then-allow; a specific `denyRead` such as `**/.env` stays denied inside an `allowRead` region.
  - On Linux, globs expand when the command is wrapped, so files created later are not covered.
  - Source: [srt README](https://github.com/anthropic-experimental/sandbox-runtime).
- **Landlock.** Unprivileged per-file access control (`LANDLOCK_ACCESS_FS_READ_FILE`). Source: [man7](https://man7.org/linux/man-pages/man7/landlock.7.html).
- **Codex.**
  - It uses Seatbelt on macOS and Landlock/bubblewrap on Linux.
  - `permissions.<name>.filesystem` supports `"deny"` on globs like `**/*.env`.
  - Sources: [codex security](https://learn.chatgpt.com/docs/agent-approvals-security.md), [config reference](https://learn.chatgpt.com/docs/config-file/config-reference.md).
- **Runner access.** A trusted runner reads `.env` by running outside the sandbox (`excludedCommands`) or from the hook side. The sources show no other route.

## 4. Secrets out of the environment and argv

- **`op run`.**
  - It resolves `op://` references into the child's environment and masks the values on stdout and stderr; `--no-masking` turns that off. Source: [op run](https://www.1password.dev/cli/reference/commands/run/).
  - With masking on, the child's output is no longer a TTY. This comes from a community thread, UNVERIFIED.
- **Doppler, envchain, direnv.** Their injection and masking semantics were not fetched from primary sources (UNVERIFIED). As far as known, envchain and direnv do not mask.
- **curl.**
  - `-H @file` and `-H @-` read headers from a file or stdin (7.55.0+). `-K/--config` reads options from a file or stdin.
  - Both keep values out of argv.
  - Sources: [header.md](https://github.com/curl/curl/blob/master/docs/cmdline-opts/header.md), [config.md](https://github.com/curl/curl/blob/master/docs/cmdline-opts/config.md).
- **Scanning for unknown values.**
  - `gitleaks stdin` exists. Source: [gitleaks](https://github.com/gitleaks/gitleaks).
  - Running it from PostToolUse is an inference.

## 5. Prior art

- **Infisical Agent Vault.**
  - An HTTP credential proxy: the agent holds dummy values and the proxy substitutes the real ones.
  - The README points to the hosted version.
  - Source: [repo](https://github.com/Infisical/agent-vault).
- **Others (UNVERIFIED).** Docker sandboxes, NVIDIA OpenShell, OneCLI and LangSmith's sandbox auth proxy use the same placeholder-and-proxy pattern. They are known only from search summaries.
- **The catch.** The pattern holds only if the proxy is the agent's sole network route.

## Implications for secrets-axi

| Gap | Change |
| --- | --- |
| Exported shell secrets (`echo $X`, `curl -H "…$X"`) | `setup` writes `sandbox.credentials.envVars` `deny` for names listed in the Policy. The names are opt-in, not `*_TOKEN` heuristics. Optionally use `mask` with `injectHosts` (user settings only) for API keys that must keep working. |
| Paths built at run time, scripts, interpreter code | `setup` writes `sandbox.filesystem.denyRead` / `credentials.files` `deny` from the Policy's `secretFiles`. These apply to every child process. |
| The Runner must still read `.env` | `excludedCommands: ["secrets-axi run *"]` plus `allowUnsandboxedCommands: false`. Test the chained-command caveat. |
| Whatever slips through | A PostToolUse hook rewrites Bash `stdout`/`stderr` with Runner-style masking of known values. |
| argv visible in `ps` | Hints use `curl -H @-` / `-K -` fed by `secrets-axi run` on stdin. |
| Codex | `shell_environment_policy` excludes plus filesystem `deny` globs. There is no output rewrite, so the hook stays a nudge there. |

Verify before building, since each can invalidate a row:
1. Does the shell snapshot re-export `~/.zshrc` secrets after `envVars: deny`?
2. Does macOS `denyRead` cover a `.env` created after the command started?
3. Does the transcript on disk store the replaced output?
