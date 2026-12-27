# Veil: problem, requirements and design

## 1. Problem

AI coding agents run terminal commands and read their output. That output can contain personal and health data: patient names, insurance numbers, IBANs, emails, passwords. Once an agent has read it, the data is in a third-party tool. Checking every command output by hand is not realistic, so the step needs to be automated.

Target users: developers and data teams in European health-tech and clinics who use AI coding agents on projects that touch personal data.

## 2. Requirements

### Functional

| ID | Requirement | Status |
|---|---|---|
| F1 | Detect and replace emails, IBANs, insurance IDs, dates, phone numbers and secrets with typed placeholders | Done |
| F2 | `veil run -- <command>` runs a command, cleans its stdout and stderr, and keeps the exit code | Done |
| F3 | Pipe mode: clean text read from standard input | Done |
| F4 | `--report` prints how many items of each type were hidden (counts only, never the data) | Done |
| F5 | `veil.toml` config: custom regex rules and a list of names; `--config <file>` to choose the file | Done |
| F6 | JSON and Markdown reports (through the scan command) | Done |
| F7 | Strict mode (`--strict`) that hides more aggressively | Done |
| F8 | Hook for Claude Code (`veil hook`) | Done (experimental) |
| F9 | `veil scan` finds sensitive data in files and reports file, line and type only | Done |
| F10 | `veil scan --git` checks only the files changed in a Git repository | Done |

### Non-functional

| ID | Requirement |
|---|---|
| N1 | Privacy: no network calls, no data written to disk, reports contain locations and counts only |
| N2 | Portability: one static binary for Linux (x86_64, aarch64), macOS and Windows |
| N3 | Safety of errors: a broken config, unknown option or unknown command gives a clear message and a non-zero exit code |
| N4 | Predictable matching: patterns use Rust's regex engine, which runs in linear time |
| N5 | Honesty: documented limits (pattern matching can miss things; not legal advice) |

## 3. Design

### Data flow

    command output -> Veil (rules applied in order) -> cleaned output -> AI agent

### Commands

| Command | What it does |
|---|---|
| `veil run [--report] [--config file] -- <command> [args]` | Runs the command and prints cleaned output |
| `<text> \| veil [--report] [--config file]` | Cleans piped text |
| `veil scan [PATH] [--git] [--format text\|json\|md] [--config file]` | Looks for sensitive data in files and reports where it is |
| `veil --help`, `veil --version` | Usage and version |

### Exit codes

| Code | Meaning |
|---|---|
| same as the wrapped command | Normal `run` |
| 0 / 1 | `scan`: nothing found / something found |
| 2 | Usage error or invalid config |
| 127 | The wrapped command could not be started |

### Scan files

- Walks the given folders (default: the current folder) in sorted order.
- Skips `.git`, `target` and `node_modules`, symbolic links, files larger than 1 MB and files that are not valid text.
- `--git` uses `git diff --name-only HEAD` plus untracked files, so only changed files are checked.
- Rules are applied to each line in the same order as in `run`, and a match is masked before the next rule runs, so the same data is never counted twice.
- Output formats: text, JSON and Markdown. None of them contains the matched data.

### Code structure (src/main.rs)

- `Config` and `CustomRule`: settings read from `veil.toml`
- `Rule`: a name and a compiled regex
- `build_rules`: built-in rules, then custom rules, then the names list
- `redact`: applies every rule to a text and counts matches
- `scan_text`, `collect_files`, `git_changed_files`, `scan_files`: the scan command
- `format_text`, `format_markdown` and JSON through `serde_json`: report output
- `print_report`: prints counts per type to standard error
- `main`: reads options, then runs in scan mode, command mode or pipe mode

### Design decisions

- **Typed placeholders** such as `[REDACTED:email]` let the agent follow the structure without seeing the data.
- **Rules are applied in order**, built-ins first, so custom rules and names cannot be confused with the placeholders already inserted.
- **Report goes to standard error** in `run` and pipe mode, so cleaned output stays clean for the agent and for pipes.
- **Config is optional**: without `veil.toml` Veil behaves the same as the built-in version.
- **Command output is read in full before cleaning** (simple and safe, but not streaming). Streaming is a possible future improvement.
- **Scan never prints matched text**, only file, line, type and count.

## 4. Limits

Veil reduces risk but does
cat >> DESIGN.md << 'EOF'

## 6. Update: scan command and tests

- `veil scan [PATH] [--git] [--format text|json|md]` looks for sensitive data in files and reports file, line number and type only, never the data itself.
- `--git` checks only files changed in the current Git repository (changed files and new files).
- Exit code 1 when something is found and 0 when clean, so it can be used before a commit or in a script.
- Files that are not text, larger than 1 MB, or symbolic links are skipped. The folders `.git`, `target` and `node_modules` are skipped.
- 54 automated tests (`cargo test`) cover each detection rule, names and custom rules from `veil.toml`, counting, line numbers, skipping non-text files, speed on large input, and that no report format ever contains the data itself.
- Privacy check: Veil makes no network calls and writes no files; scan reports contain locations and counts only.

## 7. Update: strict mode and Claude Code hook

- `--strict` adds rules for IP addresses, UUIDs, numbers of six or more digits, long token-like strings and pairs of capitalised words. It hides more and gives more false alarms, so it is optional.
- `veil hook` is a Claude Code PreToolUse hook. It receives the hook JSON, and for Bash commands it returns an updated command that runs through `veil run`, so the agent only sees cleaned output. The default decision is "ask" so Claude Code still shows the command to the user; `--allow` approves automatically.
- If the hook input cannot be read, the hook blocks the command instead of letting data through.
- Known limits: the wrapped command runs in a sub-shell (`cd` and `export` do not carry over), output appears when the command finishes, and the hook has been tested with the hook JSON but not inside a live Claude Code session.
- 7 further tests cover strict mode and the hook (rewriting, quote escaping, flags, other tools, bad input).

## 8. Update: numbered placeholders

- `--numbered` replaces `[REDACTED:email]` with `[REDACTED:email_1]`, `[REDACTED:email_2]` and so on. The same value always gets the same number, counted separately for each type, so an agent can follow that two lines are about the same person without seeing who it is.
- Values are compared ignoring case and spaces.
- The mapping is kept in memory for one run only and is never written to disk. Numbers restart on every run, which also means each command run through the Claude Code hook starts again at 1.
- This is pseudonymisation, not anonymisation. It reduces exposure but does not make data anonymous.
- 7 further tests cover numbering (same value, per-type counting, spacing and case, shared mapping, unchanged default output, names, hook flag).

## 9. Update: label rules, card checksum, measurement and extra rules

- Label rules hide the value after a label even when the value has no pattern: `Patient:`, `Name:` (with a capitalised value), `Adresse:`/`Address:` (to the end of the line), `Geburtsdatum:`/`DOB:` and JSON fields such as `first_name`. A bare `name = "..."` is only hidden in strict mode, because it is common in developer output.
- Card numbers (13 to 19 digits) are only hidden when they pass the Luhn checksum; strict mode hides them regardless. IBANs deliberately have no checksum filter, because a mistyped real IBAN should still be hidden.
- German national phone numbers such as `0851 1234567` are detected.
- A built-in list of common diagnoses is hidden in normal mode. Strict mode also hides body measurements (`190 cm`, `72 kg`) and relatives (`his mother`). Places can be listed under `places` in `veil.toml`.
- `veil eval FILE.jsonl` measures Veil on a test file of fake records. Each line lists text, the pieces that must be hidden (`sensitive`) and the pieces that must stay (`keep`).
- Two test files are used. `examples/corpus.jsonl` (45 records) was used while writing the rules, so it flatters Veil: normal mode hides 30 of 36 sensitive items (83.3%) with 1 of 41 harmless items hidden by mistake; strict mode hides 35 of 36 (97.2%) with 6 of 41 by mistake. `examples/holdout.jsonl` (31 records) was written before the rules were checked against it and was never tuned to: normal mode hides 20 of 35 (57.1%) and strict mode 28 of 35 (80.0%), with no harmless item hidden by mistake. The holdout numbers are the honest ones. Both files are small and hand-written, so the numbers are a guide, not a guarantee.
- Still missed: names without a label, most place names, relationships in free text and values such as blood pressure, because there is no pattern to match.
- Automated tests (40) cover the new rules, the checksum and two guards that the measured quality on both test files does not get worse.

## 10. Update: team features

- Rule packs: `--pack NAME` (or `packs = [...]` in `veil.toml`) adds built-in sets of rules. `de-health` covers German health data (tax ID, pension insurance number, ICD-10 codes after a label, case and patient numbers) and `eu-finance` covers BIC/SWIFT codes after a label and EU VAT numbers. Pack rules run before the general rules, and an unknown pack name is an error. `veil packs` lists them.
- Shared policy: `extends = ["path"]` in `veil.toml` pulls in other policy files (names, places, packs and rules), with paths relative to the file that lists them. A missing shared file is an error, so a team policy is never silently skipped, and loops are stopped after 5 levels. `veil policy` prints counts and a fingerprint (FNV-1a over the sorted policy) so a team can check that everyone uses the same rules. The fingerprint does not show the names.
- Audit reports: `--report-file FILE` writes JSON (or Markdown for `.md`) with the time, mode, settings, packs, policy fingerprint and counts per type. It never contains the data, and the command line is not recorded either, because it could contain data.
- Hook setup: `veil hook --install` merges the Veil hook into `.claude/settings.local.json`, keeps other settings and hooks, replaces an older Veil hook instead of adding a second one, and refuses to touch a file that is not valid JSON. `--uninstall` removes only Veil's hook.
- The open-source tool contains these features, so they are free. The planned Team plan is the service around them: maintained packs, a policy set up with the team and support.
- 14 further tests cover packs, `extends`, the fingerprint, the audit report (no data in it), the timestamp conversion and the hook install and uninstall.
