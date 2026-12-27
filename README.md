# Veil

**Your agent sees the output. Not the patient.**

Veil is a command-line tool that hides personal and health data before an AI coding agent reads it. It sits between your terminal and the agent: it runs a command (or reads text or files), replaces sensitive values with placeholders such as `[REDACTED:email]`, and prints a report of what it hid. The report contains counts only, never the data itself.

Veil has no AI inside and sends nothing over the network. It is a plain program that matches patterns.

Website: https://oselim-07.github.io/veil/ | Releases: https://github.com/oselim-07/veil/releases

## Why

AI coding agents read what a project produces on their own: command output, logs and files. Nobody checks each one by hand. If a log or test file contains a patient record, an email address or an IBAN, the agent reads it. Veil closes that gap by cleaning the text before the agent sees it. The agent can still do its work, because it only needs the structure of the data, not the real values.

## Install

**Download a binary.** Open the Releases page above and download the file for your system (Linux x86_64 or aarch64, macOS, Windows). On Linux or macOS make it executable:

    chmod +x veil

**Or build from source** (needs Rust):

    git clone https://github.com/oselim-07/veil
    cd veil
    cargo install --path .

Check that it works:

    veil --help

## Quick start

Run a command through Veil:

    veil run --report -- cat examples/patient.txt

Clean piped text:

    echo "mail max@clinic.de" | veil --report

Check a folder for sensitive data, or only the files you changed in Git:

    veil scan examples
    veil scan --git

## Commands

| Command | What it does |
|---|---|
| `veil run -- <command>` | Runs the command and cleans its output. |
| `<text> \| veil` | Cleans text from a pipe. |
| `veil scan <folder>` | Lists files, line numbers and types of sensitive data. Never shows the data. Exit code 1 if something is found, 0 if clean, so it works in scripts and before commits. Formats: `--format text`, `json` or `md`. |
| `veil eval <file.jsonl>` | Measures how well Veil works on a test file of fake records. |
| `veil hook` | Experimental: connects Veil to Claude Code (see below). |
| `veil packs` | Lists the built-in rule packs. |
| `veil policy` | Shows how many names, places and rules are in use, and a fingerprint of the policy. |

Options: `--report` (print what was hidden), `--report-file FILE` (write an audit report), `--numbered` (numbered placeholders), `--strict` (hide more), `--pack NAMES` (add rule packs), `--config FILE` (custom rules, default `veil.toml`).

## What it detects

**Normal mode**

- Email addresses, IBANs, health insurance numbers
- Dates (`14.02.2025` and `2025-02-14`)
- Phone numbers, including German national numbers such as `0851 1234567`
- Passwords, tokens and API keys written as `key=value`
- Credit card numbers (only when they pass the card checksum, so order numbers are not hidden by mistake)
- Values after a label, even without a pattern: `Patient: ...`, `Name: ...`, `Adresse: ...` (the whole line), `Geburtsdatum: ...`, and JSON fields such as `"first_name": "..."`
- A built-in list of common diagnoses (for example Diabetes, Asthma, Krebs, Depression)
- Your own names, places and patterns from `veil.toml`
- Optional rule packs for German health data and EU finance (see Team features)

**Strict mode** (`--strict`) additionally hides IP addresses, UUIDs, long numbers, long token-like strings, pairs of capitalised words that may be names, body measurements such as `190 cm` and `72 kg`, relatives such as `his mother`, and every card-shaped number. It gives more false alarms on purpose.

## Numbered placeholders

    echo "mail anna@clinic.de, mail max@clinic.de, again anna@clinic.de" | veil --numbered

prints `mail [REDACTED:email_1], mail [REDACTED:email_2], again [REDACTED:email_1]`. The same value always gets the same number, so an agent can follow that two lines are about the same person without seeing who it is. Numbers restart on every run and nothing is stored. This is pseudonymisation, not anonymisation.

## Custom rules (`veil.toml`)

    names = ["Max", "Anna Müller"]
    places = ["Straubing"]

    [[rules]]
    name = "patient_id"
    pattern = 'PAT-\d{6}'

## Team features

**Rule packs.** Built-in sets of extra rules that you switch on when you need them:

    veil packs
    veil run --pack de-health,eu-finance -- cat export.csv

`de-health` hides tax IDs, pension insurance numbers, ICD-10 codes after a label (`Diagnose: E11.9`) and case and patient numbers. `eu-finance` hides BIC/SWIFT codes after a label and EU VAT numbers. You can also list packs in `veil.toml` with `packs = ["de-health"]`.

**One policy for the team.** Keep shared names, places, rules and packs in one file in a shared place, and let each project extend it in its own `veil.toml`:

    extends = ["../shared/team.toml"]
    places = ["Straubing"]

Paths are relative to the file that lists them. If a shared file is missing, Veil stops with an error instead of running with weaker rules. `veil policy` prints how many names, places and rules are in use, plus a short fingerprint. The same policy gives the same fingerprint on every machine, so a team can check that everyone uses the same rules. The fingerprint does not show the names.

**Audit reports.** Write a report you can keep or hand to someone:

    veil run --report-file audit.json -- cat patient.txt

The file is JSON, or Markdown if its name ends in `.md`. It holds the time, the mode, the settings, the policy fingerprint and how many items of each type were hidden. It never contains the data itself.

**Hook setup.** One command adds the Claude Code hook to `.claude/settings.local.json`:

    veil hook --install --strict

Your other settings and hooks stay as they were, and running it again changes nothing. `veil hook --uninstall` removes only Veil's hook.

## How well does it work?

Veil can measure itself:

    veil eval examples/corpus.jsonl --config none
    veil eval examples/holdout.jsonl --config none --strict

Each line of a test file lists a text, the pieces that must be hidden and the pieces that must stay. Results on the two fake test files in `examples/`:

| Test file | Mode | Sensitive items hidden | Harmless items hidden by mistake |
|---|---|---|---|
| `holdout.jsonl` (written first, rules never tuned to it) | normal | 20 of 35 (57.1%) | 0 of 37 |
| `holdout.jsonl` | strict | 28 of 35 (80.0%) | 0 of 37 |
| `corpus.jsonl` (rules were written while looking at it) | normal | 30 of 36 (83.3%) | 1 of 41 |
| `corpus.jsonl` | strict | 35 of 36 (97.2%) | 6 of 41 |

Both files are small and written by hand, so the numbers are a guide, not a promise. The holdout file is the more honest one: it is the number to trust. Anyone can run `veil eval` on their own file.

## Limits

- Veil finds patterns. It cannot recognise a name without a label (`Frau Meier`), most place names, relationships in free text (`the patient's wife`), or measurements such as blood pressure. Add your own names and places in `veil.toml`.
- Veil reduces risk. It does not guarantee anything and it is not a compliance tool. Do not rely on it as your only protection, and use fake data when testing.
- It covers what an agent reads on its own (command output and project files). It does not cover what you type or paste into the chat yourself.
- Numbered placeholders restart on every run. Stable numbers across runs would need a stored mapping, and that would store real data.

## Agent hook (Claude Code, experimental)

    veil hook --install

adds the settings to `.claude/settings.local.json` (`veil hook --print-config` only prints them). After that, Claude Code runs its Bash commands through Veil, so the agent only sees cleaned output. Claude Code still asks you to approve each command unless you use `veil hook --allow`. Limits: commands run in a sub-shell, so `cd` and `export` do not carry over, and output appears when the command finishes. The hook is tested with unit tests but has not been tried in a live Claude Code session.

## Development

Run the tests:

    cargo test

Release binaries are built by a GitHub Actions workflow based on the course template (https://github.com/24W-GBAC/commr/blob/main/.github/workflows/main.yml), adapted for Veil. It builds static Linux binaries (x86_64 and aarch64) and adds macOS and Windows builds. Design notes, requirements and limits are in [DESIGN.md](DESIGN.md).

## License

MIT, see [LICENSE](LICENSE).
