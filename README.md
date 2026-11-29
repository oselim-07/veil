# Veil

Keeps personal and health data out of your AI coding agent.

Veil wraps a command (or reads piped text) and replaces sensitive data with placeholders before an AI agent sees it. It also prints a report of what was hidden: counts only, never the data itself.

## Usage

    veil run --report -- cat patient.txt
    echo "mail max@clinic.de" | veil --report

## What it detects

Emails, IBANs, insurance IDs, dates, phone numbers, passwords/tokens.

## Limits

Veil reduces risk but does not guarantee anything. Pattern matching cannot detect names yet. Use fake data for testing.

## Scan files

Check a folder (or only the files you changed in Git) for sensitive data:

    veil scan examples
    veil scan --git
    veil scan examples --format json
    veil scan examples --format md

The report lists file, line number and type. It never shows the data itself. Veil exits with code 1 when it finds something and 0 when everything is clean, so it works in scripts and before commits.

## Tests

    cargo test

## Build

Release binaries are built by a GitHub Actions workflow based on the course template (https://github.com/24W-GBAC/commr/blob/main/.github/workflows/main.yml), adapted for Veil. It builds static Linux binaries (x86_64 and aarch64) and adds macOS and Windows builds.

## Strict mode

    veil run --strict -- cat notes.txt
    veil scan examples --strict

Strict mode also hides IP addresses, UUIDs, long numbers, long token-like strings and pairs of capitalised words. It gives more false alarms.

## Agent hook (Claude Code, experimental)

    veil hook --print-config

prints the settings to add to `.claude/settings.local.json`. After that, Claude Code runs its Bash commands through Veil, so the agent only sees cleaned output. Claude Code still asks you to approve each command unless you use `veil hook --allow`. Limits: commands run in a sub-shell, so `cd` and `export` do not carry over, and output appears when the command finishes.

## Numbered placeholders

    echo "mail anna@clinic.de, mail max@clinic.de, again anna@clinic.de" | veil --numbered

prints `mail [REDACTED:email_1], mail [REDACTED:email_2], again [REDACTED:email_1]`. The same value always gets the same number, so an agent can follow that two lines are about the same person without seeing who it is. Numbers restart on every run and nothing is stored. This is pseudonymisation, not anonymisation.

## What Veil covers, and what it does not

An AI coding agent reads things on its own: the output of commands it runs, logs and project files. Nobody checks each one by hand, and that is the gap Veil closes.

- **Covered:** what an agent reads by itself, meaning command output (`veil run`) and the files in a project (`veil scan`). The agent can still do its work, because it only needs the structure of the data.
- **Not covered:** what you type or paste into the chat yourself. That is your own choice, and Veil does not read it. Also anything Veil has no rule for yet; add your own in `veil.toml`.

Veil is one layer of protection, not a guarantee.
