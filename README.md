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
