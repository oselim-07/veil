use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{exit, Command};

const USAGE: &str = "\
Veil: hide personal and health data before an AI agent sees it

USAGE:
    veil run [--report] [--numbered] [--strict] [--config FILE] -- <command> [args...]
    veil scan [PATH...] [--git] [--format text|json|md] [--config FILE]
    veil hook [--allow] [--strict] [--numbered] [--config FILE]
    veil eval CORPUS.jsonl [--strict] [--config FILE]
    <text> | veil [--report] [--numbered] [--strict] [--config FILE]
    veil --help | --version

COMMANDS:
    run     Run a command and print its output with sensitive data hidden
    scan    Look for sensitive data in files (reports locations and counts only)
    hook    Claude Code hook: runs the agent's Bash commands through Veil
            (veil hook --print-config shows the settings to add)
    eval    Measure Veil on a test file of fake records: how many sensitive items
            it hides and how many harmless items it hides by mistake

OPTIONS:
    --report         Print how many items of each type were hidden
    --config FILE    Read custom rules, names and places from FILE (default: veil.toml)
    --git            (scan) Only check files changed in the current Git repository
    --format FORMAT  (scan) Output as text, json or md (default: text)
    --strict         Hide more: IP addresses, UUIDs, long numbers, long token-like
                     strings and pairs of capitalised words (more false alarms)
    --numbered       Number the placeholders, e.g. [REDACTED:email_1]: the same value gets
                     the same number within one run (numbers restart on every run)
    --allow          (hook) Approve rewritten commands automatically (default: ask)

EXIT CODES:
    run: same as the wrapped command. scan: 0 = nothing found, 1 = found.
    2 = usage or config error, 127 = command could not be started.
";

const SKIP_DIRS: [&str; 3] = [".git", "target", "node_modules"];
const MAX_FILE_BYTES: u64 = 1_000_000;

#[derive(Deserialize, Default)]
struct Config {
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    places: Vec<String>,
    #[serde(default)]
    rules: Vec<CustomRule>,
}

#[derive(Deserialize)]
struct CustomRule {
    name: String,
    pattern: String,
}

type Validator = fn(&str) -> bool;

struct Rule {
    name: String,
    re: Regex,
    /// Optional extra check. A match that fails it is left alone (for example a
    /// card number whose checksum is wrong).
    validate: Option<Validator>,
}

impl Rule {
    fn accepts(&self, matched: &str) -> bool {
        self.validate.map_or(true, |v| v(matched))
    }
}

/// Luhn checksum, used for payment card numbers.
fn luhn_valid(s: &str) -> bool {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = *d;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// Replaces every accepted match of `rule` in `text` with whatever `tag` returns.
/// Returns the new text and how many matches were replaced.
fn apply_rule(rule: &Rule, text: &str, mut tag: impl FnMut(&str) -> String) -> (String, usize) {
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut n = 0;
    for m in rule.re.find_iter(text) {
        if !rule.accepts(m.as_str()) {
            continue;
        }
        out.push_str(&text[last..m.start()]);
        out.push_str(&tag(m.as_str()));
        last = m.end();
        n += 1;
    }
    out.push_str(&text[last..]);
    (out, n)
}

#[derive(Serialize, Debug, PartialEq)]
struct Finding {
    line: usize,
    rule: String,
    count: usize,
}

#[derive(Serialize)]
struct FileReport {
    path: String,
    findings: Vec<Finding>,
}

#[derive(Serialize)]
struct ScanReport {
    files_scanned: usize,
    files_skipped: usize,
    files_with_findings: usize,
    totals: BTreeMap<String, usize>,
    files: Vec<FileReport>,
}

fn load_config(path: &str) -> Config {
    match fs::read_to_string(path) {
        Ok(text) => match toml::from_str(&text) {
            Ok(cfg) => cfg,
            Err(e) => {
                eprintln!("veil: could not read {}: {}", path, e);
                exit(2);
            }
        },
        Err(_) => Config::default(),
    }
}

fn build_rules(cfg: &Config, strict: bool) -> Vec<Rule> {
    // Labelled values come first, so a label such as "Address:" hides the whole value.
    let defs: Vec<(&str, &str, Option<Validator>)> = vec![
        (
            "labelled_name",
            r"(?i)\b(?:patient|patientin|vorname|nachname|first name|last name|full name|surname)\s*[:=]\s*[^\n,;]+",
            None,
        ),
        ("name_field", r"\b[Nn]ame\s*:\s*\p{Lu}[^\n,;]*", None),
        (
            "labelled_address",
            r"(?i)\b(?:address|adresse|street|strasse|straße|anschrift)\s*[:=]\s*[^\n]+",
            None,
        ),
        (
            "labelled_dob",
            r"(?i)\b(?:date of birth|dob|geburtsdatum|geburtstag)\s*[:=]\s*[^\n,;]+",
            None,
        ),
        (
            "json_field",
            r#"(?i)"(?:first_?name|last_?name|full_?name|surname|vorname|nachname|patient_?name|address|street|dob|birth_?date)"\s*:\s*"[^"]*""#,
            None,
        ),
        ("secret", r"(?i)(api[_-]?key|token|secret|password)\s*[=:]\s*\S+", None),
        ("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", None),
        ("iban", r"\b[A-Z]{2}\d{2} ?(?:[A-Z0-9]{4} ?){3,7}[A-Z0-9]{1,4}\b", None),
        ("insurance_id", r"\b[A-Z]\d{9}\b", None),
        ("date", r"\b(?:\d{2}\.\d{2}\.\d{4}|\d{4}-\d{2}-\d{2})\b", None),
        (
            "phone",
            r"(?:(?:\+|00)\d{1,3}[ -]?\d{2,5}[ -]?\d{3,}|\b0\d{2,4}[ /-]\d{5,9}\b)",
            None,
        ),
        ("credit_card", r"\b(?:\d[ -]?){12,18}\d\b", Some(luhn_valid)),
        (
            "diagnosis",
            r"(?i)\b(?:diabetes|krebs|cancer|depression|asthma|hiv|epilepsie|epilepsy|hypertonie|hypertension|demenz|dementia|schizophrenie|schizophrenia|leuk[aä]mie|leukemia|tumou?r|migr[aä]ne|angststörung|anxiety disorder)\b",
            None,
        ),
    ];
    let mut list: Vec<Rule> = defs
        .into_iter()
        .map(|(name, pat, validate)| Rule {
            name: name.to_string(),
            re: Regex::new(pat).unwrap(),
            // Strict mode skips the extra checks and hides everything that has the shape.
            validate: if strict { None } else { validate },
        })
        .collect();

    for r in &cfg.rules {
        match Regex::new(&r.pattern) {
            Ok(re) => list.push(Rule {
                name: r.name.clone(),
                re,
                validate: None,
            }),
            Err(e) => {
                eprintln!("veil: bad pattern for rule '{}': {}", r.name, e);
                exit(2);
            }
        }
    }

    if !cfg.names.is_empty() {
        let alternatives: Vec<String> = cfg.names.iter().map(|n| regex::escape(n)).collect();
        let pattern = format!(r"(?i)\b(?:{})\b", alternatives.join("|"));
        list.push(Rule {
            name: "name".to_string(),
            re: Regex::new(&pattern).unwrap(),
            validate: None,
        });
    }

    if !cfg.places.is_empty() {
        let alternatives: Vec<String> = cfg.places.iter().map(|n| regex::escape(n)).collect();
        let pattern = format!(r"(?i)\b(?:{})\b", alternatives.join("|"));
        list.push(Rule {
            name: "place".to_string(),
            re: Regex::new(&pattern).unwrap(),
            validate: None,
        });
    }

    if strict {
        let strict_defs = [
            ("name_any", r"(?i)\bname\s*[:=]\s*[^\n,;]+"),
            ("ip_address", r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
            (
                "uuid",
                r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
            ),
            ("long_number", r"\b\d{6,}\b"),
            ("token_like", r"\b[A-Za-z0-9_\-]{24,}\b"),
            ("possible_name", r"\b\p{Lu}\p{Ll}+ \p{Lu}\p{Ll}+\b"),
            (
                "body_measure",
                r"\b\d{2,3}(?:[.,]\d)? ?(?:cm|kg)\b",
            ),
            (
                "relative",
                r"(?i)\b(?:his|her|my|sein(?:e|er|em|en)?|ihr(?:e|er|em|en)?|mein(?:e|er|em|en)?)\s+(?:mother|father|wife|husband|son|daughter|brother|sister|mutter|vater|frau|mann|sohn|tochter|bruder|schwester)\b",
            ),
        ];
        for (name, pat) in strict_defs {
            list.push(Rule {
                name: name.to_string(),
                re: Regex::new(pat).unwrap(),
                validate: None,
            });
        }
    }
    list
}

/// Remembers which value got which number, for `--numbered`.
/// It lives in memory for one run only and is never written anywhere.
struct Mapper {
    seen: HashMap<(usize, String), usize>,
    next: Vec<usize>,
}

impl Mapper {
    fn new(rule_count: usize) -> Self {
        Mapper {
            seen: HashMap::new(),
            next: vec![0; rule_count],
        }
    }

    fn tag(&mut self, rule_idx: usize, rule_name: &str, matched: &str) -> String {
        // Ignore case and spaces so "DE89 3704 ..." and "de893704..." count as one value.
        let normalised: String = matched.to_lowercase().split_whitespace().collect();
        let key = (rule_idx, normalised);
        let n = match self.seen.get(&key) {
            Some(n) => *n,
            None => {
                self.next[rule_idx] += 1;
                let n = self.next[rule_idx];
                self.seen.insert(key, n);
                n
            }
        };
        format!("[REDACTED:{}_{}]", rule_name, n)
    }
}

#[cfg(test)]
fn redact(text: &str, rules: &[Rule], counts: &mut [usize]) -> String {
    redact_with(text, rules, counts, None)
}

fn redact_with(
    text: &str,
    rules: &[Rule],
    counts: &mut [usize],
    mut mapper: Option<&mut Mapper>,
) -> String {
    let mut out = text.to_string();
    for (i, rule) in rules.iter().enumerate() {
        let (next, n) = apply_rule(rule, &out, |m| match mapper.as_deref_mut() {
            Some(mp) => mp.tag(i, &rule.name, m),
            None => format!("[REDACTED:{}]", rule.name),
        });
        counts[i] += n;
        out = next;
    }
    out
}

fn print_report(rules: &[Rule], counts: &[usize]) {
    eprintln!("--- veil report ---");
    for (i, rule) in rules.iter().enumerate() {
        if counts[i] > 0 {
            eprintln!("{}: {}", rule.name, counts[i]);
        }
    }
}

// ---------- agent hook ----------

const HOOK_CONFIG: &str = r#"{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "veil hook" }
        ]
      }
    ]
  }
}"#;

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Takes the JSON a Claude Code PreToolUse hook receives and returns the JSON
/// that rewrites a Bash command so it runs through `veil run`.
/// Returns Ok(None) when the command should be left alone.
#[cfg(test)]
fn hook_output(
    input: &str,
    exe: &str,
    strict: bool,
    cfg_arg: Option<&str>,
    auto_allow: bool,
) -> Result<Option<String>, String> {
    let extra: &[&str] = if strict { &["--strict"] } else { &[] };
    hook_output_with(input, exe, extra, cfg_arg, auto_allow)
}

fn hook_output_with(
    input: &str,
    exe: &str,
    extra_flags: &[&str],
    cfg_arg: Option<&str>,
    auto_allow: bool,
) -> Result<Option<String>, String> {
    let v: serde_json::Value =
        serde_json::from_str(input).map_err(|e| format!("invalid JSON: {}", e))?;
    if v.get("tool_name").and_then(|t| t.as_str()) != Some("Bash") {
        return Ok(None);
    }
    let tool_input = v
        .get("tool_input")
        .and_then(|t| t.as_object())
        .ok_or("missing tool_input")?;
    let command = tool_input
        .get("command")
        .and_then(|c| c.as_str())
        .ok_or("missing command")?;
    if command.trim().is_empty() {
        return Ok(None);
    }
    let exe_q = shell_quote(exe);
    if command.trim_start().starts_with(&exe_q) {
        return Ok(None); // already wrapped
    }

    let mut wrapped = format!("{} run", exe_q);
    for flag in extra_flags {
        wrapped.push_str(&format!(" {}", flag));
    }
    if let Some(c) = cfg_arg {
        wrapped.push_str(&format!(" --config {}", shell_quote(c)));
    }
    wrapped.push_str(&format!(" -- bash -c {}", shell_quote(command)));

    let mut new_input = tool_input.clone();
    new_input.insert("command".to_string(), serde_json::Value::String(wrapped));
    let decision = if auto_allow { "allow" } else { "ask" };
    let out = serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": "Veil hides personal data in the command output",
            "updatedInput": new_input
        }
    });
    Ok(Some(out.to_string()))
}

fn run_hook(args: &[String], extra_flags: &[&str], cfg_arg: Option<&str>) -> i32 {
    if args.iter().any(|a| a == "--print-config") {
        println!("{}", HOOK_CONFIG);
        eprintln!("Add this to .claude/settings.local.json in your project (merge it with any existing hooks).");
        return 0;
    }
    let auto_allow = args.iter().any(|a| a == "--allow");

    let mut input = String::new();
    if io::stdin().read_to_string(&mut input).is_err() {
        eprintln!("veil hook: could not read the hook input. Blocking the command so nothing is exposed.");
        return 2;
    }
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "veil".to_string());

    match hook_output_with(&input, &exe, extra_flags, cfg_arg, auto_allow) {
        Ok(Some(json)) => {
            println!("{}", json);
            0
        }
        Ok(None) => 0,
        Err(e) => {
            eprintln!("veil hook: {}. Blocking the command so nothing is exposed.", e);
            2
        }
    }
}

// ---------- scan ----------

fn scan_text(text: &str, rules: &[Rule]) -> Vec<Finding> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        // Same order as `redact`: a match is masked before the next rule runs,
        // so one piece of data is never counted twice.
        let mut current = line.to_string();
        for rule in rules {
            let (next, n) = apply_rule(rule, &current, |_| format!("[REDACTED:{}]", rule.name));
            if n > 0 {
                out.push(Finding {
                    line: i + 1,
                    rule: rule.name.clone(),
                    count: n,
                });
                current = next;
            }
        }
    }
    out
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return,
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        out.push(path.to_path_buf());
        return;
    }
    if meta.is_dir() {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if SKIP_DIRS.contains(&name) {
            return;
        }
        let mut entries: Vec<PathBuf> = match fs::read_dir(path) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.path()).collect(),
            Err(_) => return,
        };
        entries.sort();
        for e in entries {
            collect_files(&e, out);
        }
    }
}

fn git_changed_files() -> Result<Vec<PathBuf>, String> {
    let diff = Command::new("git")
        .args(["diff", "--name-only", "--relative", "HEAD"])
        .output()
        .map_err(|e| format!("could not run git: {}", e))?;
    if !diff.status.success() {
        return Err(
            "git diff failed (is this a Git repository with at least one commit?)".to_string(),
        );
    }
    let untracked = Command::new("git")
        .args(["ls-files", "--others", "--exclude-standard"])
        .output()
        .map_err(|e| format!("could not run git: {}", e))?;

    let mut files = Vec::new();
    for out in [diff, untracked] {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let line = line.trim();
            if !line.is_empty() {
                files.push(PathBuf::from(line));
            }
        }
    }
    files.sort();
    files.dedup();
    Ok(files)
}

fn scan_files(files: &[PathBuf], rules: &[Rule]) -> ScanReport {
    let mut report = ScanReport {
        files_scanned: 0,
        files_skipped: 0,
        files_with_findings: 0,
        totals: BTreeMap::new(),
        files: Vec::new(),
    };
    for f in files {
        let unusable = fs::metadata(f)
            .map(|m| m.len() > MAX_FILE_BYTES)
            .unwrap_or(true);
        if unusable {
            report.files_skipped += 1;
            continue;
        }
        let text = match fs::read_to_string(f) {
            Ok(t) => t,
            Err(_) => {
                report.files_skipped += 1;
                continue;
            }
        };
        report.files_scanned += 1;
        let findings = scan_text(&text, rules);
        if findings.is_empty() {
            continue;
        }
        for fd in &findings {
            *report.totals.entry(fd.rule.clone()).or_insert(0) += fd.count;
        }
        report.files_with_findings += 1;
        report.files.push(FileReport {
            path: f.display().to_string(),
            findings,
        });
    }
    report
}

fn format_text(r: &ScanReport) -> String {
    let mut s = format!(
        "veil scan: {} of {} files contain sensitive data ({} skipped)\n",
        r.files_with_findings, r.files_scanned, r.files_skipped
    );
    for f in &r.files {
        s.push_str(&format!("\n{}\n", f.path));
        for fd in &f.findings {
            s.push_str(&format!("  line {}: {} x{}\n", fd.line, fd.rule, fd.count));
        }
    }
    if !r.totals.is_empty() {
        s.push_str("\nTotals:\n");
        for (k, v) in &r.totals {
            s.push_str(&format!("  {}: {}\n", k, v));
        }
    }
    s
}

fn format_markdown(r: &ScanReport) -> String {
    let mut s = String::from("# Veil scan report\n\n");
    s.push_str(&format!(
        "- Files scanned: {}\n- Files skipped: {}\n- Files with findings: {}\n\n",
        r.files_scanned, r.files_skipped, r.files_with_findings
    ));
    if r.totals.is_empty() {
        s.push_str("No sensitive data found.\n");
        return s;
    }
    s.push_str("## Totals\n\n| Type | Count |\n|---|---|\n");
    for (k, v) in &r.totals {
        s.push_str(&format!("| {} | {} |\n", k, v));
    }
    s.push_str("\n## Files\n\n");
    for f in &r.files {
        s.push_str(&format!("### {}\n\n", f.path));
        for fd in &f.findings {
            s.push_str(&format!("- line {}: {} ({})\n", fd.line, fd.rule, fd.count));
        }
        s.push('\n');
    }
    s.push_str("_Veil reports locations and counts only, never the data itself. Pattern matching can miss things._\n");
    s
}

fn run_scan(args: &[String], rules: &[Rule]) -> i32 {
    let mut format = "text".to_string();
    let mut use_git = false;
    let mut paths: Vec<String> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" => {
                if i + 1 < args.len() {
                    format = args[i + 1].clone();
                    i += 1;
                } else {
                    eprintln!("veil: --format needs a value (text, json or md)");
                    return 2;
                }
            }
            "--config" => {
                i += 1; // the value is read in main
            }
            "--git" => use_git = true,
            "--strict" | "--numbered" => {}
            s if s.starts_with("--") => {
                eprintln!("veil: unknown option {}", s);
                return 2;
            }
            s => paths.push(s.to_string()),
        }
        i += 1;
    }

    if !["text", "json", "md", "markdown"].contains(&format.as_str()) {
        eprintln!("veil: unknown format '{}' (use text, json or md)", format);
        return 2;
    }

    let files: Vec<PathBuf> = if use_git {
        match git_changed_files() {
            Ok(f) => f,
            Err(e) => {
                eprintln!("veil: {}", e);
                return 2;
            }
        }
    } else {
        let roots = if paths.is_empty() {
            vec![".".to_string()]
        } else {
            paths
        };
        let mut v = Vec::new();
        for p in &roots {
            let path = Path::new(p);
            if !path.exists() {
                eprintln!("veil: path not found: {}", p);
                return 2;
            }
            collect_files(path, &mut v);
        }
        v
    };

    let report = scan_files(&files, rules);
    let out = match format.as_str() {
        "json" => serde_json::to_string_pretty(&report).unwrap(),
        "md" | "markdown" => format_markdown(&report),
        _ => format_text(&report),
    };
    let _ = writeln!(io::stdout(), "{}", out);
    if report.files_with_findings > 0 {
        1
    } else {
        0
    }
}

// ---------- eval ----------

#[derive(Deserialize)]
struct CorpusLine {
    text: String,
    /// Pieces of the text that must NOT survive cleaning.
    #[serde(default)]
    sensitive: Vec<String>,
    /// Pieces of the text that must still be there after cleaning.
    #[serde(default)]
    keep: Vec<String>,
}

struct EvalResult {
    records: usize,
    sensitive_total: usize,
    sensitive_hidden: usize,
    keep_total: usize,
    keep_kept: usize,
    missed: Vec<(usize, String)>,
    wrongly_hidden: Vec<(usize, String)>,
}

fn evaluate(corpus: &str, rules: &[Rule]) -> Result<EvalResult, String> {
    let mut r = EvalResult {
        records: 0,
        sensitive_total: 0,
        sensitive_hidden: 0,
        keep_total: 0,
        keep_kept: 0,
        missed: Vec::new(),
        wrongly_hidden: Vec::new(),
    };
    for (i, line) in corpus.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let rec: CorpusLine =
            serde_json::from_str(line).map_err(|e| format!("line {}: {}", i + 1, e))?;
        r.records += 1;
        let mut counts = vec![0usize; rules.len()];
        let cleaned = redact_with(&rec.text, rules, &mut counts, None);
        for s in &rec.sensitive {
            r.sensitive_total += 1;
            if cleaned.contains(s.as_str()) {
                r.missed.push((i + 1, s.clone()));
            } else {
                r.sensitive_hidden += 1;
            }
        }
        for k in &rec.keep {
            r.keep_total += 1;
            if cleaned.contains(k.as_str()) {
                r.keep_kept += 1;
            } else {
                r.wrongly_hidden.push((i + 1, k.clone()));
            }
        }
    }
    Ok(r)
}

fn percent(part: usize, total: usize) -> f64 {
    if total == 0 {
        100.0
    } else {
        100.0 * part as f64 / total as f64
    }
}

fn format_eval(r: &EvalResult) -> String {
    let mut s = format!("veil eval: {} test records\n\n", r.records);
    s.push_str(&format!(
        "Sensitive items: {} in total, {} hidden ({:.1}%), {} missed\n",
        r.sensitive_total,
        r.sensitive_hidden,
        percent(r.sensitive_hidden, r.sensitive_total),
        r.missed.len()
    ));
    s.push_str(&format!(
        "Harmless items:  {} in total, {} kept ({:.1}%), {} hidden by mistake\n",
        r.keep_total,
        r.keep_kept,
        percent(r.keep_kept, r.keep_total),
        r.wrongly_hidden.len()
    ));
    if !r.missed.is_empty() {
        s.push_str("\nMissed (should have been hidden):\n");
        for (line, what) in &r.missed {
            s.push_str(&format!("  line {}: {}\n", line, what));
        }
    }
    if !r.wrongly_hidden.is_empty() {
        s.push_str("\nHidden by mistake (should have stayed):\n");
        for (line, what) in &r.wrongly_hidden {
            s.push_str(&format!("  line {}: {}\n", line, what));
        }
    }
    s.push_str("\nThe test file is small and written by hand, so these numbers are a guide, not a guarantee.\n");
    s
}

fn run_eval(args: &[String], rules: &[Rule]) -> i32 {
    let mut path: Option<&str> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => i += 1,
            a if a.starts_with("--") => {}
            a => path = Some(a),
        }
        i += 1;
    }
    let path = match path {
        Some(p) => p,
        None => {
            eprintln!("usage: veil eval CORPUS.jsonl [--strict] [--config FILE]");
            return 2;
        }
    };
    let corpus = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("veil: could not read {}: {}", path, e);
            return 2;
        }
    };
    match evaluate(&corpus, rules) {
        Ok(r) => {
            let _ = write!(io::stdout(), "{}", format_eval(&r));
            0
        }
        Err(e) => {
            eprintln!("veil: bad test file ({})", e);
            2
        }
    }
}

// ---------- main ----------

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sep = args.iter().position(|a| a == "--");
    let flags = match sep {
        Some(p) => &args[..p],
        None => &args[..],
    };

    if flags.iter().any(|a| a == "--help" || a == "-h") {
        print!("{}", USAGE);
        return;
    }
    if flags.iter().any(|a| a == "--version" || a == "-V") {
        println!("veil {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.is_empty() && io::stdin().is_terminal() {
        print!("{}", USAGE);
        return;
    }

    let report = flags.iter().any(|a| a == "--report");
    let strict = flags.iter().any(|a| a == "--strict");
    let numbered = flags.iter().any(|a| a == "--numbered");
    let cfg_arg = flags
        .iter()
        .position(|a| a == "--config")
        .and_then(|i| flags.get(i + 1))
        .map(|s| s.as_str());

    // Hook mode does not read the config itself; the wrapped `veil run` does.
    if args.first().map(|s| s.as_str()) == Some("hook") {
        let mut extra: Vec<&str> = Vec::new();
        if strict {
            extra.push("--strict");
        }
        if numbered {
            extra.push("--numbered");
        }
        exit(run_hook(&args[1..], &extra, cfg_arg));
    }

    let cfg = load_config(cfg_arg.unwrap_or("veil.toml"));
    let rules = build_rules(&cfg, strict);
    let mut counts = vec![0usize; rules.len()];
    let mut mapper = if numbered {
        Some(Mapper::new(rules.len()))
    } else {
        None
    };

    // veil eval CORPUS.jsonl
    if args.first().map(|s| s.as_str()) == Some("eval") {
        exit(run_eval(&args[1..], &rules));
    }

    // Mode 1: veil scan [PATH...] [--git] [--format text|json|md]
    if args.first().map(|s| s.as_str()) == Some("scan") {
        exit(run_scan(&args[1..], &rules));
    }

    // Mode 2: veil run [--report] [--config file] -- <command> [args...]
    if args.first().map(|s| s.as_str()) == Some("run") {
        let cmd_args = match sep {
            Some(p) if p + 1 < args.len() => &args[p + 1..],
            _ => {
                eprintln!("usage: veil run [--report] [--config file] -- <command> [args...]");
                exit(2);
            }
        };
        match Command::new(&cmd_args[0]).args(&cmd_args[1..]).output() {
            Ok(o) => {
                let stdout = String::from_utf8_lossy(&o.stdout);
                let stderr = String::from_utf8_lossy(&o.stderr);
                let _ = write!(
                    io::stdout(),
                    "{}",
                    redact_with(&stdout, &rules, &mut counts, mapper.as_mut())
                );
                eprint!("{}", redact_with(&stderr, &rules, &mut counts, mapper.as_mut()));
                if report {
                    print_report(&rules, &counts);
                }
                exit(o.status.code().unwrap_or(1));
            }
            Err(e) => {
                eprintln!("veil: failed to run {}: {}", cmd_args[0], e);
                exit(127);
            }
        }
    }

    // Mode 3: pipe text in, get clean text out
    let stdin = io::stdin();
    for line in stdin.lock().lines() {
        let line = line.unwrap();
        let cleaned = redact_with(&line, &rules, &mut counts, mapper.as_mut());
        if writeln!(io::stdout(), "{}", cleaned).is_err() {
            break; // the reader closed the pipe, for example `| head`
        }
    }
    if report {
        print_report(&rules, &counts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_rules() -> Vec<Rule> {
        build_rules(&Config::default(), false)
    }

    fn clean(text: &str, rules: &[Rule]) -> String {
        let mut counts = vec![0usize; rules.len()];
        redact(text, rules, &mut counts)
    }

    #[test]
    fn hides_email() {
        assert_eq!(
            clean("mail max@clinic.de", &default_rules()),
            "mail [REDACTED:email]"
        );
    }

    #[test]
    fn hides_iban() {
        assert_eq!(
            clean("IBAN DE89 3704 0044 0532 0130 00 end", &default_rules()),
            "IBAN [REDACTED:iban] end"
        );
    }

    #[test]
    fn hides_insurance_id() {
        assert_eq!(
            clean("insurance A123456789", &default_rules()),
            "insurance [REDACTED:insurance_id]"
        );
    }

    #[test]
    fn hides_dates_in_both_formats() {
        assert_eq!(
            clean("born 12.03.1985 or 1985-03-12", &default_rules()),
            "born [REDACTED:date] or [REDACTED:date]"
        );
    }

    #[test]
    fn hides_phone_number() {
        assert_eq!(
            clean("call +49 170 1234567", &default_rules()),
            "call [REDACTED:phone]"
        );
    }

    #[test]
    fn hides_secrets() {
        assert_eq!(
            clean("db password: hunter2", &default_rules()),
            "db [REDACTED:secret]"
        );
    }

    #[test]
    fn leaves_harmless_text_alone() {
        let text = "build finished in 3.2s, 14 tests passed";
        assert_eq!(clean(text, &default_rules()), text);
    }

    #[test]
    fn names_from_config_are_hidden_as_whole_words_only() {
        let cfg = Config {
            names: vec!["Max".to_string()],
            rules: vec![],
            ..Config::default()
        };
        let rules = build_rules(&cfg, false);
        assert_eq!(
            clean("Patient Max and maximum", &rules),
            "Patient [REDACTED:name] and maximum"
        );
    }

    #[test]
    fn custom_rules_from_config_work() {
        let cfg = Config {
            rules: vec![CustomRule {
                name: "patient_id".to_string(),
                pattern: r"PAT-\d{6}".to_string(),
            }],
            ..Config::default()
        };
        let rules = build_rules(&cfg, false);
        assert_eq!(
            clean("record PAT-123456", &rules),
            "record [REDACTED:patient_id]"
        );
    }

    #[test]
    fn counts_each_match() {
        let rules = default_rules();
        let mut counts = vec![0usize; rules.len()];
        redact("a@b.de and c@d.de", &rules, &mut counts);
        let idx = rules.iter().position(|r| r.name == "email").unwrap();
        assert_eq!(counts[idx], 2);
    }

    #[test]
    fn scan_text_reports_line_numbers_and_types() {
        let findings = scan_text("fine\nmail max@clinic.de\n", &default_rules());
        assert_eq!(
            findings,
            vec![Finding {
                line: 2,
                rule: "email".to_string(),
                count: 1
            }]
        );
    }

    #[test]
    fn scan_counts_the_same_things_run_would_hide() {
        let findings = scan_text("IBAN DE89 3704 0044 0532 0130 00", &default_rules());
        let rules: Vec<&str> = findings.iter().map(|f| f.rule.as_str()).collect();
        assert_eq!(rules, vec!["iban"]);
    }

    #[test]
    fn scan_never_puts_the_data_into_any_report_format() {
        let rules = default_rules();
        let dir = std::env::temp_dir().join(format!("veil-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("patient.txt");
        fs::write(&file, "mail max@clinic.de, born 12.03.1985\n").unwrap();

        let report = scan_files(&[file], &rules);
        assert_eq!(report.files_with_findings, 1);

        let json = serde_json::to_string(&report).unwrap();
        let text = format_text(&report);
        let md = format_markdown(&report);
        for output in [json, text, md] {
            assert!(!output.contains("clinic.de"));
            assert!(!output.contains("1985"));
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn scan_skips_files_that_are_not_text() {
        let rules = default_rules();
        let dir = std::env::temp_dir().join(format!("veil-bin-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("data.bin");
        fs::write(&file, [0xff, 0xfe, 0x00, 0x80]).unwrap();

        let report = scan_files(&[file], &rules);
        assert_eq!(report.files_skipped, 1);
        assert_eq!(report.files_scanned, 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn large_inputs_are_handled_quickly() {
        let rules = default_rules();
        let line = "user max@clinic.de born 12.03.1985 ok\n";
        let big = line.repeat(20_000);
        let start = std::time::Instant::now();
        let out = clean(&big, &rules);
        assert!(!out.contains("clinic.de"));
        assert!(start.elapsed().as_secs() < 5);
    }

    #[test]
    fn strict_mode_hides_more_and_normal_mode_does_not() {
        let strict = build_rules(&Config::default(), true);
        let normal = default_rules();
        let text = "server 192.168.1.20 id 550e8400-e29b-41d4-a716-446655440000 acct 12345678";
        assert_eq!(
            clean(text, &strict),
            "server [REDACTED:ip_address] id [REDACTED:uuid] acct [REDACTED:long_number]"
        );
        assert_eq!(clean(text, &normal), text);
    }

    #[test]
    fn strict_mode_hides_token_like_strings_and_possible_names() {
        let strict = build_rules(&Config::default(), true);
        assert_eq!(
            clean("key a1b2c3d4e5f6g7h8i9j0k1l2m3n4 end", &strict),
            "key [REDACTED:token_like] end"
        );
        assert_eq!(
            clean("contact Anna Müller today", &strict),
            "contact [REDACTED:possible_name] today"
        );
    }

    fn hook_input(tool: &str, command: &str) -> String {
        serde_json::json!({
            "tool_name": tool,
            "tool_input": { "command": command, "description": "demo" }
        })
        .to_string()
    }

    #[test]
    fn hook_rewrites_bash_commands_to_run_through_veil() {
        let out = hook_output(
            &hook_input("Bash", "cat patient.txt"),
            "/usr/bin/veil",
            false,
            None,
            false,
        )
        .unwrap()
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let h = &v["hookSpecificOutput"];
        assert_eq!(h["hookEventName"], "PreToolUse");
        assert_eq!(h["permissionDecision"], "ask");
        assert_eq!(
            h["updatedInput"]["command"],
            "'/usr/bin/veil' run -- bash -c 'cat patient.txt'"
        );
        assert_eq!(h["updatedInput"]["description"], "demo");
    }

    #[test]
    fn hook_passes_strict_and_config_and_allow() {
        let out = hook_output(
            &hook_input("Bash", "ls"),
            "/usr/bin/veil",
            true,
            Some("my rules.toml"),
            true,
        )
        .unwrap()
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "allow");
        assert_eq!(
            v["hookSpecificOutput"]["updatedInput"]["command"],
            "'/usr/bin/veil' run --strict --config 'my rules.toml' -- bash -c 'ls'"
        );
    }

    #[test]
    fn hook_escapes_single_quotes() {
        assert_eq!(shell_quote("echo 'hi'"), "'echo '\\''hi'\\'''");
    }

    #[test]
    fn hook_ignores_other_tools_and_does_not_wrap_twice() {
        assert_eq!(
            hook_output(&hook_input("Read", "x"), "/usr/bin/veil", false, None, false).unwrap(),
            None
        );
        assert_eq!(
            hook_output(
                &hook_input("Bash", "'/usr/bin/veil' run -- bash -c 'ls'"),
                "/usr/bin/veil",
                false,
                None,
                false
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn hook_reports_bad_input_as_an_error() {
        assert!(hook_output("not json", "/usr/bin/veil", false, None, false).is_err());
        assert!(
            hook_output(r#"{"tool_name":"Bash"}"#, "/usr/bin/veil", false, None, false).is_err()
        );
    }

    #[test]
    fn numbered_gives_the_same_value_the_same_number() {
        let rules = default_rules();
        let mut counts = vec![0usize; rules.len()];
        let mut mapper = Mapper::new(rules.len());
        let out = redact_with(
            "a@b.de wrote to c@d.de, then a@b.de again",
            &rules,
            &mut counts,
            Some(&mut mapper),
        );
        assert_eq!(
            out,
            "[REDACTED:email_1] wrote to [REDACTED:email_2], then [REDACTED:email_1] again"
        );
    }

    #[test]
    fn numbering_is_counted_separately_for_each_type() {
        let rules = default_rules();
        let mut counts = vec![0usize; rules.len()];
        let mut mapper = Mapper::new(rules.len());
        let out = redact_with(
            "max@x.de 12.03.1985 other@x.de 13.03.1985",
            &rules,
            &mut counts,
            Some(&mut mapper),
        );
        assert_eq!(
            out,
            "[REDACTED:email_1] [REDACTED:date_1] [REDACTED:email_2] [REDACTED:date_2]"
        );
    }

    #[test]
    fn numbering_ignores_spaces_and_case_so_one_iban_is_one_number() {
        let rules = default_rules();
        let mut counts = vec![0usize; rules.len()];
        let mut mapper = Mapper::new(rules.len());
        let out = redact_with(
            "DE89 3704 0044 0532 0130 00 and DE89370400440532013000",
            &rules,
            &mut counts,
            Some(&mut mapper),
        );
        assert_eq!(out, "[REDACTED:iban_1] and [REDACTED:iban_1]");
    }

    #[test]
    fn numbering_is_shared_between_calls_that_use_the_same_mapper() {
        let rules = default_rules();
        let mut counts = vec![0usize; rules.len()];
        let mut mapper = Mapper::new(rules.len());
        let first = redact_with("a@b.de", &rules, &mut counts, Some(&mut mapper));
        let second = redact_with("x@y.de and a@b.de", &rules, &mut counts, Some(&mut mapper));
        assert_eq!(first, "[REDACTED:email_1]");
        assert_eq!(second, "[REDACTED:email_2] and [REDACTED:email_1]");
    }

    #[test]
    fn without_numbering_the_output_is_unchanged() {
        assert_eq!(
            clean("a@b.de and c@d.de", &default_rules()),
            "[REDACTED:email] and [REDACTED:email]"
        );
    }

    #[test]
    fn numbered_names_ignore_case() {
        let cfg = Config {
            names: vec!["Max".to_string()],
            rules: vec![],
            ..Config::default()
        };
        let rules = build_rules(&cfg, false);
        let mut counts = vec![0usize; rules.len()];
        let mut mapper = Mapper::new(rules.len());
        let out = redact_with("Max met max", &rules, &mut counts, Some(&mut mapper));
        assert_eq!(out, "[REDACTED:name_1] met [REDACTED:name_1]");
    }

    #[test]
    fn hook_passes_the_numbered_flag() {
        let out = hook_output_with(
            &hook_input("Bash", "ls"),
            "/usr/bin/veil",
            &["--strict", "--numbered"],
            None,
            false,
        )
        .unwrap()
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(
            v["hookSpecificOutput"]["updatedInput"]["command"],
            "'/usr/bin/veil' run --strict --numbered -- bash -c 'ls'"
        );
    }

    #[test]
    fn card_numbers_need_a_valid_checksum_unless_strict() {
        let normal = default_rules();
        let strict = build_rules(&Config::default(), true);
        assert_eq!(
            clean("card 4111 1111 1111 1111 ok", &normal),
            "card [REDACTED:credit_card] ok"
        );
        // Wrong checksum: probably not a card, so the default leaves it alone ...
        assert_eq!(
            clean("order 1234 5678 9012 3456 shipped", &normal),
            "order 1234 5678 9012 3456 shipped"
        );
        // ... but strict mode hides everything that has the shape.
        assert_eq!(
            clean("order 1234 5678 9012 3456 shipped", &strict),
            "order [REDACTED:credit_card] shipped"
        );
    }

    #[test]
    fn labelled_names_and_addresses_are_hidden() {
        let rules = default_rules();
        assert_eq!(
            clean("Patient: Sabine Weber, Station 4", &rules),
            "[REDACTED:labelled_name], Station 4"
        );
        assert_eq!(clean("Name: Omar Hassan", &rules), "[REDACTED:name_field]");
        assert_eq!(
            clean("Adresse: Hauptstrasse 12, 94060 Pfarrkirchen", &rules),
            "[REDACTED:labelled_address]"
        );
        assert_eq!(
            clean("Geburtsdatum: 03.11.1990", &rules),
            "[REDACTED:labelled_dob]"
        );
    }

    #[test]
    fn labels_do_not_hide_ordinary_developer_output() {
        let rules = default_rules();
        for text in [
            r#"name = "veil""#,
            "name: veil-test",
            "Address already in use (os error 98)",
            "Patient import finished: 120 records",
        ] {
            assert_eq!(clean(text, &rules), text);
        }
    }

    #[test]
    fn json_fields_are_hidden_by_key() {
        let rules = default_rules();
        assert_eq!(
            clean(r#"{"first_name": "Jonas", "status": "active"}"#, &rules),
            r#"{[REDACTED:json_field], "status": "active"}"#
        );
    }

    #[test]
    fn german_national_phone_numbers_are_hidden() {
        let rules = default_rules();
        assert_eq!(
            clean("Rueckruf unter 0851 1234567 bitte", &rules),
            "Rueckruf unter [REDACTED:phone] bitte"
        );
        assert_eq!(clean("Tel. 089/9876543", &rules), "Tel. [REDACTED:phone]");
    }

    #[test]
    fn strict_mode_also_hides_a_bare_name_label() {
        let strict = build_rules(&Config::default(), true);
        assert_eq!(
            clean("name = veil", &strict),
            "[REDACTED:name_any]"
        );
    }

    fn run_corpus_file(name: &str, strict: bool) -> EvalResult {
        let path = format!("{}/examples/{}", env!("CARGO_MANIFEST_DIR"), name);
        let corpus = fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("create {} first (see the README)", path));
        evaluate(&corpus, &build_rules(&Config::default(), strict)).unwrap()
    }

    #[test]
    fn measured_quality_on_the_test_file_does_not_get_worse() {
        let normal = run_corpus_file("corpus.jsonl", false);
        assert!(percent(normal.sensitive_hidden, normal.sensitive_total) >= 80.0);
        assert!(normal.wrongly_hidden.len() <= 3);

        let strict = run_corpus_file("corpus.jsonl", true);
        assert!(percent(strict.sensitive_hidden, strict.sensitive_total) >= 90.0);
        assert!(strict.wrongly_hidden.len() <= 8);
        // strict mode must hide at least as many sensitive items as the default
        assert!(strict.sensitive_hidden >= normal.sensitive_hidden);
    }

    #[test]
    fn measured_quality_on_the_untouched_holdout_file_does_not_get_worse() {
        // holdout.jsonl was written before the rules were checked against it
        // and the rules were never tuned to it.
        let normal = run_corpus_file("holdout.jsonl", false);
        assert!(percent(normal.sensitive_hidden, normal.sensitive_total) >= 55.0);
        assert!(normal.wrongly_hidden.is_empty());

        let strict = run_corpus_file("holdout.jsonl", true);
        assert!(percent(strict.sensitive_hidden, strict.sensitive_total) >= 78.0);
        assert!(strict.wrongly_hidden.is_empty());
    }

    #[test]
    fn diagnoses_from_the_built_in_list_are_hidden() {
        assert_eq!(
            clean("Der Patient klagt ueber Diabetes Typ 2", &default_rules()),
            "Der Patient klagt ueber [REDACTED:diagnosis] Typ 2"
        );
        // a word that only contains a diagnosis is left alone
        assert_eq!(clean("cancelled", &default_rules()), "cancelled");
    }

    #[test]
    fn places_from_config_are_hidden() {
        let cfg = Config {
            places: vec!["Straubing".to_string()],
            ..Config::default()
        };
        let rules = build_rules(&cfg, false);
        assert_eq!(
            clean("lives in Straubing", &rules),
            "lives in [REDACTED:place]"
        );
    }

    #[test]
    fn strict_mode_hides_body_measurements_and_relatives() {
        let strict = build_rules(&Config::default(), true);
        assert_eq!(
            clean("Height 190 cm, weight 100 kg", &strict),
            "Height [REDACTED:body_measure], weight [REDACTED:body_measure]"
        );
        assert_eq!(
            clean("visited his mother", &strict),
            "visited [REDACTED:relative]"
        );
        // normal mode leaves both alone
        let text = "Height 190 cm and his mother";
        assert_eq!(clean(text, &default_rules()), text);
    }
}
