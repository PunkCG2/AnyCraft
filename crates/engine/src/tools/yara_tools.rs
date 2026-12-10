//! YARA rule scanning, run as an external program (`yara`, never linked, never downloaded by this
//! tool): the caller supplies the rule files, the scan reports which rules match a file, with
//! their tags, metadata and the offsets of the strings that matched. The record is bound to the
//! SHA-256 of the scanned file and of every rule file, so a result can be tied to the exact rules.
//! No rules are bundled.

use super::external_disasm_tools::locate;
use super::native_common::spec;
use super::static_input::{builder, default_max, load, load_path};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, ErrorCode, Limitation, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub fn specs() -> Vec<ToolSpec> {
    vec![spec(
        "formats_yara_scan",
        "Scan a file with YARA rules",
        "Scan a file (absolute path or the active target) with YARA rule files you supply in rule_paths (up to 16; no rules are bundled and nothing is downloaded), using the installed `yara` program (Settings → Engines, the engine store or PATH). Returns the matching rules with their tags and metadata and, unless include_strings is false, the offset and a preview of each string that matched (at most max_matches records in all; the rest are counted). The record carries the SHA-256 of the file and of each rule file. A rule file that does not compile is refused as bad input naming that file. Each rule file is compiled and run on its own, so rules of different files do not see each other (an `include` of another file is read by yara but that file is not hashed). The scan is limited to timeout_seconds and the output is capped. Needs the optional yara engine.",
        "Check whether a file matches malware or pattern rules you provide.",
        Toolset::Formats,
        Effects::LAUNCHES_PROCESS,
        Requires::Engine("yara"),
        schema_of::<Params>,
        formats_yara_scan,
    )]
}

fn d_max() -> usize {
    200
}
fn d_timeout() -> u64 {
    60
}
fn d_true() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Params {
    /// Absolute path of the file to scan; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Absolute paths of YARA rule files (source form, `.yar`), 1 to 16, each at most 4 MiB. Rules
    /// are never bundled or fetched: you supply them.
    pub rule_paths: Vec<String>,
    /// Most matched-string records returned in all (1..=10000, default 200); the rest are counted.
    #[serde(default = "d_max")]
    pub max_matches: usize,
    /// List the strings that matched (offset and a preview). False runs a lighter scan with rule names, tags and metadata only.
    #[serde(default = "d_true")]
    pub include_strings: bool,
    /// Stop scanning after this many seconds (1..=600, default 60).
    #[serde(default = "d_timeout")]
    pub timeout_seconds: u64,
}

const MAX_RULE_FILES: usize = 16;
const MAX_RULE_BYTES: u64 = 4 << 20;
const MAX_RULES_LISTED: usize = 1000;
const STDOUT_CAP: usize = 32 << 20;
const PREVIEW: usize = 200;

// ---------------------------------------------------------------------------------------------
// Reading yara's output

#[derive(Debug, Clone, PartialEq)]
pub struct StringHit {
    pub offset: u64,
    pub identifier: String,
    /// Match length, when yara printed it (`-L`).
    pub length: Option<u64>,
    /// What yara printed for the data: text as is, or hex bytes, cut short by yara.
    pub preview: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuleMatch {
    pub rule: String,
    pub tags: Vec<String>,
    pub meta: Map<String, Value>,
    /// The file name yara printed after the rule.
    pub file: String,
    pub strings: Vec<StringHit>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Parsed {
    pub matches: Vec<RuleMatch>,
    /// Lines that were neither a rule line nor a string line.
    pub unparsed: usize,
}

/// `[ ... ]` at the start of `s`: its inside and what follows. Quotes inside may hold a `]`.
fn take_bracket(s: &str) -> Option<(&str, &str)> {
    let body = s.strip_prefix('[')?;
    let (mut quoted, mut escaped) = (false, false);
    for (i, c) in body.char_indices() {
        match (quoted, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (_, false, '"') => quoted = !quoted,
            (false, _, ']') => return Some((body.get(..i)?, body.get(i + 1..)?)),
            _ => {}
        }
    }
    None
}

/// Split on commas outside quotes.
fn split_top(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut quoted, mut escaped, mut from) = (false, false, 0usize);
    for (i, c) in s.char_indices() {
        match (quoted, escaped, c) {
            (true, true, _) => escaped = false,
            (true, false, '\\') => escaped = true,
            (_, false, '"') => quoted = !quoted,
            (false, _, ',') => {
                out.push(s.get(from..i).unwrap_or(""));
                from = i + 1;
            }
            _ => {}
        }
    }
    out.push(s.get(from..).unwrap_or(""));
    out
}

fn unquote(v: &str) -> String {
    let inner = v.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or(v);
    let mut out = String::new();
    let mut it = inner.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some(o) => out.push(o),
            None => {}
        }
    }
    out
}

fn parse_meta(inner: &str) -> Map<String, Value> {
    let mut m = Map::new();
    for part in split_top(inner) {
        let Some((k, v)) = part.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        if k.is_empty() {
            continue;
        }
        let val = if v.starts_with('"') {
            json!(unquote(v))
        } else if v == "true" || v == "false" {
            json!(v == "true")
        } else if let Ok(n) = v.parse::<i64>() {
            json!(n)
        } else {
            json!(v)
        };
        m.insert(k.to_string(), val);
    }
    m
}

/// `0x1b:$a: text` or `0x1b:5:$a: text` (with the length column).
fn parse_string_line(line: &str) -> Option<StringHit> {
    let rest = line.strip_prefix("0x")?;
    let (off, rest) = rest.split_once(':')?;
    let offset = u64::from_str_radix(off, 16).ok()?;
    let (length, rest) = match rest.split_once(':') {
        Some((n, after)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => (n.parse().ok(), after),
        _ => (None, rest),
    };
    let (identifier, data) = rest.split_once(':')?;
    if !identifier.starts_with('$') {
        return None;
    }
    let data = data.strip_prefix(' ').unwrap_or(data);
    let preview = data.get(..data.floor_char_boundary(PREVIEW)).unwrap_or("").to_string();
    Some(StringHit { offset, identifier: identifier.to_string(), length, preview })
}

/// A rule line printed with `-g -m`: `name [tags] [meta] file`.
fn parse_rule_line(line: &str) -> Option<RuleMatch> {
    let (rule, rest) = line.split_once(' ')?;
    if rule.is_empty() || rule.contains(['[', ']', ':']) {
        return None;
    }
    let (tags, rest) = take_bracket(rest.trim_start())?;
    let (meta, rest) = take_bracket(rest.trim_start())?;
    let tags = tags.split(',').map(str::trim).filter(|t| !t.is_empty()).map(String::from).collect();
    Some(RuleMatch { rule: rule.to_string(), tags, meta: parse_meta(meta), file: rest.trim().to_string(), strings: Vec::new() })
}

/// Parse what `yara -g -m [-s]` printed to stdout.
pub fn parse_output(text: &str) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with("0x") {
            match (parse_string_line(line), out.matches.last_mut()) {
                (Some(h), Some(m)) => m.strings.push(h),
                _ => out.unparsed += 1,
            }
        } else if let Some(m) = parse_rule_line(line) {
            out.matches.push(m);
        } else {
            out.unparsed += 1;
        }
    }
    out
}

/// What went wrong, from yara's stderr when it exited with an error.
#[derive(Debug, PartialEq)]
pub enum Failure {
    /// The rule file does not compile: yara's own error lines.
    Compile(Vec<String>),
    Timeout,
    Other,
}

pub fn classify_failure(stderr: &str) -> Failure {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("timeout") || lower.contains("timed out") {
        return Failure::Timeout;
    }
    let errors: Vec<String> = stderr
        .lines()
        .map(str::trim)
        .filter(|l| {
            let l = l.to_ascii_lowercase();
            (l.starts_with("error") || l.contains(": error") || l.contains("): ")) && !l.contains("scanning") && !l.contains("could not open file")
        })
        .take(10)
        .map(String::from)
        .collect();
    if errors.is_empty() { Failure::Other } else { Failure::Compile(errors) }
}

// ---------------------------------------------------------------------------------------------
// The tool

struct RuleFile {
    path: PathBuf,
    name: String,
    sha256: String,
    bytes: usize,
}

fn native_arg(p: &Path) -> String {
    // yara on Windows reads a path with `/` as nothing at all.
    if cfg!(windows) { p.display().to_string().replace('/', "\\") } else { p.display().to_string() }
}

fn yara_args(rule: &Path, file: &Path, strings: bool, timeout: u64) -> Vec<String> {
    let mut a: Vec<String> = vec!["-g".into(), "-m".into()];
    if strings {
        a.push("-s".into());
    }
    a.extend(["-a".into(), timeout.to_string(), native_arg(rule), native_arg(file)]);
    a
}

fn yara_version(ctx: &Ctx<'_>, exe: &Path) -> Option<String> {
    let cancel = ctx.cancel.clone();
    let out = craft_anything_platform::Process::new(exe)
        .arg("--version")
        .timeout(Duration::from_secs(20))
        .stdout_cap(4 << 10)
        .stderr_cap(4 << 10)
        .cancel_when(move || cancel.is_cancelled())
        .label("yara")
        .run()
        .ok()?;
    out.success.then(|| out.stdout_text().trim().to_string()).filter(|v| !v.is_empty())
}

fn formats_yara_scan(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: Params = parse_params(params)?;
    if p.rule_paths.is_empty() || p.rule_paths.len() > MAX_RULE_FILES {
        return Err(ToolError::invalid(format!("rule_paths takes 1 to {MAX_RULE_FILES} absolute paths of YARA rule files"))
            .with_remediation("This tool bundles no rules and downloads none: pass your own .yar files."));
    }
    if !(1..=10_000).contains(&p.max_matches) {
        return Err(ToolError::invalid("max_matches must be 1..=10000"));
    }
    if !(1..=600).contains(&p.timeout_seconds) {
        return Err(ToolError::invalid("timeout_seconds must be 1..=600"));
    }
    let input = load(ctx, p.path.as_deref(), default_max(ctx))?;
    let mut rules: Vec<RuleFile> = Vec::new();
    for rp in &p.rule_paths {
        let r = load_path(rp, MAX_RULE_BYTES).map_err(|e| ToolError::new(e.code, format!("rule file {rp}: {}", e.message)))?;
        if rules.iter().any(|x| x.path == r.path) {
            continue;
        }
        rules.push(RuleFile { path: r.path, name: r.name, sha256: r.subject.sha256.unwrap_or_default(), bytes: r.bytes.len() });
    }
    let exe = locate(ctx, "yara")?;
    let version = yara_version(ctx, &exe);

    let mut per_file: Vec<Value> = Vec::new();
    let mut all: Vec<(usize, RuleMatch)> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut unparsed = 0usize;
    let mut truncated = false;
    for (i, rf) in rules.iter().enumerate() {
        ctx.report(None, format!("Scanning {} with {} ({}/{})", input.name, rf.name, i + 1, rules.len()));
        let args = yara_args(&rf.path, &input.path, p.include_strings, p.timeout_seconds);
        let cancel = ctx.cancel.clone();
        let out = craft_anything_platform::Process::new(&exe)
            .args(&args)
            .timeout(Duration::from_secs(p.timeout_seconds + 30))
            .stdout_cap(STDOUT_CAP)
            .stderr_cap(1 << 20)
            .cancel_when(move || cancel.is_cancelled())
            .label("yara")
            .run()?;
        let stderr = out.stderr_text();
        if !out.success {
            return Err(match classify_failure(&stderr) {
                Failure::Compile(lines) => {
                    ToolError::new(ErrorCode::BadInput, format!("The rule file {} ({}) did not compile: {}", rf.name, rf.path.display(), lines.join(" | ")))
                        .with_remediation("Fix the rule file (yara's own message is above) and try again; other rule files were not scanned.")
                }
                Failure::Timeout => {
                    ToolError::new(ErrorCode::TimedOut, format!("Scanning {} with {} did not finish in {} s.", input.name, rf.name, p.timeout_seconds))
                        .with_remediation("Raise timeout_seconds, simplify the rules, or scan a smaller file.")
                }
                Failure::Other => craft_anything_platform::process::nonzero_error("yara", &out),
            });
        }
        warnings.extend(stderr.lines().map(str::trim).filter(|l| l.to_ascii_lowercase().starts_with("warning")).map(String::from));
        let mut text = out.stdout_text();
        if out.stdout_truncated {
            truncated = true;
            // The last line may be cut in the middle.
            if let Some(cut) = text.rfind('\n') {
                text.truncate(cut);
            }
        }
        let parsed = parse_output(&text);
        unparsed += parsed.unparsed;
        per_file.push(json!({"path": rf.path, "name": rf.name, "sha256": rf.sha256, "bytes": rf.bytes, "matched_rules": parsed.matches.len()}));
        all.extend(parsed.matches.into_iter().map(|m| (i, m)));
    }
    warnings.truncate(20);

    // Bound the records: rules up to MAX_RULES_LISTED, string records up to max_matches in all.
    let strings_total: usize = all.iter().map(|(_, m)| m.strings.len()).sum();
    let mut budget = p.max_matches;
    let mut rendered = Vec::new();
    for (i, m) in all.iter().take(MAX_RULES_LISTED) {
        let take = m.strings.len().min(budget);
        budget -= take;
        let rf = &rules[*i];
        rendered.push(json!({
            "rule": m.rule,
            "rule_file": rf.name,
            "rule_file_sha256": rf.sha256,
            "tags": m.tags,
            "meta": m.meta,
            "strings_total": m.strings.len(),
            "strings_listed": take,
            "strings": m.strings.iter().take(take).map(|h| json!({
                "identifier": h.identifier, "offset": h.offset, "offset_hex": format!("{:#x}", h.offset), "length": h.length, "preview": h.preview,
            })).collect::<Vec<_>>(),
        }));
    }
    let listed = p.max_matches - budget;
    let rules_omitted = all.len().saturating_sub(MAX_RULES_LISTED);

    let mut lims = vec![
        Limitation::new(
            "engine_output",
            "Results are what the installed yara program printed, read as text; Craft Anything does not check them and its output format can differ between versions. Previews are yara's own and are cut short.",
        ),
        Limitation::new(
            "rules_not_ours",
            "The rules are yours: a match says a rule's conditions held, not that the file is what the rule's name or metadata claim.",
        ),
        Limitation::new("no_includes_hash", "A rule file that includes another file reads it, but only the files in rule_paths are hashed."),
    ];
    if strings_total > listed {
        lims.push(Limitation::new(
            "matches_capped",
            format!("{} of {strings_total} matched-string record(s) are listed (max_matches={}); the rest are counted only.", listed, p.max_matches),
        ));
    }
    if rules_omitted > 0 {
        lims.push(Limitation::new("rules_capped", format!("{rules_omitted} matching rule(s) beyond the first {MAX_RULES_LISTED} are not listed.")));
    }
    if truncated {
        lims.push(Limitation::new(
            "output_capped",
            "yara printed more than 32 MiB for one rule file; the rest was cut off. Lower the number of strings the rules match, or set include_strings=false.",
        ));
    }
    if unparsed > 0 {
        lims.push(Limitation::new("lines_not_understood", format!("{unparsed} output line(s) did not look like a rule or a string match and were left out.")));
    }
    if !p.include_strings {
        lims.push(Limitation::new("strings_not_requested", "include_strings=false: matching rules are listed without their matched strings."));
    }
    let summary = if all.is_empty() {
        format!("{}: no rule matched ({} rule file(s) scanned).", input.name, rules.len())
    } else {
        format!(
            "{}: {} rule match(es) from {} rule file(s): {}{}.",
            input.name,
            all.len(),
            rules.len(),
            all.iter().take(8).map(|(_, m)| m.rule.as_str()).collect::<Vec<_>>().join(", "),
            if all.len() > 8 { ", ..." } else { "" }
        )
    };
    let rule_params: Vec<Value> = rules.iter().map(|r| json!({"path": r.path, "sha256": r.sha256})).collect();
    let ev = builder(
        ctx,
        "formats_yara_scan",
        input.subject.clone(),
        json!({"path": p.path, "rule_files": rule_params, "max_matches": p.max_matches, "include_strings": p.include_strings, "timeout_seconds": p.timeout_seconds}),
    )
    .result(json!({
        "file": {"path": input.path, "sha256": input.subject.sha256, "size": input.bytes.len()},
        "engine": {"path": exe, "version": version},
        "rule_files": per_file,
        "rules_matched": all.len(),
        "matches": rendered,
        "string_matches_total": strings_total,
        "string_matches_listed": listed,
        "string_matches_not_listed": strings_total - listed,
        "warnings": warnings,
        "lines_not_understood": unparsed,
    }))
    .summary(summary)
    .confidence(Confidence::Observed)
    .authority(Authority::OurRun)
    .limitations(lims)
    .coverage(Coverage::complete(rules.len() as u64))
    .engine("yara", version.clone())
    .build()?;
    Ok(ToolOutput::evidence(ev))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};

    /// Text written to look like `yara -g -m -s` output; it is our own sample, not recorded from a rule set of anyone's.
    const SAMPLE: &str = "\
demo_text [family,demo] [author=\"Some One\",score=7,live=true,note=\"a ] bracket, and a comma\"] C:\\samples\\a.bin\n\
0x10:$greeting: hello world\n\
0x2a:$greeting: hello again\n\
0x80:$hex1: 4d 5a 90 00 03 00 00 00 04 00 00 00 ff ff ...\n\
no_strings_rule [] [] C:\\samples\\a.bin\n\
other [tagged] [version=2] /tmp/a.bin\n\
0x1f4:12:$a_1: sample text\n\
unexpected line the tool does not know\n\
";

    #[test]
    fn reads_rule_lines_tags_metadata_and_strings() {
        let p = parse_output(SAMPLE);
        assert_eq!(p.matches.len(), 3);
        assert_eq!(p.unparsed, 1);
        let a = &p.matches[0];
        assert_eq!(a.rule, "demo_text");
        assert_eq!(a.tags, ["family", "demo"]);
        assert_eq!(a.meta["author"], "Some One");
        assert_eq!(a.meta["score"], 7);
        assert_eq!(a.meta["live"], true);
        assert_eq!(a.meta["note"], "a ] bracket, and a comma");
        assert_eq!(a.file, "C:\\samples\\a.bin");
        assert_eq!(a.strings.len(), 3);
        assert_eq!((a.strings[1].offset, a.strings[1].identifier.as_str()), (0x2a, "$greeting"));
        assert!(a.strings[2].preview.starts_with("4d 5a"));
        let b = &p.matches[1];
        assert!(b.tags.is_empty() && b.meta.is_empty() && b.strings.is_empty());
        let c = &p.matches[2];
        assert_eq!(c.meta["version"], 2);
        assert_eq!((c.strings[0].offset, c.strings[0].length), (0x1f4, Some(12)), "the optional length column");
    }

    #[test]
    fn a_string_line_before_any_rule_is_not_attached_to_nothing() {
        let p = parse_output("0x1:$a: x\n");
        assert!(p.matches.is_empty());
        assert_eq!(p.unparsed, 1);
    }

    #[test]
    fn stderr_is_sorted_into_compile_errors_timeouts_and_the_rest() {
        match classify_failure("error: rules.yar(3): syntax error, unexpected identifier\n") {
            Failure::Compile(l) => assert!(l[0].contains("rules.yar(3)")),
            other => panic!("{other:?}"),
        }
        assert_eq!(classify_failure("error scanning a.bin: scanning timed out\n"), Failure::Timeout);
        assert_eq!(classify_failure("error: could not open file a.bin\n"), Failure::Other);
        assert_eq!(classify_failure(""), Failure::Other);
    }

    #[test]
    fn arguments_put_the_rule_before_the_file_and_ask_for_strings_only_when_wanted() {
        let with = yara_args(Path::new("/r/a.yar"), Path::new("/f/x.bin"), true, 30);
        let without = yara_args(Path::new("/r/a.yar"), Path::new("/f/x.bin"), false, 30);
        assert!(with.contains(&"-s".to_string()) && !without.contains(&"-s".to_string()));
        for a in [&with, &without] {
            let rule = a.iter().position(|x| x.contains("a.yar")).unwrap();
            let file = a.iter().position(|x| x.contains("x.bin")).unwrap();
            assert!(rule < file && file == a.len() - 1);
        }
    }

    #[test]
    fn without_yara_the_tool_says_so_and_names_the_fix() {
        let e = Engine::new(crate::testing::session());
        let rules = craft_anything_testkit::temp_file("r.yar", b"rule a { condition: true }");
        let f = craft_anything_testkit::temp_file("t.bin", b"data");
        let err = e.call("formats_yara_scan", json!({"path": f, "rule_paths": [rules]}), CallOptions::new(Caller::Mcp)).unwrap_err();
        assert_eq!(err.code, ErrorCode::EngineMissing);
        assert!(err.message.to_ascii_lowercase().contains("yara"), "{}", err.message);
        assert!(err.remediation.is_some());
    }

    #[test]
    fn bad_requests_are_refused_before_yara_runs() {
        let mut s = crate::testing::session();
        let stand_in = craft_anything_testkit::temp_file("yara64.exe", b"");
        s.settings.engines.tools.yara = Some(stand_in);
        let e = Engine::new(s);
        let rules = craft_anything_testkit::temp_file("r.yar", b"rule a { condition: true }");
        let f = craft_anything_testkit::temp_file("t.bin", b"data");
        let call = |v: Value| e.call("formats_yara_scan", v, CallOptions::new(Caller::Mcp)).unwrap_err().message;
        assert!(call(json!({"path": f, "rule_paths": []})).contains("rule_paths"));
        assert!(call(json!({"path": f, "rule_paths": ["relative.yar"]})).contains("relative.yar"));
        assert!(call(json!({"path": f, "rule_paths": [rules], "max_matches": 0})).contains("max_matches"));
        assert!(call(json!({"path": f, "rule_paths": [rules], "timeout_seconds": 100000})).contains("timeout_seconds"));
        let missing = f.with_file_name("absent.yar");
        assert!(call(json!({"path": f, "rule_paths": [missing]})).contains("absent.yar"));
    }
}
