//! Apple `.ips` crash reports (crash type 309): a one-line JSON header followed by a JSON body.
//! Read statically: no symbolication, no dSYM, nothing is looked up. Other report types (stackshots,
//! spin and hang reports) are refused rather than half-read.

use crate::FormatError;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_threads: usize,
    pub max_frames: usize,
    pub max_images: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_threads: 256, max_frames: 512, max_images: 2000 }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Frame {
    pub index: usize,
    pub image_index: Option<u64>,
    pub image: Option<String>,
    pub image_uuid: Option<String>,
    pub image_offset: Option<u64>,
    /// Image base plus offset, when both are in the report.
    pub address: Option<String>,
    pub symbol: Option<String>,
    pub symbol_offset: Option<u64>,
    pub source_file: Option<String>,
    pub source_line: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Thread {
    pub index: usize,
    pub id: Option<u64>,
    pub name: Option<String>,
    pub queue: Option<String>,
    pub crashed: bool,
    pub frame_count: usize,
    pub frames: Vec<Frame>,
    pub frames_truncated: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Image {
    pub index: usize,
    pub name: Option<String>,
    pub path: Option<String>,
    pub uuid: Option<String>,
    pub arch: Option<String>,
    pub base: Option<String>,
    pub size: Option<u64>,
    pub source: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub bug_type: String,
    pub app_name: Option<String>,
    pub app_version: Option<String>,
    pub app_build: Option<String>,
    pub bundle_id: Option<String>,
    pub os_version: Option<String>,
    pub platform: Option<String>,
    pub incident_id: Option<String>,
    pub timestamp: Option<String>,
    pub process: Value,
    pub exception: Value,
    pub termination: Value,
    pub faulting_thread: Option<usize>,
    pub threads: Vec<Thread>,
    pub total_threads: usize,
    pub images: Vec<Image>,
    pub total_images: usize,
    /// Registers of the faulting thread as written in the report (values in hex).
    pub crashed_registers: BTreeMap<String, String>,
    pub issues: Vec<String>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(Value::as_str).map(str::to_string)
}

fn num(v: &Value, k: &str) -> Option<u64> {
    v.get(k).and_then(Value::as_u64)
}

fn parse_json_prefix(text: &str) -> Result<(Value, &str), FormatError> {
    let mut de = serde_json::Deserializer::from_str(text).into_iter::<Value>();
    let first = de
        .next()
        .ok_or_else(|| FormatError::Truncated("the report is empty".into()))?
        .map_err(|e| FormatError::Malformed(format!("the header isn't JSON: {e}")))?;
    let used = de.byte_offset();
    Ok((first, text.get(used..).unwrap_or("")))
}

/// Read a report.
pub fn parse(data: &[u8], limits: Limits) -> Result<Report, FormatError> {
    let text = std::str::from_utf8(data).map_err(|_| FormatError::Malformed("the report isn't UTF-8 text".into()))?;
    let text = text.trim_start_matches('\u{feff}').trim_start();
    let (header, rest) = parse_json_prefix(text)?;
    if !header.is_object() {
        return Err(FormatError::Unsupported("the first JSON value isn't an object, so this isn't an .ips report".into()));
    }
    let bug_type = s(&header, "bug_type").unwrap_or_default();
    if bug_type != "309" {
        return Err(FormatError::Unsupported(format!(
            "bug_type {bug_type:?}: only crash reports (type 309) are read; other .ips kinds, such as stackshots, give no crash result"
        )));
    }
    if rest.trim().is_empty() {
        return Err(FormatError::Truncated("the report has a header but no body".into()));
    }
    let body: Value = serde_json::from_str(rest.trim()).map_err(|e| FormatError::Malformed(format!("the body isn't complete JSON: {e}")))?;
    let mut issues = Vec::new();

    let mut images = Vec::new();
    let used = body.get("usedImages").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    for (i, im) in used.iter().enumerate().take(limits.max_images) {
        images.push(Image {
            index: i,
            name: s(im, "name"),
            path: s(im, "path"),
            uuid: s(im, "uuid"),
            arch: s(im, "arch"),
            base: num(im, "base").map(|b| format!("{b:#x}")),
            size: num(im, "size"),
            source: s(im, "source"),
        });
    }
    if used.len() > images.len() {
        issues.push(format!("{} of {} images listed (limit)", images.len(), used.len()));
    }

    let faulting_thread = num(&body, "faultingThread").map(|n| n as usize);
    let raw_threads = body.get("threads").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
    let mut threads = Vec::new();
    let mut crashed_registers = BTreeMap::new();
    for (ti, t) in raw_threads.iter().enumerate() {
        let crashed = t.get("triggered").and_then(Value::as_bool).unwrap_or(false) || faulting_thread == Some(ti);
        if crashed && let Some(state) = t.get("threadState").and_then(Value::as_object) {
            for (k, v) in state {
                if let Some(arr) = v.as_array().filter(|_| k == "x") {
                    for (i, r) in arr.iter().enumerate() {
                        if let Some(n) = num(r, "value") {
                            crashed_registers.insert(format!("x{i}"), format!("{n:#x}"));
                        }
                    }
                } else if let Some(n) = num(v, "value") {
                    crashed_registers.insert(k.clone(), format!("{n:#x}"));
                }
            }
        }
        if threads.len() >= limits.max_threads {
            continue;
        }
        let raw_frames = t.get("frames").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
        let frames: Vec<Frame> = raw_frames
            .iter()
            .enumerate()
            .take(limits.max_frames)
            .map(|(fi, f)| {
                let image_index = num(f, "imageIndex");
                let image = image_index.and_then(|i| usize::try_from(i).ok()).and_then(|i| used.get(i));
                let off = num(f, "imageOffset");
                let base = image.and_then(|im| num(im, "base"));
                Frame {
                    index: fi,
                    image_index,
                    image: image.and_then(|im| s(im, "name")),
                    image_uuid: image.and_then(|im| s(im, "uuid")),
                    image_offset: off,
                    address: base.zip(off).and_then(|(b, o)| b.checked_add(o)).map(|a| format!("{a:#x}")),
                    symbol: s(f, "symbol"),
                    symbol_offset: num(f, "symbolLocation"),
                    source_file: s(f, "sourceFile"),
                    source_line: num(f, "sourceLine"),
                }
            })
            .collect();
        threads.push(Thread {
            index: ti,
            id: num(t, "id"),
            name: s(t, "name"),
            queue: s(t, "queue"),
            crashed,
            frame_count: raw_frames.len(),
            frames_truncated: raw_frames.len() > frames.len(),
            frames,
        });
    }
    if raw_threads.len() > threads.len() {
        issues.push(format!("{} of {} threads listed (limit)", threads.len(), raw_threads.len()));
    }
    if raw_threads.is_empty() {
        issues.push("the report has no threads array".into());
    }
    let bundle = body.get("bundleInfo");
    let os = body.get("osVersion");
    Ok(Report {
        bug_type,
        app_name: s(&header, "app_name").or_else(|| s(&body, "procName")),
        app_version: bundle.and_then(|b| s(b, "CFBundleShortVersionString")).or_else(|| s(&header, "app_version")),
        app_build: bundle.and_then(|b| s(b, "CFBundleVersion")).or_else(|| s(&header, "build_version")),
        bundle_id: bundle.and_then(|b| s(b, "CFBundleIdentifier")).or_else(|| s(&header, "bundleID")),
        os_version: s(&header, "os_version").or_else(|| os.and_then(|o| s(o, "train"))),
        platform: s(&header, "platform").or_else(|| num(&header, "platform").map(|p| p.to_string())),
        incident_id: s(&header, "incident_id").or_else(|| s(&body, "incident")),
        timestamp: s(&header, "timestamp").or_else(|| s(&body, "captureTime")),
        process: serde_json::json!({
            "name": s(&body, "procName"), "path": s(&body, "procPath"), "pid": num(&body, "pid"),
            "launch_time": s(&body, "procLaunch"), "cpu_type": s(&body, "cpuType"), "translated": body.get("translated"),
            "parent_name": s(&body, "parentProc"), "parent_pid": num(&body, "parentPid"), "role": s(&body, "procRole"),
        }),
        exception: body.get("exception").cloned().unwrap_or(Value::Null),
        termination: body.get("termination").cloned().unwrap_or(Value::Null),
        faulting_thread,
        threads,
        total_threads: raw_threads.len(),
        images,
        total_images: used.len(),
        crashed_registers,
        issues,
    })
}

#[cfg(test)]
pub(crate) fn sample() -> Vec<u8> {
    let header = serde_json::json!({"app_name":"Demo","bug_type":"309","os_version":"macOS 14.1","incident_id":"ABC","bundleID":"com.example.demo"});
    let body = serde_json::json!({
    "procName":"Demo","pid":42,"faultingThread":1,
    "bundleInfo":{"CFBundleShortVersionString":"1.2","CFBundleVersion":"34","CFBundleIdentifier":"com.example.demo"},
    "exception":{"type":"EXC_BAD_ACCESS","signal":"SIGSEGV","codes":"0x1, 0x0"},
    "termination":{"namespace":"SIGNAL","indicator":"Segmentation fault: 11"},
    "usedImages":[{"name":"Demo","base":4096,"size":8192,"uuid":"u-1","arch":"arm64","path":"/Apps/Demo"},{"name":"libsystem","base":65536,"size":100,"uuid":"u-2"}],
    "threads":[
        {"id":1,"name":"main","frames":[{"imageIndex":1,"imageOffset":16}]},
        {"id":2,"triggered":true,"queue":"com.apple.q","frames":[{"imageIndex":0,"imageOffset":32,"symbol":"crash","symbolLocation":4},{"imageIndex":1,"imageOffset":8}],
         "threadState":{"x":[{"value":5},{"value":6}],"pc":{"value":4128}}}
    ]});
    format!("{header}\n{body}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crash_thread_frames_resolve_to_images_and_addresses() {
        let r = parse(&sample(), Limits::default()).unwrap();
        assert_eq!(r.app_version.as_deref(), Some("1.2"));
        assert_eq!(r.faulting_thread, Some(1));
        let t = r.threads.iter().find(|t| t.crashed).unwrap();
        assert_eq!(t.index, 1);
        assert_eq!(t.frames[0].image.as_deref(), Some("Demo"));
        // base 4096 + offset 32, the same arithmetic the report's own fields allow.
        assert_eq!(t.frames[0].address.as_deref(), Some("0x1020"));
        assert_eq!(r.crashed_registers.get("x1").map(String::as_str), Some("0x6"));
        assert_eq!(r.crashed_registers.get("pc").map(String::as_str), Some("0x1020"));
        assert_eq!(r.exception["type"], "EXC_BAD_ACCESS");
    }

    #[test]
    fn other_report_types_and_cut_bodies_are_refused() {
        let other = br#"{"bug_type":"288"}
{}"#;
        assert!(matches!(parse(other, Limits::default()), Err(FormatError::Unsupported(_))));
        let s = sample();
        assert!(parse(&s[..s.len() - 10], Limits::default()).is_err());
        assert!(parse(b"{\"bug_type\":\"309\"}", Limits::default()).is_err());
        let small = Limits { max_frames: 1, ..Limits::default() };
        let r = parse(&s, small).unwrap();
        assert!(r.threads[1].frames_truncated);
    }
}
