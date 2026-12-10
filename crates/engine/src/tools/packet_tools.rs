//! Saved packet captures (pcap and pcapng). The built-in decoder (craft_anything_formats::pcap)
//! needs nothing installed: an overview with paged conversations, and per-packet decoded fields
//! with simple filters. When Wireshark's `tshark` is installed it can produce the address, DNS,
//! TLS-name, protocol and HTTP inventories instead; the built-in decoder is the fallback. Nothing
//! is captured live, nothing is sent on the network.

use super::native_common::{page, params_json, spec};
use super::static_input::{self, Input, builder, format_err};
use super::{Detail, detailed};
use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Authority, Confidence, Coverage, ErrorCode, Limitation, Location, Subject, ToolError};
use craft_anything_formats::pcap::{self, Capture, Count, FlowTable};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

pub fn specs() -> Vec<ToolSpec> {
    let e = Effects::EVIDENCE;
    vec![
        spec(
            "packets_capture_show",
            "Packet capture overview",
            "Summarize a saved pcap or pcapng capture with the built-in decoder (nothing installed): format, interfaces and link types, packet and byte counts, time span, frames per protocol, busiest addresses, conversations (flows) with packets and bytes in each direction and the application protocols seen (paged), DNS questions and answers, HTTP/1.x requests (method, Host, target; credentials removed) and TLS ClientHello server names (SNI) and ALPN. Decodes Ethernet (VLAN), raw IP, Linux cooked and loopback links; IPv4, IPv6, TCP, UDP, ICMP. Each packet is decoded on its own: no stream reassembly, no decryption. With `display_filter` (needs tshark) only the matching packets are summarised.",
            "See who talked to whom in a saved network capture, and which sites were looked up.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<CaptureParams>,
            packets_capture_show,
        ),
        spec(
            "packets_fields_show",
            "Packet fields",
            "List decoded fields of individual packets in a saved pcap or pcapng capture, paged: frame number, time, link, protocol stack, addresses and ports, conversation (flow) id, IP TTL, TCP flags/sequence/window, UDP and ICMP details, DNS questions and answers, HTTP/1.x request or status line with Host, TLS ClientHello SNI/ALPN/versions. Filter by protocol (e.g. dns, tls, http, tcp, udp, icmp, ipv6, arp), IP address, port, or flow id from packets_capture_show. Built-in decoder, or tshark when `display_filter` or `tshark_fields` is given (full Wireshark dissectors, any filter, custom fields; credential and payload fields redacted).",
            "Look at individual packets in a capture, filtered by protocol, address or port.",
            Toolset::Formats,
            e,
            Requires::Nothing,
            schema_of::<FieldsParams>,
            packets_fields_show,
        ),
        spec(
            "packets_fields_search",
            "Find tshark fields",
            "Search Wireshark's field registry (`tshark -G fields`) for field names matching words in the name, abbreviation or description, best match first, with type and protocol. Use the abbreviations as `tshark_fields` of packets_fields_show or in a display filter. Needs tshark (engine store, PATH or Wireshark folder); reads no capture.",
            "Find the Wireshark field name for a thing you want to extract.",
            Toolset::Formats,
            Effects::NATIVE_EVIDENCE,
            Requires::Nothing,
            schema_of::<FieldSearchParams>,
            packets_fields_search,
        ),
        spec(
            "engines_tshark_check",
            "Wireshark tools check",
            "Check whether Wireshark's tshark is installed (Settings → Engines, the engine store, PATH, or the standard Wireshark folder) and which version it reports. Reads no capture. Optional: the built-in capture decoder works without it.",
            "Check whether Wireshark's command-line tool is available.",
            Toolset::Formats,
            Effects::NATIVE_EVIDENCE,
            Requires::Nothing,
            schema_of::<ClientParams>,
            engines_tshark_check,
        ),
        spec(
            "packets_inventory_show",
            "Capture inventories",
            "Inventories of a saved pcap or pcapng capture: packet count, protocol stacks, IPv4/IPv6 addresses with packet counts, DNS questions and the addresses answered for them, TLS server names (SNI) and HTTP request URIs (credentials removed), each with counts and limited to `limit` rows. Uses Wireshark's tshark when installed (engine=auto or tshark; full dissectors, run with a deadline and capped output) and the built-in decoder otherwise (engine=built_in forces it).",
            "List the addresses, websites and protocols found in a saved network capture.",
            Toolset::Formats,
            Effects::NATIVE_EVIDENCE,
            Requires::Nothing,
            schema_of::<InventoryParams>,
            packets_inventory_show,
        ),
    ]
}

fn d_limit() -> usize {
    100
}
fn d_fields_limit() -> usize {
    50
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CaptureParams {
    /// Absolute path of a .pcap/.pcapng file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// First conversation (flow) of the page.
    #[serde(default)]
    pub offset: usize,
    /// Conversations per page (1–5000, default 100). Inventories show their top 100.
    #[serde(default = "d_limit")]
    pub limit: usize,
    /// summary or complete (default).
    #[serde(default)]
    pub detail: Detail,
    /// A Wireshark display filter (for example `tcp.port == 443 && tls.handshake`). Needs tshark:
    /// tshark keeps the matching packets and the overview is built from only those.
    #[serde(default)]
    pub display_filter: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FieldsParams {
    /// Absolute path of a .pcap/.pcapng file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// Only packets with this protocol in their stack (eth, vlan, ipv4, ipv6, arp, tcp, udp, icmp, icmpv6, dns, mdns, http, tls).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Only packets from or to this IP address.
    #[serde(default)]
    pub ip: Option<String>,
    /// Only packets from or to this TCP/UDP port.
    #[serde(default)]
    pub port: Option<u16>,
    /// Only packets of this conversation (the flow id from packets_capture_show, e.g. 3 or "f3").
    #[serde(default)]
    pub flow: Option<String>,
    /// First matching packet of the page.
    #[serde(default)]
    pub offset: usize,
    /// Packets per page (1–1000, default 50).
    #[serde(default = "d_fields_limit")]
    pub limit: usize,
    /// A Wireshark display filter. Needs tshark. With it (or `tshark_fields`) the packets come from
    /// tshark's full dissectors instead of the built-in decoder, and the protocol, ip, port and flow
    /// filters above are not used (put them in the display filter).
    #[serde(default)]
    pub display_filter: Option<String>,
    /// tshark field names to extract per packet (for example `["ip.src", "http.host"]`); find names
    /// with packets_fields_search. Needs tshark. Default when only a filter is given: frame.number,
    /// frame.time_epoch, ip.src, ip.dst, _ws.col.protocol, _ws.col.info. Fields that carry credentials
    /// or payload bodies (cookies, authorization, passwords, file data) come back as "[redacted]".
    #[serde(default)]
    pub tshark_fields: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ClientParams {}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum CaptureEngine {
    /// tshark when installed, the built-in decoder otherwise.
    #[default]
    Auto,
    BuiltIn,
    Tshark,
}

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InventoryParams {
    /// Absolute path of a .pcap/.pcapng file; the active target when omitted.
    #[serde(default)]
    pub path: Option<String>,
    /// auto (default), built_in or tshark.
    #[serde(default)]
    pub engine: CaptureEngine,
    /// Rows kept per inventory, most frequent first (1–10000, default 100).
    #[serde(default = "d_limit")]
    pub limit: usize,
    /// summary or complete (default).
    #[serde(default)]
    pub detail: Detail,
}

fn load(ctx: &Ctx<'_>, path: Option<&str>) -> Result<Input, ToolError> {
    let input = static_input::load(ctx, path, static_input::default_max(ctx))?;
    if !pcap::is_capture(&input.bytes) {
        return Err(ToolError::new(ErrorCode::NotSupported, format!("{} is not a pcap or pcapng capture", input.name))
            .with_remediation("Save the capture as .pcap or .pcapng (for example from Wireshark: File → Save As). HAR files go to web_recording_show."));
    }
    Ok(input)
}

fn time(ns: Option<u64>) -> Option<String> {
    ns.map(pcap::iso8601)
}

fn top(v: &[Count], n: usize) -> &[Count] {
    v.get(..n.min(v.len())).unwrap_or(&[])
}

fn common_limitations() -> Vec<Limitation> {
    vec![
        Limitation::new(
            "per_packet_decoding",
            "Each packet is decoded on its own: data split across TCP segments (a long HTTP header, a large TLS ClientHello) is not reassembled, and encrypted payloads are not decrypted.",
        ),
        Limitation::new(
            "recording_only",
            "A capture shows only what was recorded on that interface during that time; traffic that is missing here may still have happened.",
        ),
    ]
}

// ---------------------------------------------------------------------------------------------
// packets_capture_show

fn packets_capture_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: CaptureParams = parse_params(params)?;
    let input = load(ctx, p.path.as_deref())?;
    ctx.report(None, format!("Decoding {}", input.name));
    let cancel = ctx.cancel.clone();
    let filter = clean_filter(p.display_filter.as_deref())?;
    let filtered_bytes: Option<Vec<u8>> = match &filter {
        Some(f) => {
            let exe = require_tshark(ctx, "A display filter")?;
            ctx.report(None, "Filtering with tshark");
            let out = run_tshark_checked(ctx, &exe, &["-n", "-r", &input.path.to_string_lossy(), "-Y", f, "-w", "-"], 512 << 20)?;
            if out.stdout_truncated {
                return Err(ToolError::invalid("The filtered capture is larger than 512 MiB.").with_remediation("Use a narrower display filter."));
            }
            Some(out.stdout)
        }
        None => None,
    };
    let bytes: &[u8] = filtered_bytes.as_deref().unwrap_or(&input.bytes);
    let s = pcap::summarize(bytes, &|| cancel.is_cancelled()).map_err(|e| format_err(e, "a packet capture"))?;
    ctx.cancel.check()?;
    let (flows, cov) = page(&s.flows, p.offset, p.limit);
    let duration = s.first_ts_ns.zip(s.last_ts_ns).map(|(a, b)| b.saturating_sub(a) as f64 / 1e9);
    let summary = format!(
        "{} capture: {} packets, {} bytes{}, {} conversations, {} DNS names asked, {} TLS server names, {} HTTP requests.",
        s.format,
        s.packets,
        s.bytes,
        duration.map(|d| format!(" over {d:.1} s")).unwrap_or_default(),
        s.flows.len(),
        s.dns_queries.len(),
        s.tls_sni.len(),
        s.http_requests.len()
    );
    let mut lims = common_limitations();
    if let Some(f) = &filter {
        lims.push(Limitation::new(
            "display_filter_applied",
            format!("Only packets matching the display filter ({f}) were summarised: tshark selected them and the built-in decoder summarised them, so counts cover the matching packets only and per-packet decoding limits still apply."),
        ));
    }
    if !s.warnings.is_empty() {
        lims.push(Limitation::new("read_warnings", "Some packets or timestamps may be missing from the summary. See the capture warnings for details."));
    }
    if s.undecoded_frames > 0 {
        lims.push(Limitation::new(
            "undecoded_frames",
            format!("{} frames have no decoded IP layer (other link types, ARP or other protocols).", s.undecoded_frames),
        ));
    }
    if !s.capped_inventories.is_empty() || s.flows_untracked_frames > 0 || s.truncated {
        lims.push(Limitation::new(
            "caps_hit",
            "A size cap was reached (see capped_inventories, flows_untracked_frames and truncated); counts past it are partial.",
        ));
    }
    let extras = json!({"counts": {"packets": s.packets, "flows": s.flows.len(), "dns_queries": s.dns_queries.len(), "tls_sni": s.tls_sni.len(), "http_requests": s.http_requests.len()}});
    let ev = builder(ctx, "packets_capture_show", input.subject.clone(), params_json(&p))
        .result(json!({
            "path": input.path,
            "format": s.format,
            "version": s.version,
            "interfaces": s.interfaces,
            "display_filter": filter,
            "packets": s.packets,
            "bytes": s.bytes,
            "first_time": time(s.first_ts_ns),
            "last_time": time(s.last_ts_ns),
            "duration_seconds": duration,
            "protocols": s.protocols,
            "protocol_stacks": top(&s.stacks, 100),
            "endpoints": top(&s.endpoints, 100),
            "endpoint_count": s.endpoints.len(),
            "flow_count": s.flows.len(),
            "flows": flows,
            "flows_untracked_frames": s.flows_untracked_frames,
            "dns_queries": top(&s.dns_queries, 100),
            "dns_answers": top(&s.dns_answers, 100),
            "http_requests": top(&s.http_requests, 100),
            "tls_sni": top(&s.tls_sni, 100),
            "tls_alpn": top(&s.tls_alpn, 100),
            "undecoded_frames": s.undecoded_frames,
            "capped_inventories": s.capped_inventories,
            "truncated": s.truncated,
            "warnings": s.warnings,
            "continue_with": "packets_fields_show",
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::EarlierRecord)
        .limitations(lims)
        .coverage(cov)
        .location(Location::new("path", input.path.display().to_string()));
    // A display filter ran tshark first; without one only the built-in decoder was used.
    let ev = if filter.is_some() { ev.engine("tshark", None) } else { ev }.build()?;
    detailed(ctx, ev, p.detail, extras)
}

// ---------------------------------------------------------------------------------------------
// packets_fields_show

fn packets_fields_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FieldsParams = parse_params(params)?;
    let want_ip: Option<IpAddr> = match p.ip.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(s.parse().map_err(|_| ToolError::invalid(format!("{s:?} is not an IP address")))?),
        None => None,
    };
    let want_flow: Option<usize> = match p.flow.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) => Some(s.trim_start_matches(['f', 'F']).parse().map_err(|_| ToolError::invalid(format!("{s:?} is not a flow id (use 3 or f3)")))?),
        None => None,
    };
    let want_proto = p.protocol.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let limit = p.limit.clamp(1, 1000);
    let input = load(ctx, p.path.as_deref())?;
    if p.display_filter.is_some() || p.tshark_fields.is_some() {
        return packets_fields_tshark(ctx, &p, &input, limit);
    }
    ctx.report(None, format!("Decoding packets in {}", input.name));
    let mut cap = Capture::new(&input.bytes).map_err(|e| format_err(e.into(), "a packet capture"))?;
    let mut flows = FlowTable::default();
    let (mut total, mut matched) = (0u64, 0u64);
    let mut rows: Vec<Value> = Vec::new();
    for f in cap.by_ref() {
        if f.number % 4096 == 0 {
            ctx.cancel.check()?;
        }
        total += 1;
        let d = pcap::decode(f.link_type, f.data);
        let flow = d.flow_key().and_then(|(k, _)| flows.id_for(k));
        let t = d.transport.as_ref();
        let ok = want_proto.as_deref().is_none_or(|w| d.protocols.contains(&w))
            && want_ip.is_none_or(|ip| d.ip.as_ref().is_some_and(|x| x.src == ip || x.dst == ip))
            && p.port.is_none_or(|port| t.is_some_and(|t| t.src_port == Some(port) || t.dst_port == Some(port)))
            && want_flow.is_none_or(|w| flow == Some(w));
        if !ok {
            continue;
        }
        matched += 1;
        if matched <= p.offset as u64 || rows.len() >= limit {
            continue;
        }
        let mut row = json!({
            "frame": f.number,
            "time": time(f.ts_ns),
            "interface": f.interface,
            "link": pcap::link_name(f.link_type),
            "captured_len": f.data.len(),
            "original_len": f.original_len,
            "protocols": d.stack(),
            "flow": flow,
            "src": d.ip.as_ref().map(|ip| pcap::endpoint((ip.src, t.and_then(|t| t.src_port).unwrap_or(0)))),
            "dst": d.ip.as_ref().map(|ip| pcap::endpoint((ip.dst, t.and_then(|t| t.dst_port).unwrap_or(0)))),
        });
        if let (Value::Object(m), Ok(Value::Object(x))) = (&mut row, serde_json::to_value(&d)) {
            m.extend(x.into_iter().filter(|(k, _)| k != "protocols"));
        }
        rows.push(row);
    }
    let shown = rows.len() as u64;
    let cov = Coverage::page(shown, matched, p.offset as u64);
    let mut lims = common_limitations();
    if !cap.warnings.is_empty() {
        lims.push(Limitation::new("read_warnings", "Some packets or timestamps may be missing from the listing. See the capture warnings for details."));
    }
    let filtered = want_proto.is_some() || want_ip.is_some() || p.port.is_some() || want_flow.is_some();
    let summary =
        format!("{matched} of {total} packets{} ; showing {shown} from #{}.", if filtered { " match the filter" } else { "" }, p.offset).replace(" ;", ";");
    let b = builder(ctx, "packets_fields_show", input.subject.clone(), params_json(&p))
        .result(json!({
            "path": input.path,
            "format": cap.format,
            "total_packets": total,
            "matched_packets": matched,
            "offset": p.offset,
            "limit": limit,
            "packets": rows,
            "warnings": cap.warnings,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::EarlierRecord)
        .limitations(lims)
        .coverage(cov)
        .location(Location::new("path", input.path.display().to_string()));
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// tshark

const DEFAULT_FIELDS: &[&str] = &["frame.number", "frame.time_epoch", "ip.src", "ip.dst", "_ws.col.protocol", "_ws.col.info"];

/// A display filter that is safe to hand to tshark as one argument (it never goes through a shell).
fn clean_filter(f: Option<&str>) -> Result<Option<String>, ToolError> {
    let Some(f) = f.map(str::trim).filter(|f| !f.is_empty()) else { return Ok(None) };
    if f.len() > 2000 || f.chars().any(|c| c.is_control()) {
        return Err(ToolError::invalid("display_filter must be one line of at most 2000 characters"));
    }
    Ok(Some(f.to_string()))
}

fn clean_field(f: &str) -> Result<String, ToolError> {
    let f = f.trim();
    let ok = !f.is_empty() && f.len() <= 128 && f.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':'));
    if ok { Ok(f.to_string()) } else { Err(ToolError::invalid(format!("{f:?} is not a tshark field name (letters, digits, `_ . - :` only)"))) }
}

/// Fields whose values are credentials or whole payload bodies, which are never copied out.
fn field_is_sensitive(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    const WORDS: &[&str] = &[
        "authorization",
        "cookie",
        "passw",
        "token",
        "secret",
        "api_key",
        "apikey",
        "credential",
        "auth_",
        "_auth",
        "sessionid",
        "session_id",
        "file_data",
        "payload",
        "data.data",
        "data.text",
        "urlencoded-form",
        "json.value",
        "json.member",
        "reassembled.data",
        "cdata",
        "line-based-text",
        "mime_multipart",
        "ntlmssp",
        "kerberos.cipher",
        "ftp.request.arg",
        "imap.request",
        "smtp.req.parameter",
        "pop.request.parameter",
    ];
    WORDS.iter().any(|w| n.contains(w)) || n == "data" || n.ends_with(".auth")
}

/// A URI value without its query string (query values often carry tokens).
fn without_query(v: &str) -> String {
    match v.split_once('?') {
        Some((head, _)) => format!("{head}?[query removed]"),
        None => v.to_string(),
    }
}

fn require_tshark(ctx: &Ctx<'_>, what: &str) -> Result<PathBuf, ToolError> {
    find_tshark(ctx).ok_or_else(|| {
        let (reason, fix) = ctx.session.settings.engine_not_found("tshark");
        ToolError::new(ErrorCode::EngineMissing, format!("{what} needs Wireshark's tshark. {reason}")).with_remediation(fix)
    })
}

fn run_tshark_checked(ctx: &Ctx<'_>, exe: &PathBuf, args: &[&str], stdout_cap: usize) -> Result<craft_anything_platform::process::Output, ToolError> {
    let cancel = ctx.cancel.clone();
    craft_anything_platform::Process::new(exe)
        .args(args)
        .timeout(Duration::from_secs(300))
        .idle_timeout(Duration::from_secs(120))
        .stdout_cap(stdout_cap)
        .stderr_cap(1 << 20)
        .cancel_when(move || cancel.is_cancelled())
        .label("tshark")
        .remediation("Check the display filter syntax and field names (packets_fields_search lists valid fields), and that the capture opens in Wireshark.")
        .run_checked()
}

fn packets_fields_tshark(ctx: &mut Ctx<'_>, p: &FieldsParams, input: &Input, limit: usize) -> Result<ToolOutput, ToolError> {
    let exe = require_tshark(ctx, "A display filter or custom field list")?;
    let filter = clean_filter(p.display_filter.as_deref())?;
    let fields: Vec<String> = match &p.tshark_fields {
        Some(f) if !f.is_empty() => f.iter().map(|x| clean_field(x)).collect::<Result<_, _>>()?,
        _ => DEFAULT_FIELDS.iter().map(|s| (*s).to_string()).collect(),
    };
    if fields.len() > 64 {
        return Err(ToolError::invalid("at most 64 tshark_fields per call"));
    }
    ctx.report(None, format!("Running tshark on {}", input.name));
    let path = input.path.to_string_lossy().into_owned();
    let mut args: Vec<&str> = vec!["-n", "-r", &path];
    if let Some(f) = &filter {
        args.extend(["-Y", f]);
    }
    args.extend(["-T", "fields", "-E", "header=y", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,", "-E", "quote=n"]);
    for f in &fields {
        args.extend(["-e", f]);
    }
    let out = run_tshark_checked(ctx, &exe, &args, 64 << 20)?;
    let text = out.stdout_text();
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().unwrap_or("").split('\t').collect();
    let sensitive: Vec<bool> = fields.iter().map(|f| field_is_sensitive(f)).collect();
    let mut rows = Vec::new();
    let mut matched = 0u64;
    for line in lines.filter(|l| !l.is_empty()) {
        matched += 1;
        if matched <= p.offset as u64 || rows.len() >= limit {
            continue;
        }
        let mut row = serde_json::Map::new();
        for (i, v) in line.split('\t').enumerate() {
            let Some(name) = fields.get(i) else { break };
            let shown = if sensitive.get(i).copied().unwrap_or(false) && !v.is_empty() {
                "[redacted]".to_string()
            } else if name.ends_with("uri") || name.ends_with("request.line") {
                without_query(v)
            } else {
                v.to_string()
            };
            row.insert(name.clone(), json!(shown));
        }
        rows.push(Value::Object(row));
    }
    let redacted: Vec<&String> = fields.iter().zip(&sensitive).filter(|(_, s)| **s).map(|(f, _)| f).collect();
    let shown = rows.len() as u64;
    let mut lims = vec![
        Limitation::new(
            "tshark_dissectors",
            "Rows come from tshark's dissectors, run with name resolution off; what it shows depends on its version and on the capture (encrypted payloads stay encrypted).",
        ),
        Limitation::new(
            "recording_only",
            "A capture shows only what was recorded on that interface during that time; traffic that is missing here may still have happened.",
        ),
    ];
    if out.stdout_truncated {
        lims.push(Limitation::new("tshark_output_capped", "tshark printed more than 64 MiB; later packets are not listed. Narrow the display filter."));
    }
    if !redacted.is_empty() {
        lims.push(Limitation::new(
            "fields_redacted",
            format!(
                "Values of credential or payload fields were replaced by [redacted]: {}.",
                redacted.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    lims.push(Limitation::new(
        "best_effort_redaction",
        "Redaction is by field name; a credential inside a field not named like one (a log line, an info column) is shown as recorded. Query strings are cut from URI fields.",
    ));
    let cov = if out.stdout_truncated { static_input::partial(shown) } else { Coverage::page(shown, matched, p.offset as u64) };
    let summary =
        format!("{matched} packet(s){} (tshark); showing {shown} from #{}.", if filter.is_some() { " match the display filter" } else { "" }, p.offset);
    let b = builder(ctx, "packets_fields_show", input.subject.clone(), params_json(p))
        .result(json!({
            "path": input.path,
            "engine": "tshark",
            "display_filter": filter,
            "fields": fields,
            "header": header,
            "redacted_fields": redacted,
            "matched_packets": matched,
            "offset": p.offset,
            "limit": limit,
            "packets": rows,
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::EarlierRecord)
        .limitations(lims)
        .coverage(cov)
        .location(Location::new("path", input.path.display().to_string()))
        .engine("tshark", None);
    Ok(ToolOutput::evidence(b.build()?))
}

// ---------------------------------------------------------------------------------------------
// packets_fields_search

#[derive(Debug, Deserialize, Serialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FieldSearchParams {
    /// Words to look for in field names, abbreviations (`http.host`) and descriptions; all must match.
    pub query: String,
    /// Only fields of this protocol abbreviation (for example `http`).
    #[serde(default)]
    pub protocol: Option<String>,
    /// Fields to return, best match first (1–500, default 50).
    #[serde(default = "d_field_search_limit")]
    pub limit: usize,
}

fn d_field_search_limit() -> usize {
    50
}

/// One `F` row of `tshark -G fields`: tab-separated name, abbreviation, type, parent protocol, base, mask, description.
fn parse_registry_row(line: &str) -> Option<(String, String, String, String, String)> {
    let c: Vec<&str> = line.split('\t').collect();
    if c.first() != Some(&"F") || c.len() < 5 {
        return None;
    }
    Some((c[1].to_string(), c[2].to_string(), c[3].to_string(), c[4].to_string(), c.get(7).copied().unwrap_or("").to_string()))
}

fn packets_fields_search(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: FieldSearchParams = parse_params(params)?;
    let words: Vec<String> = p.query.split_whitespace().map(str::to_ascii_lowercase).collect();
    if words.is_empty() {
        return Err(ToolError::invalid("query is empty"));
    }
    let proto = p.protocol.as_deref().map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let limit = p.limit.clamp(1, 500);
    let exe = require_tshark(ctx, "Searching the field registry")?;
    ctx.report(None, "Reading tshark's field registry");
    let out = run_tshark_checked(ctx, &exe, &["-G", "fields"], 128 << 20)?;
    let text = out.stdout_text();
    let dotted = words.join(".");
    let mut hits: Vec<(u8, usize, Value)> = Vec::new();
    let mut scanned = 0u64;
    for line in text.lines() {
        let Some((name, abbrev, ty, parent, blurb)) = parse_registry_row(line) else { continue };
        scanned += 1;
        if proto.as_deref().is_some_and(|w| !parent.eq_ignore_ascii_case(w)) {
            continue;
        }
        let (ab, nm, bl) = (abbrev.to_ascii_lowercase(), name.to_ascii_lowercase(), blurb.to_ascii_lowercase());
        let all = format!("{ab} {nm} {bl}");
        if !words.iter().all(|w| all.contains(w.as_str())) {
            continue;
        }
        // "http host" names http.host exactly: that, or a word equal to the abbreviation, comes first.
        let rank = if ab == dotted || words.iter().any(|w| &ab == w) {
            0
        } else if words.iter().all(|w| ab.contains(w.as_str())) {
            1
        } else if words.iter().all(|w| nm.contains(w.as_str())) {
            2
        } else {
            3
        };
        hits.push((rank, ab.len(), json!({"field": abbrev, "name": name, "type": ty, "protocol": parent, "description": blurb})));
    }
    // Within a rank, shorter abbreviations are the more general fields.
    hits.sort_by_key(|h| (h.0, h.1));
    let total = hits.len() as u64;
    let rows: Vec<Value> = hits.into_iter().take(limit).map(|h| h.2).collect();
    let shown = rows.len() as u64;
    let summary = format!("{total} tshark field(s) match {:?}; showing {shown}.", p.query);
    let mut lims =
        vec![Limitation::new("registry_of_this_tshark", "The registry lists fields of the tshark that ran; another version may know more or fewer fields.")];
    if out.stdout_truncated {
        lims.push(Limitation::new("registry_capped", "tshark's field list was longer than 128 MiB; later fields are not searched."));
    }
    let b = builder(ctx, "packets_fields_search", Subject { kind: "engine".into(), sha256: None, name: Some("tshark".into()) }, params_json(&p))
        .result(json!({"query": p.query, "protocol": proto, "registry_fields_scanned": scanned, "matches": total, "fields": rows, "use_with": "packets_fields_show (tshark_fields)"}))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::EarlierRecord)
        .limitations(lims)
        .coverage(Coverage::page(shown, total, 0))
        .engine("tshark", None);
    Ok(ToolOutput::evidence(b.build()?))
}

/// tshark from Settings → Engines, the engine store or PATH, then Wireshark's standard folder.
fn find_tshark(ctx: &Ctx<'_>) -> Option<PathBuf> {
    let s = &ctx.session.settings;
    craft_anything_engines::locate("tshark", &s.engines.tools, &s.engine_store_dir()).or_else(|| {
        let mut c: Vec<PathBuf> =
            ["ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(std::env::var_os).map(|r| PathBuf::from(r).join("Wireshark").join("tshark.exe")).collect();
        c.push(PathBuf::from("/Applications/Wireshark.app/Contents/MacOS/tshark"));
        c.into_iter().find(|p| cfg!(any(windows, target_os = "macos")) && p.is_file())
    })
}

fn tshark_version(ctx: &Ctx<'_>, exe: &PathBuf) -> Result<String, String> {
    let cancel = ctx.cancel.clone();
    match craft_anything_platform::Process::new(exe)
        .arg("--version")
        .timeout(Duration::from_secs(20))
        .stdout_cap(64 << 10)
        .stderr_cap(64 << 10)
        .cancel_when(move || cancel.is_cancelled())
        .label("tshark")
        .run()
    {
        Ok(o) if o.success => Ok(o.stdout_text().lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("").to_string()),
        Ok(o) => Err(format!("exited with {:?}: {}", o.code, o.stderr_text().lines().last().unwrap_or(""))),
        Err(e) => Err(e.message),
    }
}

fn engines_tshark_check(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let _p: ClientParams = parse_params(params)?;
    let found = find_tshark(ctx);
    let probe = found.as_ref().map(|exe| tshark_version(ctx, exe));
    let (version, error) = match probe {
        Some(Ok(v)) => (Some(v), None),
        Some(Err(e)) => (None, Some(e)),
        None => (None, None),
    };
    let available = version.is_some();
    let summary = match (&found, &version) {
        (Some(p), Some(v)) => format!("{v} is available at {}. packets_inventory_show will use it; the built-in decoder works without it.", p.display()),
        (Some(p), None) => format!("tshark was found at {} but did not report a version. The built-in decoder works without it.", p.display()),
        (None, _) => format!(
            "{} That's fine: the packet tools use Craft Anything's built-in decoder.",
            super::external_disasm_tools::set_path_problem(ctx, "tshark").unwrap_or_else(|| "Wireshark's tshark is not installed.".into())
        ),
    };
    let mut lims = Vec::new();
    if let Some(e) = &error {
        lims.push(Limitation::new("version_probe_failed", format!("tshark was found but `--version` failed: {e}")));
    }
    let b = builder(ctx, "engines_tshark_check", Subject { kind: "engine".into(), sha256: None, name: Some("tshark".into()) }, json!({}))
        .result(json!({
            "available": available, "path": found, "version": version, "error": error,
            "built_in_decoder": true,
            "remediation": if found.is_none() { Some("Optional: install Wireshark (it includes tshark) and, if it is not on PATH, set its path in Settings → Engines.") } else { None },
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::OurRun)
        .limitations(lims)
        .coverage(Coverage::complete(1))
        .engine("tshark", version.clone());
    Ok(ToolOutput::evidence(b.build()?))
}

/// The same inventories, whichever engine produced them.
#[derive(Debug, Default, Serialize)]
struct Inventories {
    packets: u64,
    protocol_stacks: Vec<Count>,
    endpoints: Vec<Count>,
    dns_queries: Vec<Count>,
    dns_answers: Vec<Count>,
    tls_sni: Vec<Count>,
    http_requests: Vec<Count>,
}

fn ranked(map: BTreeMap<String, u64>) -> Vec<Count> {
    let mut v: Vec<Count> = map.into_iter().map(|(value, count)| Count { value, count }).collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.value.cmp(&b.value)));
    v
}

const TSHARK_FIELDS: &[&str] = &[
    "frame.protocols",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "dns.flags.response",
    "dns.qry.name",
    "dns.qry.type",
    "dns.a",
    "dns.aaaa",
    "tls.handshake.extensions_server_name",
    "http.request.method",
    "http.host",
    "http.request.uri",
];

/// Aggregate `tshark -T fields` output (tab-separated, multi-values joined by commas).
fn aggregate_tshark(text: &str) -> Inventories {
    let mut inv = Inventories::default();
    let mut maps: [BTreeMap<String, u64>; 6] = Default::default();
    let mut add = |i: usize, k: String| {
        if let Some(m) = maps.get_mut(i)
            && (m.len() < pcap::MAX_INVENTORY || m.contains_key(&k))
        {
            *m.entry(k).or_insert(0) += 1;
        }
    };
    for line in text.lines() {
        inv.packets += 1;
        let f: Vec<&str> = line.split('\t').collect();
        let get = |i: usize| f.get(i).copied().unwrap_or("");
        let list = |i: usize| get(i).split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_string).collect::<Vec<_>>();
        if !get(0).is_empty() {
            add(0, get(0).to_string());
        }
        let mut addrs: Vec<String> = (1..=4).flat_map(list).collect();
        addrs.sort();
        addrs.dedup();
        for a in addrs {
            add(1, a);
        }
        let response = matches!(get(5), "1" | "True" | "true");
        let names = list(6);
        let types = list(7);
        if !response {
            for (i, n) in names.iter().enumerate() {
                let t = types.get(i).and_then(|t| t.parse::<u16>().ok()).map(pcap::qtype_name).unwrap_or_else(|| "?".into());
                add(2, format!("{n} ({t})"));
            }
        } else if let Some(n) = names.first() {
            for a in list(8) {
                add(3, format!("{n} A {a}"));
            }
            for a in list(9) {
                add(3, format!("{n} AAAA {a}"));
            }
        }
        for s in list(10) {
            add(4, s);
        }
        if !get(11).is_empty() {
            add(5, format!("{} {} {}", get(11), if get(12).is_empty() { "-" } else { get(12) }, pcap::strip_userinfo(get(13))));
        }
    }
    let [stacks, endpoints, q, a, sni, http] = maps;
    inv.protocol_stacks = ranked(stacks);
    inv.endpoints = ranked(endpoints);
    inv.dns_queries = ranked(q);
    inv.dns_answers = ranked(a);
    inv.tls_sni = ranked(sni);
    inv.http_requests = ranked(http);
    inv
}

fn run_tshark(ctx: &Ctx<'_>, exe: &PathBuf, file: &std::path::Path) -> Result<(Inventories, bool), ToolError> {
    let mut args: Vec<String> = vec!["-n".into(), "-r".into(), file.display().to_string(), "-T".into(), "fields".into()];
    for opt in ["separator=/t", "occurrence=a", "aggregator=,", "header=n", "quote=n"] {
        args.extend(["-E".into(), opt.into()]);
    }
    for f in TSHARK_FIELDS {
        args.extend(["-e".into(), (*f).into()]);
    }
    let cancel = ctx.cancel.clone();
    let out = craft_anything_platform::Process::new(exe)
        .args(&args)
        .timeout(Duration::from_secs(300))
        .idle_timeout(Duration::from_secs(120))
        .stdout_cap(64 << 20)
        .stderr_cap(1 << 20)
        .cancel_when(move || cancel.is_cancelled())
        .label("tshark")
        .remediation("Check the capture opens in Wireshark, or use engine=built_in.")
        .run_checked()?;
    Ok((aggregate_tshark(&out.stdout_text()), out.stdout_truncated))
}

fn packets_inventory_show(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: InventoryParams = parse_params(params)?;
    let input = load(ctx, p.path.as_deref())?;
    let limit = p.limit.clamp(1, pcap::MAX_INVENTORY);
    let tshark = if p.engine == CaptureEngine::BuiltIn { None } else { find_tshark(ctx) };
    if p.engine == CaptureEngine::Tshark && tshark.is_none() {
        let (reason, fix) = ctx.session.settings.engine_not_found("tshark");
        return Err(ToolError::new(ErrorCode::EngineMissing, reason).with_remediation(format!("{fix} Or use engine=built_in.")));
    }
    let mut lims = Vec::new();
    let (engine, inv) = match &tshark {
        Some(exe) => {
            ctx.report(None, format!("Running tshark on {}", input.name));
            let (inv, cut) = run_tshark(ctx, exe, &input.path)?;
            if cut {
                lims.push(Limitation::new("tshark_output_capped", "tshark printed more than 64 MiB; packets after that point are not counted."));
            }
            ("tshark", inv)
        }
        None => {
            ctx.report(None, format!("Decoding {}", input.name));
            let cancel = ctx.cancel.clone();
            let s = pcap::summarize(&input.bytes, &|| cancel.is_cancelled()).map_err(|e| format_err(e, "a packet capture"))?;
            lims.extend(common_limitations());
            if !s.warnings.is_empty() {
                lims.push(Limitation::new("read_warnings", format!("Part of the file could not be read: {}", s.warnings.join("; "))));
            }
            let http: Vec<Count> = s.http_requests;
            let inv = Inventories {
                packets: s.packets,
                protocol_stacks: s.stacks,
                endpoints: s.endpoints,
                dns_queries: s.dns_queries,
                dns_answers: s.dns_addresses,
                tls_sni: s.tls_sni,
                http_requests: http,
            };
            ("built-in", inv)
        }
    };
    ctx.cancel.check()?;
    lims.push(Limitation::new("dns_answer_attribution", "DNS answer addresses are attributed to the first question of the same response."));
    lims.push(Limitation::new("no_credentials", "user:password parts of HTTP URIs are removed; query strings are kept as recorded."));
    let counts = json!({
        "protocol_stacks": inv.protocol_stacks.len(), "endpoints": inv.endpoints.len(), "dns_queries": inv.dns_queries.len(),
        "dns_answers": inv.dns_answers.len(), "tls_sni": inv.tls_sni.len(), "http_requests": inv.http_requests.len(),
    });
    let shown = |v: &[Count]| top(v, limit).to_vec();
    let summary = format!(
        "{} packets ({engine}): {} addresses, {} DNS questions, {} TLS server names, {} HTTP requests, {} protocol stacks.",
        inv.packets,
        inv.endpoints.len(),
        inv.dns_queries.len(),
        inv.tls_sni.len(),
        inv.http_requests.len(),
        inv.protocol_stacks.len()
    );
    let truncated =
        [&inv.protocol_stacks, &inv.endpoints, &inv.dns_queries, &inv.dns_answers, &inv.tls_sni, &inv.http_requests].iter().any(|v| v.len() > limit);
    let cov = if truncated { static_input::partial(inv.packets) } else { Coverage::complete(inv.packets) };
    let ev = builder(ctx, "packets_inventory_show", input.subject.clone(), params_json(&p))
        .result(json!({
            "path": input.path,
            "engine": engine,
            "tshark": tshark,
            "packets": inv.packets,
            "counts": counts,
            "limit": limit,
            "protocol_stacks": shown(&inv.protocol_stacks),
            "endpoints": shown(&inv.endpoints),
            "dns_queries": shown(&inv.dns_queries),
            "dns_answers": shown(&inv.dns_answers),
            "tls_sni": shown(&inv.tls_sni),
            "http_requests": shown(&inv.http_requests),
        }))
        .summary(summary)
        .confidence(Confidence::Observed)
        .authority(Authority::EarlierRecord)
        .limitations(lims)
        .coverage(cov)
        .location(Location::new("path", input.path.display().to_string()))
        .build()?;
    detailed(ctx, ev, p.detail, json!({"engine": engine, "counts": counts}))
}

#[cfg(test)]
mod tests {
    use super::super::native_common::test_support::{call, call_err};
    use super::aggregate_tshark;
    use crate::Engine;
    use craft_anything_testkit::pcap as fx;
    use craft_anything_testkit::temp_file;
    use serde_json::json;

    #[test]
    fn overview_and_fields() {
        let e = Engine::new(crate::testing::session());
        let p = temp_file("t.pcapng", &fx::pcapng(&fx::sample_frames()));
        let v = call(&e, "packets_capture_show", json!({"path": p, "limit": 2}));
        let r = &v["result"];
        assert_eq!(r["packets"], 7);
        assert_eq!(r["flow_count"], 3);
        assert_eq!(r["flows"].as_array().unwrap().len(), 2);
        assert_eq!(v["coverage"]["next_offset"], 2);
        assert_eq!(r["tls_sni"][0]["value"], "example.com");
        assert!(r["first_time"].as_str().unwrap().starts_with("2023-11-14T22:13:20"));

        let v = call(&e, "packets_fields_show", json!({"path": p, "protocol": "dns"}));
        assert_eq!(v["result"]["matched_packets"], 2);
        let pk = &v["result"]["packets"][1];
        assert_eq!(pk["frame"], 2);
        assert_eq!(pk["protocols"], "eth:ipv4:udp:dns");
        assert_eq!(pk["src"], "8.8.8.8:53");
        assert_eq!(pk["flow"], 1);
        assert_eq!(pk["dns"]["answers"][0]["value"], "93.184.216.34");

        let v = call(&e, "packets_fields_show", json!({"path": p, "flow": "f2", "limit": 1, "offset": 1}));
        assert_eq!(v["result"]["matched_packets"], 3);
        assert_eq!(v["result"]["packets"][0]["transport"]["tcp_flags"], "SYN,ACK");
        let v = call(&e, "packets_fields_show", json!({"path": p, "ip": "93.184.216.34", "port": 80}));
        assert_eq!(v["result"]["packets"][0]["http"]["host"], "example.com");
        call_err(&e, "packets_fields_show", json!({"path": p, "ip": "not-an-ip"}));
        call_err(&e, "packets_capture_show", json!({"path": temp_file("x.bin", b"nope")}));
    }

    #[test]
    fn built_in_inventories() {
        let e = Engine::new(crate::testing::session());
        let p = temp_file("t.pcap", &fx::pcap(&fx::sample_frames()));
        let v = call(&e, "packets_inventory_show", json!({"path": p, "engine": "built_in"}));
        let r = &v["result"];
        assert_eq!(r["engine"], "built-in");
        assert_eq!(r["packets"], 7);
        assert_eq!(r["dns_queries"][0]["value"], "example.com (A)");
        assert_eq!(r["http_requests"][0]["value"], "GET example.com http://example.com/a?b=1");
        let v = call(&e, "engines_tshark_check", json!({}));
        assert!(v["result"]["available"].is_boolean());
    }

    #[test]
    fn registry_rows_are_read_and_odd_ones_skipped() {
        use super::parse_registry_row;
        let row = "F\tHost\thttp.host\tFT_STRING\thttp\t0\t0x0\tHTTP request host";
        assert_eq!(parse_registry_row(row).map(|r| (r.1, r.3)), Some(("http.host".to_string(), "http".to_string())));
        assert!(parse_registry_row("P\tHypertext Transfer Protocol\thttp").is_none());
        assert!(parse_registry_row("F\tshort").is_none());
    }

    #[test]
    fn credential_and_payload_fields_are_never_shown() {
        use super::{clean_field, clean_filter, field_is_sensitive, without_query};
        for f in ["http.cookie", "http.authorization", "http.file_data", "tcp.payload", "ftp.request.arg", "json.value.string"] {
            assert!(field_is_sensitive(f), "{f}");
        }
        for f in ["ip.src", "http.host", "tls.handshake.extensions_server_name", "frame.len"] {
            assert!(!field_is_sensitive(f), "{f}");
        }
        assert!(!without_query("/a?token=SECRET").contains("SECRET"));
        assert!(clean_field("ip.src").is_ok() && clean_field("ip.src; rm -rf").is_err() && clean_field("").is_err());
        assert!(clean_filter(Some("tcp.port == 443")).is_ok() && clean_filter(Some("a\nb")).is_err());
        assert_eq!(clean_filter(Some("  ")).unwrap(), None);
    }

    #[test]
    fn tshark_features_work_or_say_the_engine_is_missing() {
        let e = Engine::new(crate::testing::session());
        let p = temp_file("t.pcapng", &fx::pcapng(&fx::sample_frames()));
        let have = call(&e, "engines_tshark_check", json!({}))["result"]["available"].as_bool().unwrap_or(false);
        let runs = [
            ("packets_capture_show", json!({"path": p, "display_filter": "dns"})),
            ("packets_fields_show", json!({"path": p, "display_filter": "dns", "tshark_fields": ["frame.number", "ip.src"]})),
            ("packets_fields_search", json!({"query": "http host"})),
        ];
        for (id, params) in runs {
            if have {
                let v = call(&e, id, params);
                assert!(v["summary"].as_str().is_some(), "{id}");
            } else {
                // Skips cleanly: a typed, actionable error, never a half result.
                assert_eq!(call_err(&e, id, params).code, craft_anything_evidence::ErrorCode::EngineMissing, "{id}");
            }
        }
    }

    #[test]
    fn tshark_output_aggregation() {
        let out = "eth:ethertype:ip:udp:dns\t10.0.0.1\t8.8.8.8\t\t\t0\texample.com\t1\t\t\t\t\t\t\n\
                   eth:ethertype:ip:udp:dns\t8.8.8.8\t10.0.0.1\t\t\t1\texample.com\t1\t93.184.216.34,93.184.216.35\t\t\t\t\t\n\
                   eth:ethertype:ip:tcp:http\t10.0.0.1\t1.2.3.4\t\t\t\t\t\t\t\t\tGET\th.example\thttp://u:p@h.example/x\n";
        let inv = aggregate_tshark(out);
        assert_eq!(inv.packets, 3);
        assert_eq!(inv.dns_queries[0].value, "example.com (A)");
        assert_eq!(inv.dns_answers.len(), 2);
        assert_eq!(inv.http_requests[0].value, "GET h.example http://h.example/x");
        assert_eq!(inv.endpoints[0].value, "10.0.0.1");
        assert_eq!(inv.endpoints[0].count, 3);
    }

    /// Both engines list a CNAME-chained answer the same way: the address, keyed by the question (#510).
    #[test]
    fn dns_answers_agree_between_engines_for_cname_chains() {
        fn name(n: &str) -> Vec<u8> {
            let mut v = Vec::new();
            for p in n.split('.') {
                v.push(p.len() as u8);
                v.extend(p.as_bytes());
            }
            v.push(0);
            v
        }
        fn rr(owner: &str, rtype: u16, data: &[u8]) -> Vec<u8> {
            let mut v = name(owner);
            v.extend(rtype.to_be_bytes());
            v.extend([0, 1, 0, 0, 0, 60]);
            v.extend((data.len() as u16).to_be_bytes());
            v.extend(data);
            v
        }
        let mut dns = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 3, 0, 0, 0, 0];
        dns.extend(name("audit.example"));
        dns.extend([0, 1, 0, 1]);
        dns.extend(rr("audit.example", 5, &name("alias.example")));
        dns.extend(rr("alias.example", 5, &name("final.example")));
        dns.extend(rr("final.example", 1, &[203, 0, 113, 9]));
        let frame = fx::eth(0x0800, &fx::ipv4_pkt(17, [10, 0, 0, 2], [10, 0, 0, 1], &fx::udp(53, 40000, &dns)));
        let e = Engine::new(crate::testing::session());
        let p = temp_file("cname.pcap", &fx::pcap(&[frame]));
        let v = call(&e, "packets_inventory_show", json!({"path": p, "engine": "built_in"}));
        let built_in: Vec<String> = v["result"]["dns_answers"].as_array().unwrap().iter().map(|c| c["value"].as_str().unwrap().to_string()).collect();

        let line = "eth:ethertype:ip:udp:dns\t10.0.0.2\t10.0.0.1\t\t\t1\taudit.example\t1\t203.0.113.9\t\t\t\t\t\n";
        let tshark: Vec<String> = aggregate_tshark(line).dns_answers.into_iter().map(|c| c.value).collect();
        assert_eq!(tshark, ["audit.example A 203.0.113.9"]);
        assert_eq!(built_in, tshark);
    }
}
