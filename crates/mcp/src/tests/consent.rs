//! Approval through the client (elicitation) and tool-list change notices.
use super::*;

/// A client that sends `lines`, then answers the server's `elicitation/create` question with
/// `answer` (or never answers when `None`), then ends the stream.
struct ElicitingClient {
    sent: Buf,
    lines: Vec<String>,
    answer: Option<&'static str>,
    current: Vec<u8>,
    pos: usize,
    done: bool,
}

impl ElicitingClient {
    fn question(&self) -> Option<Value> {
        let text = String::from_utf8(self.sent.0.lock().unwrap().clone()).unwrap();
        text.lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).find(|m| m["method"] == "elicitation/create")
    }
}

impl std::io::Read for ElicitingClient {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.current.len() {
            if !self.lines.is_empty() {
                self.current = format!("{}\n", self.lines.remove(0)).into_bytes();
            } else if let (Some(action), false) = (self.answer, self.done) {
                let deadline = Instant::now() + Duration::from_secs(10);
                let q = loop {
                    if let Some(q) = self.question() {
                        break q;
                    }
                    assert!(Instant::now() < deadline, "the server never asked the client");
                    std::thread::sleep(Duration::from_millis(5));
                };
                self.done = true;
                self.current = format!("{}\n", json!({"jsonrpc": "2.0", "id": q["id"], "result": {"action": action}})).into_bytes();
            } else {
                if self.answer.is_none() {
                    // Give a worker time to finish a call that must not ask.
                    std::thread::sleep(Duration::from_millis(500));
                }
                return Ok(0);
            }
            self.pos = 0;
        }
        let n = buf.len().min(self.current.len() - self.pos);
        buf[..n].copy_from_slice(&self.current[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

/// Call a consent-gated tool against a client that does or does not offer elicitation.
fn consent_over_mcp(elicitation: bool, answer: Option<&'static str>) -> (Vec<Value>, Value) {
    let capabilities = if elicitation { json!({"elicitation": {}}) } else { json!({}) };
    let lines = vec![
        req(1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": capabilities, "clientInfo": {"name": "t", "version": "1"}})).to_string(),
        req(2, "tools/call", json!({"name": "build_command_run", "arguments": {"command": "echo hi"}})).to_string(),
    ];
    let engine = Arc::new(Engine::new(craft_anything_engine::testing::session()));
    let buf = Buf::default();
    let client = ElicitingClient { sent: buf.clone(), lines, answer, current: Vec::new(), pos: 0, done: false };
    serve(engine, ServerOptions { all_tools: true, ..Default::default() }, std::io::BufReader::new(client), Box::new(buf.clone())).unwrap();
    let out: Vec<Value> = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let result = response(&out, 2)["result"].clone();
    (out, result)
}

/// Error 4: over MCP the person was never asked, so consent-gated tools could not run.
#[test]
fn an_accepted_elicitation_lets_the_gated_call_run() {
    let (out, result) = consent_over_mcp(true, Some("accept"));
    assert!(out.iter().any(|m| m["method"] == "elicitation/create"), "the client is asked: {out:?}");
    // The tool itself may refuse for its own reasons here (no build running); consent is not one.
    assert!(!result.to_string().contains("consent_required"), "{result}");
}

#[test]
fn a_declined_or_cancelled_elicitation_never_runs_the_call() {
    for action in ["decline", "cancel"] {
        let (out, result) = consent_over_mcp(true, Some(action));
        assert!(out.iter().any(|m| m["method"] == "elicitation/create"));
        assert_eq!(result["isError"], true, "{action}: {result}");
        let text = result["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("consent_required"), "{text}");
    }
}

#[test]
fn without_elicitation_the_error_names_the_ways_to_approve() {
    let (out, result) = consent_over_mcp(false, None);
    assert!(out.iter().all(|m| m["method"] != "elicitation/create"), "a client without the capability is not asked");
    assert_eq!(result["isError"], true, "{result}");
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(text.contains("--allow-run") && text.contains("inbox") && text.contains("ask_before_running"), "{text}");
}

fn list_changed(buf: &Buf) -> usize {
    let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    text.lines().filter(|l| l.contains("notifications/tools/list_changed")).count()
}

/// Error 5: Deep mode changes what the list holds, so the client has to be told.
#[test]
fn changing_deep_mode_tells_the_client_the_tool_list_changed() {
    let mut session = craft_anything_engine::testing::session();
    session.settings.deep_mode = false;
    let engine = Arc::new(Engine::new(session));
    let input = format!("{}\n", req(1, "tools/call", json!({"name": "settings_set", "arguments": {"key": "deep_mode", "value": true}})));
    let buf = Buf::default();
    serve(engine.clone(), ServerOptions::default(), std::io::Cursor::new(input.into_bytes()), Box::new(buf.clone())).unwrap();
    assert!(!engine.session().clean_room(), "the setting changed");
    assert!(list_changed(&buf) >= 1, "no list_changed notice after deep_mode");
}

/// Enabling a toolset that adds nothing new still tells the client when Deep mode made tools
/// appear since it last looked.
#[test]
fn a_noop_enable_toolset_still_reports_a_changed_list() {
    let mut session = craft_anything_engine::testing::session();
    session.settings.deep_mode = false;
    let engine = Arc::new(Engine::new(session));
    let buf = Buf::default();
    let server = Server::new(engine.clone(), ServerOptions::default(), Box::new(buf.clone()));
    server.call_enable(&json!({"toolset": "all"})).unwrap();
    let after_enable = list_changed(&buf);
    engine.session().settings.deep_mode = true;
    let out = server.call_enable(&json!({"toolset": "all"})).unwrap();
    assert!(list_changed(&buf) > after_enable, "Deep mode showed more tools");
    assert_eq!(out.to_json()["result"]["enabled"], json!([]), "nothing new was enabled");
}
