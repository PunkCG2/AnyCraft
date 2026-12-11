//! The request figures in the app without a screen, with an AI call against a stand-in server.
//! The request table is the whole process's, so this binary holds one test.

use craft_anything_ai::{BackendConfig, BackendEntry, BackendKind, BackendOptions, Conversation};
use craft_anything_engine::Mode;
use craft_anything_testkit::http::read_request;
use craft_anything_ui_egui::{CraftApp, demo};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT as _, Queryable as _};
use std::io::Write as _;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Sender, channel};
use std::time::{Duration, Instant};

const BACKEND: &str = "Stand-in";
/// A message the stand-in answers with HTTP 429.
const REFUSE: &str = "Refuse me";

struct Server {
    url: String,
    /// How many HTTP requests arrived.
    got: Arc<AtomicUsize>,
    asked: Arc<AtomicUsize>,
    /// Lets one held model request have its reply.
    reply: Sender<()>,
}

fn server() -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/v1", listener.local_addr().unwrap());
    let (got, asked) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (reply, wait) = channel();
    let (counts, posts) = (got.clone(), asked.clone());
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let Some((first, body)) = read_request(&mut stream) else { continue };
            counts.fetch_add(1, Ordering::SeqCst);
            if first.starts_with("GET ") {
                write!(stream, "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").unwrap();
                continue;
            }
            posts.fetch_add(1, Ordering::SeqCst);
            if String::from_utf8_lossy(&body).contains(REFUSE) {
                write!(stream, "HTTP/1.1 429 Too Many Requests\r\nretry-after: 7\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").unwrap();
                continue;
            }
            let _ = wait.recv_timeout(Duration::from_secs(60));
            let body = "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n";
            let _ = write!(stream, "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len());
        }
    });
    Server { url, got, asked, reply }
}

fn until(h: &mut Harness<'static, CraftApp>, what: &str, mut done: impl FnMut(&mut Harness<'static, CraftApp>) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        h.run_steps(2);
        if done(h) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn tab_to(h: &mut Harness<'static, CraftApp>, label: &str) {
    for _ in 0..100 {
        h.key_press(egui::Key::Tab);
        h.run_steps(2);
        if h.query_by_label(label).is_some_and(|node| node.is_focused()) {
            return;
        }
    }
    panic!("the keyboard doesn't reach {label}");
}

fn send(h: &mut Harness<'static, CraftApp>, server: &Server, message: &str) -> Box<dyn Conversation> {
    let before = server.asked.load(Ordering::SeqCst);
    let mut chat = h.state().hub.start(Some(BACKEND), false).unwrap();
    chat.send(message);
    until(h, "the model request arrives", |_| server.asked.load(Ordering::SeqCst) > before);
    chat
}

fn finish(h: &mut Harness<'static, CraftApp>, chat: &mut Box<dyn Conversation>) {
    until(h, "the turn ends", |_| {
        chat.poll();
        !chat.is_busy()
    });
}

#[test]
fn the_title_bar_shows_the_request_figures_after_the_first_request() {
    let mut h = Harness::builder().with_size(egui::vec2(1280.0, 820.0)).with_max_steps(32).build_eframe(|cc| {
        CraftApp::setup_test_context(&cc.egui_ctx);
        demo::app(demo::engine(Mode::Beginner, true))
    });
    h.run_steps(4);
    assert!(h.query_by_label_contains("req/min").is_none(), "no label before the first request");

    let server = server();
    let config = BackendConfig {
        name: BACKEND.into(),
        kind: BackendKind::OpenaiCompatible,
        model: "m".into(),
        base_url: Some(server.url.clone()),
        ssh_host: None,
        enabled: true,
    };
    let options = BackendOptions { requests_per_minute: Some(600), ..Default::default() };
    h.state().hub.add_backend_with(BackendEntry { config, options }, None).unwrap();
    h.state_mut().refresh_backends();
    let mut chat = send(&mut h, &server, "Hello");
    until(&mut h, "the label shows the delay in words", |h| {
        h.query_by_label_contains(&format!("{BACKEND} · ")).is_some() && h.query_by_label_contains("no reply ").is_some()
    });
    server.reply.send(()).unwrap();
    finish(&mut h, &mut chat);
    let text = format!("{BACKEND} · {} req/min", server.got.load(Ordering::SeqCst));
    h.run_steps(2);
    h.get_by_label(&text);
    h.state_mut().set_mode(Mode::Experienced);
    h.run_steps(4);
    h.get_by_label(&text);

    let mut chat = send(&mut h, &server, REFUSE);
    finish(&mut h, &mut chat);
    let text = format!("{BACKEND} · {} req/min", server.got.load(Ordering::SeqCst));
    h.run_steps(2);
    h.get_by_label_contains(&format!("{BACKEND}: new HTTP 429 refusal"));
    tab_to(&mut h, &text);
    h.key_press(egui::Key::Enter);
    until(&mut h, "the list shows the spacing setting", |h| h.query_by_label_contains("request spacing: at most 600 per minute").is_some());
    h.get_by_label("AI requests");
    h.get_by_label_contains("Other apps and other Craft Anything processes aren't included");
    h.key_press(egui::Key::Tab);
    h.run_steps(2);
    assert!(h.query_all_by_label_contains("Success (HTTP 200)").next().is_some(), "a row shows the status of a success too");
    let newest = h.get_by_label_contains("HTTP 429: the service refused the request. The cause can be your request rate or high demand.");
    assert!(newest.is_focused(), "the newest request is the first row after Close");
    let node = newest.accesskit_node();
    let row = node.value().or_else(|| node.label()).unwrap_or_default();
    assert!(
        row.contains(&format!("{BACKEND} · m · Model reply")) && row.contains("first text unknown") && row.contains("Retry time from the service: 7 s"),
        "{row}"
    );
    h.key_press(egui::Key::Escape);
    h.run_steps(4);
    assert!(h.query_by_label("AI requests").is_none(), "Esc closes the list");
    assert!(h.get_by_label(&text).is_focused(), "and gives the focus back to the label");
}
