//! Gemini Windows Bridge — native GPUI app.
//!
//! Pick a folder, flip the rounded toggle ON, and the app serves a
//! folder-jailed MCP server locally and exposes it to the internet through a
//! permanent Tailscale Funnel URL (`https://<device>.<tailnet>.ts.net/mcp`),
//! which you paste into Gemini Web as a custom MCP connector.
//!
//! Debug aid (no GUI): `--headless <folder> <port>` serves the MCP endpoint
//! directly, useful for curl/OAuth smoke tests.

mod mcp;

use gpui::{
    App, AppContext, Bounds, ClipboardItem, Context, InteractiveElement, IntoElement,
    ParentElement, PathPromptOptions, QuitMode, Render, StatefulInteractiveElement, Styled,
    TaskExt, Window, WindowBounds, WindowOptions, div, px, rgb, size,
};
use gpui_platform::application;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

const LOCAL_PORT: u16 = 18765;

// Palette
const BG: u32 = 0x111418;
const PANEL: u32 = 0x1a1f27;
const BORDER: u32 = 0x2a3140;
const TEXT: u32 = 0xe8ebf1;
const MUTED: u32 = 0x9aa5b5;
const BLUE: u32 = 0x2563eb;
const BLUE_HOVER: u32 = 0x1d4ed8;
const GREEN: u32 = 0x16c784;
const GREEN_DARK: u32 = 0x15803d;
const RED: u32 = 0xef4444;
const AMBER: u32 = 0xf59e0b;
const TOGGLE_OFF: u32 = 0x3a4356;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Off,
    /// MCP server running locally, but the public tunnel is down.
    LocalOnly,
    /// MCP running and Tailscale Funnel up: reachable from the internet.
    Online,
}

struct StartOutcome {
    handle: tokio::task::JoinHandle<()>,
    mode: Mode,
    public_url: String,
    messages: Vec<String>,
}

struct BridgeApp {
    folder: Option<PathBuf>,
    mode: Mode,
    busy: bool,
    public_url: String,
    logs: Vec<String>,
    shared: Arc<mcp::Shared>,
    runtime: tokio::runtime::Handle,
    server: Option<tokio::task::JoinHandle<()>>,
}

impl BridgeApp {
    fn new(shared: Arc<mcp::Shared>, runtime: tokio::runtime::Handle) -> Self {
        let folder = std::env::var_os("GEMINI_BRIDGE_FOLDER")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .or_else(load_saved_folder);
        let dns = tailscale_dns();
        let public_url = match &dns {
            Some(d) => format!("https://{}mcp", d),
            None => "unavailable — install Tailscale, sign in, then toggle on".into(),
        };
        let mut app = Self {
            folder: folder.clone(),
            mode: Mode::Off,
            busy: false,
            public_url,
            logs: Vec::new(),
            shared,
            runtime,
            server: None,
        };
        app.log("Ready. Pick a folder, then flip the toggle ON.");
        if let Some(f) = &folder {
            app.log(format!("Restored last folder: {}", f.display()));
        }
        if dns.is_none() {
            app.log("Tailscale not reachable (not installed or not signed in). \
                     Install from https://tailscale.com/download and sign in once.");
        }
        app
    }

    fn log(&mut self, msg: impl Into<String>) {
        self.logs.push(msg.into());
        if self.logs.len() > 40 {
            self.logs.remove(0);
        }
    }

    /// Pull tool-call / OAuth log lines from the MCP server thread.
    fn drain_shared(&mut self) -> bool {
        let mut q = self.shared.logs.lock().unwrap();
        let mut any = false;
        while let Some(line) = q.pop_front() {
            self.logs.push(line);
            any = true;
        }
        if self.logs.len() > 40 {
            let excess = self.logs.len() - 40;
            self.logs.drain(0..excess);
        }
        any
    }

    fn pick_folder(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Select folder to share with Gemini".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = rx.await;
            let picked: Option<PathBuf> = match result {
                Ok(Ok(Some(mut paths))) if !paths.is_empty() => Some(paths.remove(0)),
                Ok(Ok(_)) => None,
                Ok(Err(e)) => {
                    this.update(cx, |v, cx| {
                        v.log(format!("Folder picker error: {}", e));
                        cx.notify();
                    })
                    .ok();
                    return;
                }
                Err(_) => None,
            };
            if let Some(path) = picked {
                this.update(cx, |view, cx| {
                    let canon = path.canonicalize().unwrap_or(path);
                    view.folder = Some(canon.clone());
                    save_folder(&canon);
                    if view.mode != Mode::Off {
                        *view.shared.root.lock().unwrap() = Some(canon.clone());
                        view.log(format!("Shared folder switched to {}", canon.display()));
                    } else {
                        view.log(format!("Shared folder: {}", canon.display()));
                    }
                    cx.notify();
                })
                .ok();
            }
        })
        .detach();
    }

    fn toggle(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if self.mode == Mode::Off {
            let Some(folder) = self.folder.clone() else {
                self.log("Pick a folder first (Select Folder button).");
                cx.notify();
                return;
            };
            let canon = folder.canonicalize().unwrap_or(folder);
            self.busy = true;
            self.log(format!("Starting MCP server for {} …", canon.display()));
            cx.notify();

            let shared_bg = self.shared.clone();
            let runtime_bg = self.runtime.clone();
            cx.spawn(async move |this, cx| {
                let outcome = cx
                    .background_executor()
                    .spawn(async move { start_background(shared_bg, runtime_bg, canon) })
                    .await;
                this.update(cx, |view, cx| {
                    view.busy = false;
                    view.mode = outcome.mode;
                    view.public_url = outcome.public_url;
                    view.server = Some(outcome.handle);
                    for m in outcome.messages {
                        view.log(m);
                    }
                    cx.notify();
                })
                .ok();
            })
            .detach();
        } else {
            // OFF: abort local server immediately, remove the public Funnel route.
            if let Some(h) = self.server.take() {
                h.abort();
            }
            self.mode = Mode::Off;
            self.log("OFF — MCP server stopped, removing public tunnel route.");
            cx.notify();
            let shared_bg = self.shared.clone();
            cx.spawn(async move |this, cx| {
                let msg = cx
                    .background_executor()
                    .spawn(async move { funnel_stop() })
                    .await;
                shared_bg.log(msg);
                this.update(cx, |view, cx| {
                    view.drain_shared();
                    cx.notify();
                })
                .ok();
            })
            .detach();
        }
    }

    fn copy_url(&mut self, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(self.public_url.clone()));
        self.log(format!("Copied to clipboard: {}", self.public_url));
        cx.notify();
    }
}

impl Render for BridgeApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.drain_shared();
        let on = self.mode != Mode::Off;
        let (dot_color, state_text) = match self.mode {
            Mode::Off => (RED, "OFF — nothing is exposed"),
            Mode::LocalOnly => (AMBER, "LOCAL ONLY — MCP on, tunnel down (see log)"),
            Mode::Online => (GREEN, "ONLINE — Gemini can reach this PC"),
        };
        let folder_text = self
            .folder
            .as_ref()
            .map(|f| f.display().to_string())
            .unwrap_or_else(|| "No folder selected".to_string());
        let toggle_bg = if on { GREEN_DARK } else { TOGGLE_OFF };
        let knob_left = if on { px(43.0) } else { px(5.0) };
        let log_lines: Vec<String> = self.logs.clone();

        div()
            .size_full()
            .flex()
            .flex_col()
            .gap_4()
            .p_6()
            .bg(rgb(BG))
            .text_color(rgb(TEXT))
            .child(div().text_2xl().child("Gemini Windows Bridge"))
            .child(
                div()
                    .text_sm()
                    .text_color(rgb(MUTED))
                    .child("Exposes ONE local folder to Gemini Web (custom MCP connector) via a permanent Tailscale Funnel URL."),
            )
            // Folder picker row
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .flex()
                            .flex_1()
                            .flex_col()
                            .gap_1()
                            .child(div().text_xs().text_color(rgb(MUTED)).child("SHARED FOLDER"))
                            .child(div().text_sm().child(folder_text)),
                    )
                    .child(
                        div()
                            .id("select-folder")
                            .px_4()
                            .py_2()
                            .rounded_md()
                            .bg(rgb(BLUE))
                            .hover(|s| s.bg(rgb(BLUE_HOVER)))
                            .cursor_pointer()
                            .text_sm()
                            .on_click(cx.listener(|this, _, _, cx| this.pick_folder(cx)))
                            .child("Select Folder"),
                    ),
            )
            // Toggle + status row
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(div().w(px(16.0)).h(px(16.0)).rounded_full().bg(rgb(dot_color)))
                    .child(div().flex_1().text_sm().child(state_text.to_string()))
                    .child(div().text_sm().text_color(rgb(MUTED)).child(if on { "ON" } else { "OFF" }))
                    .child(
                        // Rounded pill toggle
                        div()
                            .id("power-toggle")
                            .relative()
                            .w(px(80.0))
                            .h(px(42.0))
                            .rounded_full()
                            .bg(rgb(toggle_bg))
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| this.toggle(cx)))
                            .child(
                                div()
                                    .absolute()
                                    .top(px(5.0))
                                    .left(knob_left)
                                    .w(px(32.0))
                                    .h(px(32.0))
                                    .rounded_full()
                                    .bg(rgb(0xffffff)),
                            ),
                    ),
            )
            // URL row
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child("MCP SERVER URL — paste into Gemini Web → Settings → Connected Apps → Custom apps"),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .flex_1()
                                    .text_sm()
                                    .font_family("monospace")
                                    .child(self.public_url.clone()),
                            )
                            .child(
                                div()
                                    .id("copy-url")
                                    .px_3()
                                    .py_2()
                                    .rounded_md()
                                    .bg(rgb(BLUE))
                                    .hover(|s| s.bg(rgb(BLUE_HOVER)))
                                    .cursor_pointer()
                                    .text_sm()
                                    .on_click(cx.listener(|this, _, _, cx| this.copy_url(cx)))
                                    .child("Copy URL"),
                            ),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(rgb(MUTED))
                            .child(format!("Local endpoint: http://127.0.0.1:{}/mcp", LOCAL_PORT)),
                    ),
            )
            // Activity log
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .p_4()
                    .rounded_lg()
                    .bg(rgb(PANEL))
                    .border_1()
                    .border_color(rgb(BORDER))
                    .child(div().text_xs().text_color(rgb(MUTED)).child("ACTIVITY LOG"))
                    .children(
                        log_lines
                            .into_iter()
                            .map(|line| div().text_xs().font_family("monospace").child(line)),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(MUTED))
                    .child("Warning: anyone who reaches the URL can complete OAuth auto-approve and use these tools, including run_command (shell in the shared folder). Turn OFF when done."),
            )
    }
}

// ---------------------------------------------------------------------------
// Background start/stop work
// ---------------------------------------------------------------------------

fn start_background(
    shared: Arc<mcp::Shared>,
    runtime: tokio::runtime::Handle,
    folder_canon: PathBuf,
) -> StartOutcome {
    let mut messages = Vec::new();
    // Pre-check the port so bind failure is reported in the UI, not silently.
    match std::net::TcpListener::bind(("127.0.0.1", LOCAL_PORT)) {
        Ok(l) => drop(l),
        Err(e) => {
            messages.push(format!(
                "Port {} is already in use ({}). Close the other app or restart this one.",
                LOCAL_PORT, e
            ));
            let handle = runtime.spawn(async {});
            return StartOutcome {
                handle,
                mode: Mode::Off,
                public_url: current_public_url(),
                messages,
            };
        }
    }

    *shared.root.lock().unwrap() = Some(folder_canon);
    let serve_shared = shared.clone();
    let handle = runtime.spawn(async move {
        if let Err(e) = mcp::serve(serve_shared.clone(), LOCAL_PORT).await {
            serve_shared.log(format!("MCP server error: {}", e));
        }
    });
    messages.push(format!(
        "MCP server listening on http://127.0.0.1:{}/mcp",
        LOCAL_PORT
    ));

    let (funnel_ok, funnel_msg) = funnel_start(LOCAL_PORT);
    messages.push(funnel_msg);
    if !funnel_ok {
        messages.push(
            "Fix: install Tailscale (https://tailscale.com/download), sign in once, \
             approving Funnel if prompted — then toggle OFF and ON again."
                .to_string(),
        );
    }

    StartOutcome {
        mode: if funnel_ok { Mode::Online } else { Mode::LocalOnly },
        public_url: current_public_url(),
        handle,
        messages,
    }
}

fn current_public_url() -> String {
    match tailscale_dns() {
        Some(d) => format!("https://{}mcp", d),
        None => "unavailable — install Tailscale, sign in, then toggle on".into(),
    }
}

// ---------------------------------------------------------------------------
// Tailscale helpers
// ---------------------------------------------------------------------------

fn tailscale_dns() -> Option<String> {
    let (ok, out, _err) = run_tailscale(&["status", "--json"], Duration::from_secs(10));
    if !ok {
        return None;
    }
    let v: serde_json::Value = serde_json::from_str(&out).ok()?;
    let dns = v.pointer("/Self/DNSName")?.as_str()?;
    let dns = dns.trim_end_matches('.');
    if dns.is_empty() {
        None
    } else {
        Some(format!("{}.", dns)) // keep trailing dot handling simple: "name.tailnet.ts.net."
    }
}

/// Run a `tailscale` subcommand with a hard time limit so the UI can never get
/// stuck in the "starting" state. Returns (success, stdout, stderr).
fn run_tailscale(args: &[&str], timeout: Duration) -> (bool, String, String) {
    let mut child = match std::process::Command::new("tailscale")
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return (
                false,
                String::new(),
                format!("`tailscale` not found ({}). Install Tailscale first.", e),
            )
        }
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(150));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return (
                    false,
                    String::new(),
                    format!(
                        "`tailscale {}` timed out after {}s (first run may need browser approval)",
                        args.join(" "),
                        timeout.as_secs()
                    ),
                );
            }
            Err(e) => {
                let _ = child.kill();
                return (false, String::new(), format!("tailscale process error: {}", e));
            }
        }
    }
    match child.wait_with_output() {
        Ok(out) => (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).trim().to_string(),
            String::from_utf8_lossy(&out.stderr).trim().to_string(),
        ),
        Err(e) => (
            false,
            String::new(),
            format!("failed to read tailscale output: {}", e),
        ),
    }
}

fn funnel_start(port: u16) -> (bool, String) {
    let (ok, stdout, stderr) =
        run_tailscale(&["funnel", "--bg", &port.to_string()], Duration::from_secs(25));
    if ok {
        (true, "Tailscale Funnel ON".to_string())
    } else {
        (false, format!("Funnel start failed: {} {}", stdout, stderr).trim().to_string())
    }
}

fn funnel_stop() -> String {
    let (ok, stdout, stderr) =
        run_tailscale(&["funnel", "--https=443", "off"], Duration::from_secs(15));
    if ok {
        "Tailscale Funnel OFF".to_string()
    } else {
        format!("Funnel stop reported: {} {}", stdout, stderr).trim().to_string()
    }
}

// ---------------------------------------------------------------------------
// Persistence: last folder in ~/.config/gemini-windows-bridge/folder.txt
// ---------------------------------------------------------------------------

fn state_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join(".config")
            .join("gemini-windows-bridge")
            .join("folder.txt"),
    )
}

fn load_saved_folder() -> Option<PathBuf> {
    let text = std::fs::read_to_string(state_path()?).ok()?;
    let p = PathBuf::from(text.trim());
    if p.is_dir() {
        Some(p)
    } else {
        None
    }
}

fn save_folder(path: &Path) {
    if let Some(sp) = state_path() {
        if let Some(parent) = sp.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&sp, path.display().to_string());
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() > 3 && args[1] == "--headless" {
        // Debug/testing mode: serve MCP without the GUI.
        //   gemini-windows-bridge --headless <folder> <port>
        let folder = PathBuf::from(&args[2]);
        let port: u16 = args[3].parse().unwrap_or(LOCAL_PORT);
        let canon = folder
            .canonicalize()
            .expect("headless folder does not exist");
        let shared = mcp::Shared::new();
        *shared.root.lock().unwrap() = Some(canon.clone());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        eprintln!(
            "headless MCP server for {} on http://127.0.0.1:{}/mcp (Ctrl+C to stop)",
            canon.display(),
            port
        );
        rt.block_on(async move {
            if let Err(e) = mcp::serve(shared, port).await {
                eprintln!("server error: {}", e);
            }
        });
        return;
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to create tokio runtime");
    let handle = runtime.handle().clone();
    std::mem::forget(runtime); // lives for the life of the app
    let shared = mcp::Shared::new();

    application()
        .with_quit_mode(QuitMode::LastWindowClosed)
        .run(move |cx: &mut App| {
            let bounds = Bounds::centered(None, size(px(780.0), px(620.0)), cx);
            let shared2 = shared.clone();
            let handle2 = handle.clone();
            cx.open_window(
                WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: Some(gpui::TitlebarOptions {
                        title: Some("Gemini Windows Bridge".into()),
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                move |_window, cx| {
                    cx.new(move |cx| {
                        let app = BridgeApp::new(shared2, handle2);
                        // Poll the MCP thread's log queue so tool calls appear live.
                        cx.spawn(async move |this, cx| loop {
                            cx.background_executor()
                                .timer(Duration::from_millis(700))
                                .await;
                            match this.update(cx, |view: &mut BridgeApp, cx| {
                                if view.drain_shared() {
                                    cx.notify();
                                }
                            }) {
                                Ok(_) => {}
                                Err(_) => break,
                            }
                        })
                        .detach();
                        app
                    })
                },
            )
            .detach_and_log_err(cx);
            cx.activate(true);
        });
}
