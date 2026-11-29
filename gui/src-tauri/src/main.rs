//! MALHOUND Tauri shell.
//!
//! The shell owns desktop packaging and controlled communication between the
//! GUI and the local Python orchestrator, which it launches as a persistent
//! sidecar (`malhound-orchestrator serve`). The sidecar runs analysis jobs
//! on worker threads, so long analyses never block the GUI and are
//! cancellable through the `cancel_job` action. If the sidecar cannot start
//! or dies mid-call, each call falls back to one-shot
//! `malhound-orchestrator call` mode (synchronous, no cancellation) so the
//! GUI keeps working. Only the command surface below is exposed; the GUI
//! never touches the filesystem or binaries directly, and no command path
//! executes a sample on this host.
//!
//! NOTE: this file has not been compile-checked on the build host (no Rust
//! toolchain there); it is verified at packaging time (P4).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use tauri::State;

struct Sidecar {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

struct Orchestrator(Mutex<Option<Sidecar>>);

#[derive(Serialize)]
struct BridgeResult {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Resolve the orchestrator: prefer the bundled sidecar next to the app
/// executable (packaged install), fall back to PATH (development).
fn orchestrator_command() -> Command {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for name in ["malhound-orchestrator.exe", "malhound-orchestrator"] {
                let cand = dir.join(name);
                if cand.exists() {
                    return Command::new(cand);
                }
            }
        }
    }
    Command::new("malhound-orchestrator")
}

fn spawn_sidecar() -> Result<Sidecar, String> {
    let mut child = orchestrator_command()
        .arg("serve")
        // Defence in depth for MH1-RPT-001: every file the orchestrator
        // writes already names encoding="utf-8"; this keeps Python from
        // falling back to a legacy locale encoding anywhere we missed.
        .env("PYTHONUTF8", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("orchestrator not found: {e}"))?;
    let stdin = child.stdin.take().ok_or("sidecar has no stdin")?;
    let stdout = child.stdout.take().ok_or("sidecar has no stdout")?;
    Ok(Sidecar {
        child,
        stdin,
        stdout: BufReader::new(stdout),
        next_id: 0,
    })
}

fn kill_sidecar(sc: &mut Sidecar) {
    let _ = sc.child.kill();
    let _ = sc.child.wait();
}

/// One request/response exchange with the persistent sidecar. Matches the
/// response by id; skips any line that is not ours.
fn call_via_sidecar(sc: &mut Sidecar, action: &str, payload: &str) -> Result<BridgeResult, String> {
    sc.next_id += 1;
    let id = sc.next_id;
    let payload_json: Value = serde_json::from_str(payload).unwrap_or_else(|_| json!({}));
    let line = json!({ "id": id, "action": action, "payload": payload_json });
    writeln!(sc.stdin, "{}", line).map_err(|e| format!("sidecar write failed: {e}"))?;
    sc.stdin.flush().map_err(|e| format!("sidecar flush failed: {e}"))?;
    let mut buf = String::new();
    loop {
        buf.clear();
        let n = sc
            .stdout
            .read_line(&mut buf)
            .map_err(|e| format!("sidecar read failed: {e}"))?;
        if n == 0 {
            return Err("sidecar closed its output".to_string());
        }
        let v: Value = match serde_json::from_str(buf.trim()) {
            Ok(v) => v,
            Err(_) => continue, // not JSON: not ours, skip
        };
        if v.get("id").and_then(Value::as_u64) != Some(id) {
            continue; // a response to another request; single-threaded GUI, but be safe
        }
        if v.get("ok").and_then(Value::as_bool) == Some(true) {
            let result = v.get("result").cloned().unwrap_or(Value::Null);
            return Ok(BridgeResult {
                ok: true,
                stdout: serde_json::to_string(&result).unwrap_or_default(),
                stderr: String::new(),
            });
        }
        let err = v
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("unknown orchestrator error")
            .to_string();
        return Ok(BridgeResult {
            ok: false,
            stdout: String::new(),
            stderr: err,
        });
    }
}

/// Start the orchestrator sidecar if it is not running.
#[tauri::command]
fn orchestrator_start(state: State<Orchestrator>) -> Result<bool, String> {
    let mut guard = state.0.lock().map_err(|e| e.to_string())?;
    if guard.is_some() {
        return Ok(true);
    }
    *guard = Some(spawn_sidecar()?);
    Ok(true)
}

/// One JSON-in / JSON-out call into the orchestrator. Prefers the
/// persistent serve-mode sidecar (async jobs, cancellation); falls back
/// to a one-shot `call` process when the sidecar is unavailable.
#[tauri::command]
fn orchestrator_call(
    state: State<Orchestrator>,
    action: String,
    payload: String,
) -> Result<BridgeResult, String> {
    {
        let mut guard = state.0.lock().map_err(|e| e.to_string())?;
        if guard.is_none() {
            if let Ok(sc) = spawn_sidecar() {
                *guard = Some(sc);
            }
        }
        if let Some(sc) = guard.as_mut() {
            match call_via_sidecar(sc, &action, &payload) {
                Ok(res) => return Ok(res),
                Err(_) => {
                    // Sidecar died: kill it, drop it, and fall back.
                    kill_sidecar(sc);
                    *guard = None;
                }
            }
        }
    }
    let output = orchestrator_command()
        .arg("call")
        .arg(&action)
        .arg(&payload)
        .output()
        .map_err(|e| format!("orchestrator call failed: {e}"))?;
    Ok(BridgeResult {
        ok: output.status.success(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(Orchestrator(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![
            orchestrator_start,
            orchestrator_call
        ])
        .run(tauri::generate_context!())
        .expect("error while running MALHOUND");
}
