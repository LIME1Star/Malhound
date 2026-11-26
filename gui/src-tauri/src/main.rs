//! MALHOUND Tauri shell.
//!
//! The shell owns desktop packaging and controlled communication between the
//! GUI and the local Python orchestrator, which it launches as a sidecar
//! (`malhound-orchestrator serve`). Only the command surface below is
//! exposed; the GUI never touches the filesystem or binaries directly, and
//! no command path executes a sample.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use serde::Serialize;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use tauri::State;

struct Orchestrator(Mutex<Option<Child>>);

#[derive(Serialize)]
struct BridgeResult {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Start the orchestrator sidecar if it is not running.
#[tauri::command]
fn orchestrator_start(state: State<Orchestrator>) -> Result<bool, String> {
    let mut guard = state.0.lock().map_err(|e| e.to_string())?;
    if guard.is_some() {
        return Ok(true);
    }
    let child = Command::new("malhound-orchestrator")
        .arg("serve")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("orchestrator not found: {e}"))?;
    *guard = Some(child);
    Ok(true)
}

/// One JSON-in / JSON-out call into the orchestrator CLI. The CLI is the
/// defined interface; the GUI carries no analysis logic.
#[tauri::command]
fn orchestrator_call(action: String, payload: String) -> Result<BridgeResult, String> {
    let output = Command::new("malhound-orchestrator")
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
