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
//! The Windows and Linux build workflows compile this file on every push
//! (.github/workflows/windows-build.yml and linux-build.yml), and their
//! output is what the release installers are built from.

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

/// MH1-GUI-003: the webview may only reach these orchestrator actions.
/// The list mirrors src/lib/bridge.ts one-for-one; anything else is
/// refused before the sidecar is touched.
const ALLOWED_ACTIONS: &[&str] = &[
    "add_annotation", "cancel_job", "compare_samples", "correlate",
    "create_investigation", "delete_investigation", "delete_vm_profile",
    "diff_runs", "emulate_range", "export_project", "export_report",
    "find_decode_stubs", "get_cfg", "get_findings", "get_hypotheses",
    "get_runs", "import_sample", "investigation_overview",
    "list_address_notes", "list_annotations", "list_investigations",
    "list_jobs", "list_runs", "list_samples", "list_vm_profiles",
    "preflight_vm", "preview_report", "rename_investigation",
    "request_dynamic_run", "run_deep_pe", "run_disassembly", "run_pseudoc",
    "run_recursive_disasm", "run_rules", "run_static_analysis",
    "run_string_decoding", "save_vm_profile", "set_address_note",
    "set_hypothesis_state", "stop_dynamic_run", "timeline", "verify_vm",
];

/// MH1-JOB-005: actions whose one-shot fallback re-execution could
/// double-apply state (create/import/delete/mutate/analyze). When the
/// sidecar dies MID-CALL the call may already have run, so these never
/// fall back; the error is reported instead. Read-only actions may.
const NON_IDEMPOTENT_ACTIONS: &[&str] = &[
    "add_annotation", "cancel_job", "compare_samples", "correlate",
    "create_investigation", "delete_investigation", "delete_vm_profile",
    "diff_runs", "emulate_range", "export_project", "export_report",
    "import_sample", "rename_investigation", "request_dynamic_run",
    "run_deep_pe", "run_disassembly", "run_pseudoc", "run_recursive_disasm",
    "run_rules", "run_static_analysis", "run_string_decoding",
    "save_vm_profile", "set_address_note", "set_hypothesis_state",
    "stop_dynamic_run",
];

/// Payload fields that carry a filesystem path for a given action. The
/// path must be one the user picked (registered via register_user_path)
/// or inside a directory the user picked.
fn path_fields(action: &str) -> &'static [&'static str] {
    match action {
        "import_sample" => &["path"],
        "export_report" | "export_project" => &["dest"],
        _ => &[],
    }
}

/// Paths the user explicitly chose through the file dialog.
struct ApprovedPaths(Mutex<Vec<std::path::PathBuf>>);

fn path_is_approved(approved: &ApprovedPaths, path: &std::path::Path) -> bool {
    let guard = approved.0.lock().map(|g| {
        g.iter().any(|root| path == root || path.starts_with(root))
    });
    guard.unwrap_or(false)
}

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

/// Register a filesystem path the user picked through the file dialog.
/// import/export actions may only touch registered paths (MH1-GUI-003c).
#[tauri::command]
fn register_user_path(
    approved: State<ApprovedPaths>,
    path: String,
) -> Result<bool, String> {
    let p = std::path::PathBuf::from(&path);
    let mut guard = approved.0.lock().map_err(|e| e.to_string())?;
    if !guard.iter().any(|x| *x == p) {
        guard.push(p);
    }
    Ok(true)
}

/// One JSON-in / JSON-out call into the orchestrator. Prefers the
/// persistent serve-mode sidecar (async jobs, cancellation); falls back
/// to a one-shot `call` process for read-only actions when the sidecar
/// is unavailable.
#[tauri::command]
fn orchestrator_call(
    state: State<Orchestrator>,
    approved: State<ApprovedPaths>,
    action: String,
    payload: String,
) -> Result<BridgeResult, String> {
    // MH1-GUI-003a: allowlist the action surface.
    if !ALLOWED_ACTIONS.contains(&action.as_str()) {
        return Err(format!("action not allowed: {action}"));
    }
    // MH1-GUI-003c: path arguments must be user-picked locations.
    if !path_fields(&action).is_empty() {
        let payload_json: Value =
            serde_json::from_str(&payload).unwrap_or_else(|_| json!({}));
        for field in path_fields(&action) {
            if let Some(raw) = payload_json.get(field).and_then(Value::as_str) {
                let p = std::path::PathBuf::from(raw);
                if !path_is_approved(&approved, &p) {
                    return Err(format!(
                        "path was not chosen through the file dialog: {raw}"));
                }
            }
        }
    }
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
                    // Sidecar died mid-call. The call may already have
                    // executed, so non-idempotent actions must NOT be
                    // re-run through the one-shot fallback (MH1-JOB-005).
                    kill_sidecar(sc);
                    *guard = None;
                    if NON_IDEMPOTENT_ACTIONS.contains(&action.as_str()) {
                        return Err(format!(
                            "orchestrator sidecar died during '{action}';                              not re-executed because the action is not                              idempotent - check the investigation state                              and retry deliberately"));
                    }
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
        .plugin(tauri_plugin_dialog::init())
        .manage(Orchestrator(Mutex::new(None)))
        .manage(ApprovedPaths(Mutex::new(Vec::new())))
        .invoke_handler(tauri::generate_handler![
            orchestrator_start,
            orchestrator_call,
            register_user_path
        ])
        .run(tauri::generate_context!())
        .expect("error while running MALHOUND");
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_action_is_not_in_the_allowlist() {
        assert!(!ALLOWED_ACTIONS.contains(&"not_allowed"));
        assert!(!ALLOWED_ACTIONS.contains(&"shell_exec"));
        assert!(ALLOWED_ACTIONS.contains(&"import_sample"));
        assert!(ALLOWED_ACTIONS.contains(&"list_jobs"));
    }

    #[test]
    fn non_idempotent_actions_never_fall_back() {
        for a in ["import_sample", "create_investigation",
                  "request_dynamic_run", "delete_investigation"] {
            assert!(NON_IDEMPOTENT_ACTIONS.contains(&a), "{a}");
        }
        for a in ["list_jobs", "get_findings", "timeline"] {
            assert!(!NON_IDEMPOTENT_ACTIONS.contains(&a), "{a}");
        }
    }

    #[test]
    fn path_policy_matches_registered_files_and_dirs() {
        let approved = ApprovedPaths(Mutex::new(vec![
            std::path::PathBuf::from("/home/user/samples"),
        ]));
        assert!(path_is_approved(
            &approved,
            std::path::Path::new("/home/user/samples/a.exe")));
        assert!(!path_is_approved(
            &approved,
            std::path::Path::new("/etc/passwd")));
        assert!(!path_is_approved(
            &approved,
            std::path::Path::new("/home/user/samples-elsewhere/x")));
    }
}
