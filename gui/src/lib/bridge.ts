// Typed bridge to the orchestrator through the Tauri command layer.
// The GUI carries no analysis logic; every call is JSON in / JSON out.
import { invoke } from "@tauri-apps/api/core";
import { awaitJob } from "./jobs";
import { FIXTURE } from "./fixture";

interface BridgeResult {
  ok: boolean;
  stdout: string;
  stderr: string;
}

export async function call<T>(action: string, payload: object): Promise<T> {
  // Dev-only fixture harness with canned orchestrator responses
  // (tree-shaken out of production bundles; see lib/fixture.ts).
  const fx = FIXTURE;
  if (fx) {
    // Preview harnesses record which actions the page actually asked for, so
    // a screenshot can show that the graph path never requested the artifact.
    const trace = (window as any).__MALHOUND_CALLS__;
    if (Array.isArray(trace)) trace.push(action);
    const v = typeof fx[action] === "function" ? fx[action](payload) : fx[action];
    if (v === undefined) throw new Error(`fixture missing action ${action}`);
    return v as T;
  }
  const res = await invoke<BridgeResult>("orchestrator_call", {
    action,
    payload: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(res.stderr || `call ${action} failed`);
  return JSON.parse(res.stdout) as T;
}

export const api = {
  createInvestigation: (name: string) =>
    call<{ id: number }>("create_investigation", { name }),
  listInvestigations: () => call<any[]>("list_investigations", {}),
  registerUserPath: (path: string) =>
    invoke<boolean>("register_user_path", { path }),
  importSample: (investigation_id: number, path: string) =>
    call<{ sample_id: number }>("import_sample", { investigation_id, path }),
  runStatic: (sample_id: number) =>
    call<any>("run_static_analysis", { sample_id }),
  runDisasm: (sample_id: number) =>
    call<any>("run_disassembly", { sample_id }),
  correlate: (sample_id: number) =>
    call<{ created_hypotheses: number[] }>("correlate", { sample_id }),
  hypotheses: (sample_id: number) =>
    call<any[]>("get_hypotheses", { sample_id }),
  setHypothesisState: (hypothesis_id: number, state: string) =>
    call("set_hypothesis_state", { hypothesis_id, state }),
  addAnnotation: (target_type: string, target_id: number, body: string) =>
    call("add_annotation", { target_type, target_id, body }),
  requestDynamicRun: (sample_id: number, vm_name: string) =>
    call<any>("request_dynamic_run", { sample_id, vm_name }),
  stopDynamicRun: (run_id: number) =>
    call("stop_dynamic_run", { run_id }),
  timeline: (run_id: number, filters: object = {}) =>
    call<any[]>("timeline", { run_id, ...filters }),
  exportReport: (investigation_id: number, dest: string, format: string) =>
    call("export_report", { investigation_id, dest, format }),
  jobs: () => call<any[]>("list_jobs", {}),
  cancelJob: (job_id: number) =>
    call<{ canceled: boolean; note?: string }>("cancel_job", { job_id }),
  // Long analyses submit asynchronously in serve mode and return a job
  // id; waitJob polls until the job reaches a terminal state, then
  // resolves with the job row (its detail carries the worker result).
  waitJob: (job_id: number): Promise<any> =>
    awaitJob({ job_id }, () => call<any[]>("list_jobs", {})),
  // Run an action and resolve only when its job (if any) has finished.
  runAndWait: async (p: Promise<any>): Promise<any> =>
    awaitJob(await p, () => call<any[]>("list_jobs", {})),
  listSamples: (investigation_id: number) =>
    call<any[]>("list_samples", { investigation_id }),
  getFindings: (sample_id: number, stage?: string) =>
    call<any[]>("get_findings", { sample_id, ...(stage ? { stage } : {}) }),
  runDeepPe: (sample_id: number) =>
    call<any>("run_deep_pe", { sample_id }),
  runRecursiveDisasm: (sample_id: number) =>
    call<any>("run_recursive_disasm", { sample_id }),
  getCfg: (sample_id: number) =>
    call<any>("get_cfg", { sample_id }),
  // A selection of the call graph: one function plus its callers and
  // callees within `depth` hops, capped. The viewer draws this, never the
  // whole call graph of a large binary.
  // Function list and counts without the blocks: the graph path uses this so
  // it never pulls the whole artifact.
  getCfgSummary: (sample_id: number) =>
    call<any>("get_cfg_summary", { sample_id }),
  // One block's instructions, fetched when the reader opens it.
  getBlockDetail: (sample_id: number, block_start: string) =>
    call<any>("get_block_detail", { sample_id, block_start }),
  // The call-graph tab asks once for everything it holds: the summary, the
  // selection (or the entire graph) and at most one open detail. The server
  // measures the three together against the viewer budget, which three
  // separate calls could not do.
  getGraphBundle: (
    sample_id: number,
    function_va?: string,
    node_cap?: number,
    mode?: string,
    detail_block?: string | null,
    depth?: number
  ) =>
    call<any>("get_graph_bundle", {
      sample_id,
      ...(function_va ? { function_va } : {}),
      ...(node_cap != null ? { node_cap } : {}),
      ...(mode ? { mode } : {}),
      ...(detail_block ? { detail_block } : {}),
      ...(depth ? { depth } : {}),
    }),
  getCallGraph: (
    sample_id: number,
    function_va?: string,
    depth?: number,
    node_cap?: number,
    caller_cap?: number,
    callee_cap?: number,
    mode?: string
  ) =>
    call<any>("get_call_graph", {
      sample_id,
      ...(function_va ? { function_va } : {}),
      ...(depth ? { depth } : {}),
      ...(node_cap ? { node_cap } : {}),
      ...(caller_cap != null ? { caller_cap } : {}),
      ...(callee_cap != null ? { callee_cap } : {}),
      ...(mode ? { mode } : {}),
    }),
  runPseudoc: (sample_id: number, function_va?: string) =>
    call<any>("run_pseudoc", { sample_id, ...(function_va ? { function_va } : {}) }),
  runStringDecoding: (sample_id: number) =>
    call<any>("run_string_decoding", { sample_id }),
  findDecodeStubs: (sample_id: number) =>
    call<any[]>("find_decode_stubs", { sample_id }),
  emulateRange: (sample_id: number, start_rva: string) =>
    call<any>("emulate_range", { sample_id, start_rva }),
  runRules: (sample_id: number) =>
    call<any>("run_rules", { sample_id }),
  verifyVm: (vm_name: string, allow_contained_network: boolean = false,
             use_saved_profile: boolean = false) =>
    call<any>("verify_vm", { vm_name, allow_contained_network,
                             use_saved_profile }),
  listVmProfiles: () => call<any[]>("list_vm_profiles", {}),
  saveVmProfile: (profile: object) =>
    call<any>("save_vm_profile", profile),
  deleteVmProfile: (name: string) =>
    call<any>("delete_vm_profile", { name }),
  preflightVm: (vm_name: string, guest_password: string = "") =>
    call<any>("preflight_vm", { vm_name, guest_password }),
  requestRun: (sample_id: number, vm_name: string,
               guest_password: string = "") =>
    call<any>("request_dynamic_run", { sample_id, vm_name, guest_password }),
  listRuns: (sample_id?: number) =>
    call<any[]>("list_runs", sample_id ? { sample_id } : {}),
  setAddressNote: (sample_id: number, address: string, kind: string,
                   body: string) =>
    call("set_address_note", { sample_id, address, kind, body }),
  listAddressNotes: (sample_id: number) =>
    call<any[]>("list_address_notes", { sample_id }),
  listAnnotations: (target_type: string, target_id: number) =>
    call<any[]>("list_annotations", { target_type, target_id }),
  investigationOverview: (investigation_id: number) =>
    call<any>("investigation_overview", { investigation_id }),
  deleteInvestigation: (investigation_id: number) =>
    call<any>("delete_investigation", { investigation_id }),
  renameInvestigation: (investigation_id: number, name: string) =>
    call<any>("rename_investigation", { investigation_id, name }),
  diffRuns: (run_id_a: number, run_id_b: number) =>
    call<any>("diff_runs", { run_id_a, run_id_b }),
  compareSamples: (sample_ids: number[]) =>
    call<any>("compare_samples", { sample_ids }),
  compareInvestigation: (investigation_id: number) =>
    call<any>("compare_samples", { investigation_id }),
  previewReport: (investigation_id: number) =>
    call<{ html: string; path: string }>("preview_report", { investigation_id }),
};
