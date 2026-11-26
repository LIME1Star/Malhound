import React from "react";
import { Finding } from "../lib/types";

function latest(findings: Finding[], kind: string) {
  const f = findings.filter((x) => x.kind === kind);
  return f.length ? f[f.length - 1].data : null;
}

function MethodBadge({ m }: { m: string }) {
  return <span className="badge">{m}</span>;
}

// Strings workspace: recovered encoded content with its method and the
// standing caveat that presence is not runtime use.
export function StringsView({ findings }: { findings: Finding[] }) {
  const xor = latest(findings, "xor_decode");
  const stack = latest(findings, "stack_strings");
  const emul = latest(findings, "emulation_recovery");
  const ran = xor || stack || emul;
  if (!ran)
    return (
      <div className="empty">
        No string-decoding runs yet. Run "decode strings" or "emulate_range"
        from the sample bar.
      </div>
    );
  return (
    <>
      <h1>Strings</h1>
      <p className="note">
        Recovered strings are evidence of content, not of execution: presence
        in the binary never proves runtime use.
      </p>
      {xor && (
        <div className="card">
          <h3>XOR-decoded (single byte) — {xor.count ?? xor.recovered?.length ?? 0}</h3>
          {(xor.recovered ?? []).slice(0, 200).map((r: any, i: number) => (
            <div key={i} className="srow">
              <MethodBadge m="xor_decode" />
              <span className="mono">{r.value ?? r.text}</span>
              <span className="note">
                key {r.key} @ {r.offset}
              </span>
            </div>
          ))}
          <div className="note">
            Multi-byte and rolling XOR are out of scope for this pass.
          </div>
        </div>
      )}
      {stack && (
        <div className="card">
          <h3>Stack strings — {stack.count ?? stack.recovered?.length ?? 0}</h3>
          {(stack.recovered ?? []).slice(0, 200).map((r: any, i: number) => (
            <div key={i} className="srow">
              <MethodBadge m="stack_string" />
              <span className="mono">{r.value ?? r.text}</span>
              <span className="note">@ {r.va ?? r.offset}</span>
            </div>
          ))}
        </div>
      )}
      {emul && (
        <div className="card">
          <h3>Emulation recovery</h3>
          <div className="note">
            stop reason: {emul.stop_reason}; instructions executed:{" "}
            {emul.instructions_executed}
          </div>
          {(emul.recovered_preview ?? []).map((r: any, i: number) => (
            <div key={i} className="srow">
              <MethodBadge m={r.method ?? "micro_emulation"} />
              <span className="mono">{r.value}</span>
              <span className="note">@ {r.offset ?? r.va}</span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}
