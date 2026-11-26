import React, { useMemo, useState } from "react";
import { Finding, Sample } from "../lib/types";
import { AnalysisActions } from "../ui";
import { Icon } from "../icons";

function latest(findings: Finding[], kind: string) {
  const f = findings.filter((x) => x.kind === kind);
  return f.length ? f[f.length - 1].data : null;
}

// Binary Explorer: everything static about the executable - identity,
// sections with entropy, imports (searchable, expandable), deep structure,
// indicators and anomalies. Indicators are always shown with their caveat;
// a missing stage is listed, not hidden.

function EntropyBar({ value }: { value: number }) {
  const pct = Math.min(100, (value / 8) * 100);
  const high = value >= 7;
  return (
    <div className="entbar" title={`entropy ${value}`}>
      <div
        style={{
          width: `${pct}%`,
          background: high ? "var(--warn)" : "var(--accent-dim)",
        }}
      />
    </div>
  );
}

function DllGroup({ dll, functions, filter }: {
  dll: string;
  functions: any[];
  filter: string;
}) {
  const [open, setOpen] = useState(false);
  const fns = useMemo(() => {
    if (!filter) return functions;
    const q = filter.toLowerCase();
    return functions.filter((f: any) =>
      (f.name ?? "").toLowerCase().includes(q)
    );
  }, [functions, filter]);
  if (filter && fns.length === 0) return null;
  return (
    <div className="dllgroup">
      <button className="dllhead" onClick={() => setOpen(!open)}>
        <span className={`chev ${open ? "open" : ""}`}>
          <Icon name="chevron" size={12} />
        </span>
        <span className="mono">{dll}</span>
        <span className="note">
          {filter ? `${fns.length}/${functions.length}` : functions.length}{" "}
          functions
        </span>
      </button>
      {open && (
        <div className="dllfns">
          {(filter ? fns : functions).map((f: any, i: number) => (
            <span key={i} className="fnchip mono" title={f.name}>
              {f.name ?? `ordinal ${f.ordinal}`}
            </span>
          ))}
        </div>
      )}
    </div>
  );
}

export function BinaryExplorer({ sample, findings, onRan }: { sample: Sample | null; findings: Finding[]; onRan?: () => void }) {
  const [impFilter, setImpFilter] = useState("");
  const structure = latest(findings, "pe_structure");
  const deep = latest(findings, "pe_deep");
  const entropy = latest(findings, "entropy_summary");
  const strings = latest(findings, "string_table");
  const dlls = findings.filter((f) => f.kind === "imported_dll");
  const elf = latest(findings, "elf_structure");
  const deb = latest(findings, "deb_package");
  const syms = findings.filter((f) => f.kind === "imported_symbol");

  if (!structure && !deep && !elf && !deb)
    return (
      <div className="empty">
        No static structure analysis yet.
        <span className="empty-hint">
          Select a sample and run the static pipeline or deep PE from the
          header.
        </span>
      </div>
    );

  const missing: string[] = [];
  if (!structure && !elf && !deb) missing.push("static pipeline (structure)");
  if (!deep && !elf && !deb) missing.push("deep PE");

  return (
    <>
      <AnalysisActions sample={sample} only={["static", "deep", "strdec"]} onRan={onRan} />
      <div className="ws-padded">
      {missing.length > 0 && (
        <div className="banner warn">
          Not yet run for this sample: {missing.join(", ")}. Missing stages
          are shown, never implied.
        </div>
      )}

      {elf && (
        <>
          <div className="idstrip">
            <div className="iditem"><div className="idlbl">format</div>
              <div className="idval mono">ELF{elf.class} {elf.endian}</div></div>
            <div className="iditem"><div className="idlbl">machine</div>
              <div className="idval mono">{elf.machine}</div></div>
            <div className="iditem"><div className="idlbl">type</div>
              <div className="idval mono">{elf.type}</div></div>
            <div className="iditem"><div className="idlbl">sections</div>
              <div className="idval">{elf.sections}</div></div>
            <div className="iditem"><div className="idlbl">imports</div>
              <div className="idval">{elf.imports}</div></div>
            <div className="iditem"><div className="idlbl">symbols</div>
              <div className="idval">{elf.stripped ? "stripped" : "present"}</div></div>
          </div>
          <div className="card" style={{ marginTop: 8 }}>
            <div className="kvrow"><span className="k">interpreter</span>
              <span className="mono">{elf.interpreter ?? "none"}</span></div>
            <div className="kvrow"><span className="k">needed</span>
              <span className="mono">{(elf.needed ?? []).join(", ") || "none"}</span></div>
            {(elf.limitations ?? []).map((l: string, i: number) => (
              <div key={i} className="note">{l}</div>
            ))}
          </div>
        </>
      )}

      {deb && (
        <>
          <div className="seclabel">Debian package (static inventory)</div>
          <div className="card">
            <div className="kvrow"><span className="k">package</span>
              <span className="mono">{deb.control?.Package ?? "?"} {deb.control?.Version ?? ""}</span></div>
            <div className="kvrow"><span className="k">arch</span>
              <span className="mono">{deb.control?.Architecture ?? "?"}</span></div>
            {(deb.not_analysed ?? []).map((n: any, i: number) => (
              <div key={i} className="banner warn">Not analysed: {n.reason}</div>
            ))}
            <table>
              <thead><tr><th>file</th><th>kind</th><th>notes</th></tr></thead>
              <tbody>
                {(deb.contents ?? []).slice(0, 200).map((r: any, i: number) => (
                  <tr key={i}>
                    <td className="mono">{r.name.split("!").slice(1).join("!")}</td>
                    <td>{r.kind}</td>
                    <td className="note">
                      {r.elf ? `ELF ${r.elf.machine} ` : ""}
                      {r.install_script ? `install script: ${(r.script_indicators ?? []).join(", ") || "no indicators matched"} ` : ""}
                      {r.unsafe_path ? "unsafe archive path" : ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="note" style={{ marginTop: 8 }}>
              Script indicators are pattern matches, not proof of intent.
              Nothing in the package was run.
            </div>
          </div>
        </>
      )}

      {structure && (
        <div className="idstrip">
          <div className="iditem">
            <div className="idlbl">machine</div>
            <div className="idval mono">{structure.machine ?? "—"}</div>
          </div>
          <div className="iditem">
            <div className="idlbl">sections</div>
            <div className="idval">{structure.sections ?? "—"}</div>
          </div>
          <div className="iditem">
            <div className="idlbl">imported dlls</div>
            <div className="idval">{structure.imports ?? "—"}</div>
          </div>
          <div className="iditem">
            <div className="idlbl">exports</div>
            <div className="idval">{structure.exports ?? "—"}</div>
          </div>
          {deep?.imphash && (
            <div className="iditem wide" title={deep.imphash.note}>
              <div className="idlbl">imphash</div>
              <div className="idval mono">{deep.imphash.md5 ?? "—"}</div>
            </div>
          )}
        </div>
      )}

      {syms.length > 0 && (
        <>
          <div className="seclabel">Imported symbols (dynamic)</div>
          <div className="card">
            <div className="row" style={{ marginBottom: 10 }}>
              <input
                placeholder="filter imported symbols…"
                value={impFilter}
                onChange={(e) => setImpFilter(e.target.value)}
                style={{ width: 260 }}
              />
              <span className="note">{syms.length} symbols</span>
            </div>
            <DllGroup
              dll="dynamic symbols"
              functions={syms.map((x) => ({ name: x.data.name }))}
              filter={impFilter}
            />
          </div>
        </>
      )}

      {((structure ?? elf)?.indicators?.length || (structure ?? elf)?.anomalies?.length) ? (
        <>
          <div className="seclabel">Indicators and anomalies</div>
          <div className="card">
            {((structure ?? elf).indicators ?? []).map((ind: any, i: number) => (
              typeof ind === "string" ? (
                <div key={`i${i}`} className="indrow">
                  <span className="chip warn">indicator</span>
                  <span>{ind}</span>
                </div>
              ) : (
              <div key={`i${i}`} className="indrow">
                <span className="chip warn">indicator</span>
                <span>
                  {ind.kind} <span className="note">at {ind.offset}</span>
                </span>
                <div className="note">{ind.reason} {ind.note}</div>
              </div>
              )
            ))}
            {((structure ?? elf).anomalies ?? []).map((a: any, i: number) => (
              <div key={`a${i}`} className="indrow">
                <span className="chip bad">anomaly</span>
                <span>
                  <span className="mono">{a.offset ?? ""}</span> {a.message}
                </span>
                <div className="note">severity {a.severity}</div>
              </div>
            ))}
            <div className="note" style={{ marginTop: 8 }}>
              Indicators are observations consistent with a property; they
              are never proof of behavior.
            </div>
          </div>
        </>
      ) : null}

      {entropy && (
        <>
          <div className="seclabel">Section entropy</div>
          <div className="card">
            <div className="row" style={{ marginBottom: 10 }}>
              <span className="note">file entropy</span>
              <b className="mono">{entropy.file_entropy}</b>
            </div>
            <table>
              <thead>
                <tr><th>section</th><th>entropy</th><th style={{ width: "45%" }}></th></tr>
              </thead>
              <tbody>
                {(entropy.sections ?? []).map((s: any) => (
                  <tr key={s.name}>
                    <td className="mono">{s.name}</td>
                    <td className="mono">{s.entropy}</td>
                    <td><EntropyBar value={s.entropy} /></td>
                  </tr>
                ))}
              </tbody>
            </table>
            <div className="note" style={{ marginTop: 8 }}>
              {entropy.explanation}
            </div>
          </div>
        </>
      )}

      {dlls.length > 0 && (
        <>
          <div className="seclabel">Imports</div>
          <div className="card">
            <div className="row" style={{ marginBottom: 10 }}>
              <input
                placeholder="filter imported functions…"
                value={impFilter}
                onChange={(e) => setImpFilter(e.target.value)}
                style={{ width: 260 }}
              />
              <span className="note">
                {dlls.length} DLLs,{" "}
                {dlls.reduce((n, d) => n + (d.data.functions?.length ?? 0), 0)}{" "}
                functions
              </span>
            </div>
            {dlls.map((d, i) => (
              <DllGroup
                key={i}
                dll={d.data.dll}
                functions={d.data.functions ?? []}
                filter={impFilter}
              />
            ))}
          </div>
        </>
      )}

      {strings && (
        <>
          <div className="seclabel">Strings</div>
          <div className="card">
            <div className="row">
              <b>{strings.count ?? 0}</b>
              <span className="note">strings extracted</span>
              {Object.entries(strings.by_classification ?? {}).map(([k, v]) => (
                <span key={k} className="chip">{k}: {String(v)}</span>
              ))}
            </div>
            <div className="note" style={{ marginTop: 8 }}>
              {strings.note} Decoded and recovered strings are in the
              Evidence Explorer.
            </div>
          </div>
        </>
      )}

      {deep && (
        <>
          <div className="seclabel">Deep structure</div>
          <div className="deepgrid">
            <div className="card">
              <h3>Certificate</h3>
              {deep.certificate?.signed ? (
                <>
                  <div className="warn">
                    signed - table {deep.certificate.table_size} bytes, type{" "}
                    {deep.certificate.certificate_type}
                  </div>
                  <div className="note">{deep.certificate.note}</div>
                </>
              ) : (
                <div className="note">no certificate table</div>
              )}
            </div>
            <div className="card">
              <h3>Overlay</h3>
              {deep.overlay?.present ? (
                <>
                  <div>
                    {deep.overlay.size} bytes at {deep.overlay.offset},
                    entropy <span className="mono">{deep.overlay.entropy}</span>
                  </div>
                  <div className="note">{deep.overlay.note}</div>
                </>
              ) : (
                <div className="note">no overlay</div>
              )}
            </div>
            <div className="card">
              <h3>TLS / .NET</h3>
              <div className="kvrow">
                <span className="k">TLS</span>
                <span>
                  {deep.tls?.present ? `present at ${deep.tls.rva}` : "none"}
                </span>
              </div>
              <div className="kvrow">
                <span className="k">.NET</span>
                <span>{deep.dotnet?.is_dotnet ? "yes" : "no"}</span>
              </div>
              {deep.tls?.note && <div className="note">{deep.tls.note}</div>}
            </div>
            <div className="card">
              <h3>Debug / Rich header</h3>
              <div className="kvrow">
                <span className="k">PDB path</span>
                <span className="mono">
                  {deep.debug_directory?.pdb_path ??
                    (deep.debug_directory?.present ? "present" : "—")}
                </span>
              </div>
              <div className="kvrow">
                <span className="k">Rich header</span>
                <span>{deep.rich_header?.present ? "present" : "absent"}</span>
              </div>
              {deep.rich_header?.note && (
                <div className="note">{deep.rich_header.note}</div>
              )}
            </div>
            <div className="card">
              <h3>Resources</h3>
              {deep.resources?.present && deep.resources?.types ? (
                <div className="row">
                  {Object.entries(deep.resources.types).map(([t, n]) => (
                    <span key={t} className="chip">{t}: {String(n)}</span>
                  ))}
                </div>
              ) : (
                <div className="note">no resource directory</div>
              )}
              {deep.resources?.note && (
                <div className="note" style={{ marginTop: 6 }}>
                  {deep.resources.note}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
    </>
  );
}
