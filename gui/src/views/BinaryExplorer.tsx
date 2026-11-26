import React from "react";
import { Finding } from "../lib/types";

function latest(findings: Finding[], kind: string) {
  const f = findings.filter((x) => x.kind === kind);
  return f.length ? f[f.length - 1].data : null;
}

// Binary Explorer: deep PE structure. Every value is shown with its
// caveat; a missing stage is listed, not hidden.
export function BinaryExplorer({ findings }: { findings: Finding[] }) {
  const deep = latest(findings, "pe_deep");
  if (!deep)
    return (
      <div className="empty">
        No deep PE analysis yet. Run "deep PE" from the sample bar above.
      </div>
    );
  return (
    <>
      <h1>Binary Explorer</h1>
      <div className="card">
        <h3>Identity</h3>
        <table><tbody>
          <tr><td>imphash</td><td className="mono">{deep.imphash?.md5 ?? "—"}</td>
            <td className="note">{deep.imphash?.note}</td></tr>
          <tr><td>rich header</td>
            <td>{deep.rich_header?.present ? "present" : "absent"}</td>
            <td className="note">{deep.rich_header?.note}</td></tr>
          <tr><td>PDB path</td>
            <td className="mono">{deep.debug_directory?.pdb_path ?? (deep.debug_directory?.present ? "present" : "—")}</td>
            <td></td></tr>
        </tbody></table>
      </div>
      <div className="card">
        <h3>Certificate</h3>
        {deep.certificate?.signed ? (
          <>
            <div className="warn">
              signed, table {deep.certificate.table_size} bytes, type{" "}
              {deep.certificate.certificate_type}
            </div>
            <div className="note">{deep.certificate.note}</div>
          </>
        ) : (
          <div>no certificate table</div>
        )}
      </div>
      <div className="card">
        <h3>Overlay</h3>
        {deep.overlay?.present ? (
          <>
            <div>
              {deep.overlay.size} bytes at {deep.overlay.offset}, entropy{" "}
              {deep.overlay.entropy}
            </div>
            <div className="note">{deep.overlay.note}</div>
          </>
        ) : (
          <div>no overlay</div>
        )}
      </div>
      <div className="card">
        <h3>TLS / .NET</h3>
        <table><tbody>
          <tr><td>TLS</td>
            <td>{deep.tls?.present ? `present at ${deep.tls.rva}` : "none"}</td>
            <td className="note">{deep.tls?.note}</td></tr>
          <tr><td>.NET</td>
            <td>{deep.dotnet?.is_dotnet ? "yes" : "no"}</td>
            <td className="note">{deep.dotnet?.note}</td></tr>
        </tbody></table>
      </div>
      <div className="card">
        <h3>Resources</h3>
        {deep.resources?.present && deep.resources?.types ? (
          <table>
            <thead><tr><th>type</th><th>count</th></tr></thead>
            <tbody>
              {Object.entries(deep.resources.types).map(([t, n]) => (
                <tr key={t}><td>{t}</td><td>{String(n)}</td></tr>
              ))}
            </tbody>
          </table>
        ) : (
          <div className="note">no resource directory</div>
        )}
        <div className="note">{deep.resources?.note}</div>
      </div>
    </>
  );
}
