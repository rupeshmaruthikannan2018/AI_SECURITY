import { useEffect, useState } from "react";
import * as api from "../lib/api.js";
import { dateLabel } from "../lib/format.js";
import { DownloadIcon } from "./Icons.jsx";

function download(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export default function ExportBar({ scanId }) {
  const [scans, setScans] = useState([]);
  const [baselineScanId, setBaselineScanId] = useState("");
  const [busy, setBusy] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    if (!scanId) return;
    api.listScans().then(setScans).catch(() => {});
  }, [scanId]);

  if (!scanId) {
    return (
      <div className="card accent export-bar" style={{ "--accent": "#9c9c9c" }}>
        <p className="muted" style={{ margin: 0, fontSize: 13 }}>
          HTML/Markdown export needs a scan run through the API server, which this dashboard is not
          currently wired to. Use <span className="mono">audit_runner.py --html-out</span> /{" "}
          <span className="mono">--markdown-out</span> directly instead.
        </p>
      </div>
    );
  }

  const others = scans.filter((s) => s.id !== scanId && s.status === "completed");

  async function doExport(kind) {
    setError(null);
    setBusy(kind);
    try {
      if (kind === "html") {
        const html = await api.getScanHtml(scanId);
        download(`scan-${scanId.slice(0, 8)}.html`, html, "text/html");
      } else {
        const md = await api.getScanMarkdown(scanId, baselineScanId || undefined);
        download(`scan-${scanId.slice(0, 8)}.md`, md, "text/markdown");
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="card accent export-bar" style={{ "--accent": "#257de0" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><DownloadIcon width={16} height={16} /></span>
        Export this scan
      </h3>
      {error && <div className="alert alert-error">{error}</div>}
      <div className="export-bar-row">
        <button className="btn" onClick={() => doExport("html")} disabled={busy !== null}>
          {busy === "html" ? "Preparing…" : "Download HTML report"}
        </button>
        <button className="btn" onClick={() => doExport("markdown")} disabled={busy !== null}>
          {busy === "markdown" ? "Preparing…" : "Download Markdown report"}
        </button>
        {others.length > 0 && (
          <div className="field" style={{ marginLeft: "auto", minWidth: 220 }}>
            <label style={{ fontSize: 11 }}>Diff Markdown against baseline scan</label>
            <select value={baselineScanId} onChange={(e) => setBaselineScanId(e.target.value)}>
              <option value="">None - list every breach</option>
              {others.map((s) => (
                <option key={s.id} value={s.id}>
                  {dateLabel(s.created_at)} · {s.profile} · {s.verdict ?? "—"}
                </option>
              ))}
            </select>
          </div>
        )}
      </div>
    </div>
  );
}
