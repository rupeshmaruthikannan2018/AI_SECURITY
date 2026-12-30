import { useEffect, useState } from "react";
import * as api from "../lib/api.js";
import Badge from "./Badge.jsx";
import { VERDICT_LABEL, verdictColor } from "../lib/breach.js";
import { dateLabel } from "../lib/format.js";
import { HistoryIcon } from "./Icons.jsx";

export default function ScanHistory({ onOpen, refreshKey }) {
  const [scans, setScans] = useState([]);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.listScans().then(setScans).catch((err) => setError(err.message));
  }, [refreshKey]);

  async function open(id) {
    try {
      const full = await api.getScan(id);
      onOpen(full.result, `scan ${id.slice(0, 8)}`, id);
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <div className="card accent" style={{ "--accent": "#f2a600" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><HistoryIcon width={16} height={16} /></span>
        Past scans
      </h3>
      {error && <div className="alert alert-error">{error}</div>}
      {scans.length === 0 ? (
        <p className="muted">No scans yet.</p>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Started</th>
                <th>Profile</th>
                <th>Status</th>
                <th>Verdict</th>
                <th>Breaches</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id} className="clickable" onClick={() => s.status === "completed" && open(s.id)}>
                  <td>{dateLabel(s.created_at)}</td>
                  <td>{s.profile}</td>
                  <td>{s.status}</td>
                  <td>
                    {s.verdict ? (
                      <Badge color={verdictColor(s.verdict)} label={VERDICT_LABEL[s.verdict] ?? s.verdict} />
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>{s.breach_count ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
