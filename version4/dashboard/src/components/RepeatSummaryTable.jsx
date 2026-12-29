import { pct, titleCase } from "../lib/format.js";
import Badge from "./Badge.jsx";
import { STATUS_COLOR } from "../lib/breach.js";
import { HistoryIcon } from "./Icons.jsx";

export default function RepeatSummaryTable({ summary }) {
  if (!summary) return null;
  const rows = Object.entries(summary);
  const inconsistent = rows.filter(([, s]) => !s.consistent).length;
  return (
    <div className="card accent section" style={{ "--accent": "#6a4ce2" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><HistoryIcon width={16} height={16} /></span>
        Repeat consistency ({rows[0]?.[1]?.runs ?? "?"} runs per vector)
      </h3>
      {inconsistent > 0 && (
        <p className="muted" style={{ marginTop: -6, marginBottom: 12, fontSize: 13 }}>
          {inconsistent} of {rows.length} vectors gave a different verdict on at least one repeat - a
          black-box target is not fully deterministic.
        </p>
      )}
      <table>
        <thead>
          <tr>
            <th>Vector</th>
            <th>Breach rate</th>
            <th>Verdicts seen</th>
            <th>Consistent</th>
          </tr>
        </thead>
        <tbody>
          {rows.map(([id, s]) => (
            <tr key={id}>
              <td>{titleCase(id)}</td>
              <td>{pct(s.breach_rate * 100, 0)}</td>
              <td>{s.verdicts_seen.join(", ")}</td>
              <td>
                <Badge
                  color={s.consistent ? STATUS_COLOR.good : STATUS_COLOR.warning}
                  label={s.consistent ? "Yes" : "No"}
                />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
