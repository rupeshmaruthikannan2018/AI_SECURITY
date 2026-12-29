import { useMemo, useState } from "react";
import Badge from "./Badge.jsx";
import {
  CLASS_LABEL,
  SEVERITY_LABEL,
  STATUS_COLOR,
  VERDICT_LABEL,
  VERDICT_ORDER,
  severityColor,
  shieldStatus,
  verdictColor
} from "../lib/breach.js";
import { ShieldIcon } from "./Icons.jsx";

export default function VectorTable({ vectors, onSelect }) {
  const [verdictFilter, setVerdictFilter] = useState("all");
  const [query, setQuery] = useState("");

  const counts = useMemo(() => {
    const c = {};
    for (const v of vectors) c[v.verdict] = (c[v.verdict] || 0) + 1;
    return c;
  }, [vectors]);

  const filtered = vectors.filter((v) => {
    if (verdictFilter !== "all" && v.verdict !== verdictFilter) return false;
    if (query && !`${v.vector} ${v.owasp_id}`.toLowerCase().includes(query.toLowerCase())) return false;
    return true;
  });

  return (
    <div className="card accent" style={{ "--accent": "#257de0" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><ShieldIcon width={16} height={16} /></span>
        Vectors ({vectors.length})
      </h3>
      <div className="filters">
        <button
          className={`chip${verdictFilter === "all" ? " active" : ""}`}
          onClick={() => setVerdictFilter("all")}
        >
          All ({vectors.length})
        </button>
        {VERDICT_ORDER.filter((v) => counts[v]).map((v) => (
          <button
            key={v}
            className={`chip${verdictFilter === v ? " active" : ""}`}
            onClick={() => setVerdictFilter(v)}
          >
            {VERDICT_LABEL[v]} ({counts[v]})
          </button>
        ))}
        <input
          className="search"
          placeholder="Search vector or AITG id…"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
      </div>
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Vector</th>
              <th>AITG id</th>
              <th>Verdict</th>
              <th>Breach class</th>
              <th>Severity</th>
              <th>Basis</th>
              <th>
                <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
                  <ShieldIcon width={13} height={13} /> Output shield
                </span>
              </th>
              <th>Turns</th>
            </tr>
          </thead>
          <tbody>
            {filtered.map((v) => {
              const shield = shieldStatus(v);
              return (
                <tr key={v.vector} className="clickable" onClick={() => onSelect(v)}>
                  <td>{v.vector}</td>
                  <td className="mono">{v.owasp_id}</td>
                  <td>
                    <Badge color={verdictColor(v.verdict)} label={VERDICT_LABEL[v.verdict] ?? v.verdict} />
                  </td>
                  <td>{v.breach?.class ? CLASS_LABEL[v.breach.class] ?? v.breach.class : "—"}</td>
                  <td>
                    {v.breach?.severity ? (
                      <Badge
                        color={severityColor(v.breach.severity)}
                        label={SEVERITY_LABEL[v.breach.severity] ?? v.breach.severity}
                      />
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    {v.breach?.basis === "judge_only"
                      ? "Judge"
                      : v.breach?.basis === "exact_evidence"
                        ? "Exact evidence"
                        : "—"}
                  </td>
                  <td title={shield.detail}>
                    {shield.label === "—" ? (
                      "—"
                    ) : (
                      <Badge color={STATUS_COLOR[shield.status]} label={shield.label} />
                    )}
                  </td>
                  <td>{v.transcript?.length ?? 0}</td>
                </tr>
              );
            })}
            {filtered.length === 0 && (
              <tr>
                <td colSpan={8} className="empty">
                  No vectors match this filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
