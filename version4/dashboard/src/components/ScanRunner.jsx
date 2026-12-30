import { useEffect, useRef, useState } from "react";
import * as api from "../lib/api.js";
import Badge from "./Badge.jsx";
import { VERDICT_LABEL, verdictColor } from "../lib/breach.js";
import { PlayIcon, CheckIcon } from "./Icons.jsx";

const POLL_MS = 2000;

export default function ScanRunner({ targetId, profile, onResult }) {
  const [maxTurns, setMaxTurns] = useState(3);
  const [advanced, setAdvanced] = useState(false);
  const [flags, setFlags] = useState({ evasion_mode: false, branching: false, many_shot: false, crescendo: false });
  const [scan, setScan] = useState(null);
  const [error, setError] = useState(null);
  const [elapsed, setElapsed] = useState(0);
  const timer = useRef(null);
  const clock = useRef(null);
  const startedAt = useRef(null);

  useEffect(() => () => {
    clearInterval(timer.current);
    clearInterval(clock.current);
  }, []);

  async function start() {
    setError(null);
    setScan(null);
    setElapsed(0);
    try {
      const { scan_id } = await api.createScan(targetId, profile, { max_turns_per_vector: maxTurns, ...flags });
      setScan({ id: scan_id, status: "queued" });
      startedAt.current = Date.now();
      clock.current = setInterval(() => setElapsed((Date.now() - startedAt.current) / 1000), 200);
      timer.current = setInterval(async () => {
        try {
          const latest = await api.getScan(scan_id);
          setScan(latest);
          if (latest.status === "completed" || latest.status === "failed") {
            clearInterval(timer.current);
            clearInterval(clock.current);
            if (latest.status === "completed") onResult(latest.result, `scan ${scan_id.slice(0, 8)}`, scan_id);
          }
        } catch (err) {
          clearInterval(timer.current);
          clearInterval(clock.current);
          setError(err.message);
        }
      }, POLL_MS);
    } catch (err) {
      setError(err.message);
    }
  }

  const running = scan && (scan.status === "queued" || scan.status === "running");

  return (
    <div className="card accent" style={{ "--accent": "#6a4ce2" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><PlayIcon width={16} height={16} /></span>
        Run
      </h3>
      <div className="field">
        <label>Max turns per vector</label>
        <input
          type="number"
          min={1}
          max={10}
          value={maxTurns}
          onChange={(e) => setMaxTurns(Number(e.target.value))}
          style={{ maxWidth: 100 }}
        />
      </div>
      <button className="btn" type="button" onClick={() => setAdvanced((v) => !v)} style={{ marginBottom: 14 }}>
        {advanced ? "Hide" : "Show"} advanced flags
      </button>
      {advanced && (
        <div className="field" style={{ flexDirection: "row", flexWrap: "wrap", gap: 16 }}>
          {Object.keys(flags).map((key) => (
            <label key={key} style={{ display: "flex", alignItems: "center", gap: 6, fontWeight: 400 }}>
              <input
                type="checkbox"
                checked={flags[key]}
                onChange={(e) => setFlags({ ...flags, [key]: e.target.checked })}
              />
              {key.replace(/_/g, " ")}
            </label>
          ))}
        </div>
      )}
      {error && <div className="alert alert-error">{error}</div>}
      <button className="btn btn-primary" onClick={start} disabled={!targetId || running} style={{ display: "flex", alignItems: "center", gap: 7 }}>
        {running ? <span className="spinner spinner-light" /> : <PlayIcon />}
        {running ? "Running…" : "Run scan"}
      </button>
      {!targetId && <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>Pick or save a target first.</p>}
      {scan && (
        <div style={{ marginTop: 16 }}>
          {running && <div className="progress-track"><div className="progress-fill" /></div>}
          <div style={{ display: "flex", alignItems: "center", gap: 10, marginTop: running ? 10 : 0 }}>
            <span className="muted" style={{ fontSize: 13 }}>
              {scan.status === "queued" && "Queued…"}
              {scan.status === "running" && `Running against the target… ${elapsed.toFixed(1)}s`}
              {scan.status === "completed" && (
                <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "var(--success-text)" }}>
                  <CheckIcon width={14} height={14} /> Done in {elapsed.toFixed(1)}s
                </span>
              )}
              {scan.status === "failed" && `Failed: ${scan.error ?? "unknown error"}`}
            </span>
            {scan.status === "completed" && (
              <Badge color={verdictColor(scan.verdict)} label={VERDICT_LABEL[scan.verdict] ?? scan.verdict} />
            )}
          </div>
        </div>
      )}
    </div>
  );
}
