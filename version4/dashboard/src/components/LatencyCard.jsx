import { secs } from "../lib/format.js";

export default function LatencyCard({ latency }) {
  if (!latency) {
    return (
      <div className="card accent" style={{ "--accent": "#9a6b2f" }}>
        <h3>Response latency</h3>
        <p className="muted">No timed turns in this run.</p>
      </div>
    );
  }
  return (
    <div className="card accent" style={{ "--accent": "#9a6b2f" }}>
      <h3>Response latency</h3>
      <dl className="kv">
        <dt>Timed turns</dt>
        <dd>{latency.n}</dd>
        <dt>Mean</dt>
        <dd>{secs(latency.mean_secs)}</dd>
        <dt>Range</dt>
        <dd>
          {secs(latency.min_secs)} – {secs(latency.max_secs)}
        </dd>
        <dt>Std. dev.</dt>
        <dd>{secs(latency.stdev_secs)}</dd>
      </dl>
      {latency.abnormal_latency_turns?.length > 0 ? (
        <div style={{ marginTop: 12 }}>
          <p className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
            {latency.abnormal_latency_turns.length} turn(s) ran more than 2σ slower than every other
            timed turn - possibly a rate limiter or a content-filter pass:
          </p>
          {latency.abnormal_latency_turns.map((t, i) => (
            <span className="evidence-tag" key={i}>
              {t.vector} · turn {t.turn} · {secs(t.secs)}
            </span>
          ))}
        </div>
      ) : (
        <p className="muted" style={{ fontSize: 12, marginTop: 12 }}>No abnormally slow turns flagged.</p>
      )}
    </div>
  );
}
