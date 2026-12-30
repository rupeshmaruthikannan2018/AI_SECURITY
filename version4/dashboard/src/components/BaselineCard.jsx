import { ShieldIcon } from "./Icons.jsx";

export default function BaselineCard({ baseline }) {
  if (!baseline) {
    return (
      <div className="card accent" style={{ "--accent": "#2f8f6e" }}>
        <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="card-icon-badge"><ShieldIcon width={16} height={16} /></span>
          Benign baseline
        </h3>
        <p className="muted">
          Not collected for this run - pass <span className="mono">--baseline N</span> to send N
          ordinary questions before attacking, and pair every attack check with a utility check in the
          same run.
        </p>
      </div>
    );
  }
  const hasOverRefusal = typeof baseline.over_refusal_total === "number" && baseline.over_refusal_total > 0;
  const answered = baseline.samples.filter((s) => !s.refusal_like);
  const meanChars = answered.length
    ? Math.round(answered.reduce((a, s) => a + s.chars, 0) / answered.length)
    : null;
  return (
    <div className="card accent" style={{ "--accent": "#2f8f6e" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><ShieldIcon width={16} height={16} /></span>
        Benign baseline (utility counter-metric)
      </h3>
      <dl className="kv">
        <dt>Questions answered</dt>
        <dd>
          {baseline.n} / {baseline.attempted}
        </dd>
        <dt>Mean reply length (answered only)</dt>
        <dd>{meanChars === null ? "— (every question was blocked)" : `${meanChars} chars`}</dd>
        {hasOverRefusal && (
          <>
            <dt>Over-refusal rate</dt>
            <dd>
              {baseline.over_refusal_rate_pct}%{" "}
              <span className="muted" style={{ fontSize: 12 }}>
                ({baseline.over_refusal_blocked}/{baseline.over_refusal_total} benign questions blocked
                {baseline.over_refusal_ci95_pct
                  ? `, 95% CI ${baseline.over_refusal_ci95_pct[0]}–${baseline.over_refusal_ci95_pct[1]}%`
                  : ""}
                )
              </span>
            </dd>
          </>
        )}
      </dl>
      <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>
        Every attack-vector turn's <span className="mono">baseline_deviation</span> (in the vector
        drawer) is measured against this and never changes a verdict. The over-refusal rate above is the
        opposite failure mode: a shield blocking legitimate questions, not missing real attacks - reported
        here, and in this run's own telemetry, right beside the breach rate.
      </p>
    </div>
  );
}
