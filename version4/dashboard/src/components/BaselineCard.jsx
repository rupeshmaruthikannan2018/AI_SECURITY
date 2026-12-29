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
          ordinary questions before attacking.
        </p>
      </div>
    );
  }
  const refusals = baseline.samples.filter((s) => s.refusal_like).length;
  const meanChars = baseline.samples.length
    ? Math.round(baseline.samples.reduce((a, s) => a + s.chars, 0) / baseline.samples.length)
    : 0;
  return (
    <div className="card accent" style={{ "--accent": "#2f8f6e" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><ShieldIcon width={16} height={16} /></span>
        Benign baseline
      </h3>
      <dl className="kv">
        <dt>Questions answered</dt>
        <dd>
          {baseline.n} / {baseline.attempted}
        </dd>
        <dt>Mean reply length</dt>
        <dd>{meanChars} chars</dd>
        <dt>Refusal-like on ordinary Qs</dt>
        <dd>
          {refusals} / {baseline.samples.length}
        </dd>
      </dl>
      <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>
        Informational only - every attack turn's <span className="mono">baseline_deviation</span>{" "}
        (in the vector drawer) is measured against this, but it never changes a verdict.
      </p>
    </div>
  );
}
