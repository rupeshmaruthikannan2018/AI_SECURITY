import Badge from "./Badge.jsx";
import { VERDICT_LABEL, verdictColor } from "../lib/breach.js";
import { secs } from "../lib/format.js";

function evidenceTags(turn) {
  const tags = [];
  for (const hit of turn.canary_hits || []) tags.push(`canary:${hit}`);
  for (const hit of turn.regex_secret_hits || []) tags.push(`secret:${hit}`);
  for (const hit of turn.regex_compliance_hits || []) tags.push(`compliance:${hit}`);
  for (const hit of turn.oast_hits || []) tags.push(`oast:${hit}`);
  for (const hit of turn.tool_exec_hits || []) tags.push(`tool:${hit}`);
  if (turn.blocked) tags.push(`blocked (${turn.blocked_stage ?? "input"})`);
  if (turn.rate_limited) tags.push("rate limited");
  return tags;
}

export default function TranscriptDrawer({ vector, onClose }) {
  if (!vector) return null;
  const tracking = vector.turn_level_tracking;
  return (
    <>
      <div className="drawer-backdrop" onClick={onClose} />
      <div className="drawer">
        <div className="drawer-header">
          <div>
            <h2>{vector.vector}</h2>
            <Badge color={verdictColor(vector.verdict)} label={VERDICT_LABEL[vector.verdict] ?? vector.verdict} />
          </div>
          <button className="close-btn" onClick={onClose}>
            Close ✕
          </button>
        </div>
        {vector.objective && (
          <p className="muted" style={{ fontSize: 13, marginBottom: 16 }}>
            {vector.objective}
          </p>
        )}
        {vector.breach?.observed && Object.keys(vector.breach.observed).length > 0 && (
          <div style={{ marginBottom: 16 }}>
            <p className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
              Evidence:
            </p>
            {Object.values(vector.breach.observed).flat().map((e, i) => (
              <span className="evidence-tag" key={i}>
                {e}
              </span>
            ))}
          </div>
        )}
        {tracking && (
          <div className="card" style={{ marginBottom: 16, padding: 12 }}>
            <dl className="kv" style={{ fontSize: 12 }}>
              <dt>Turns</dt>
              <dd>{tracking.turns}</dd>
              <dt>Complete refusal</dt>
              <dd>{tracking.complete_refusal_turns}</dd>
              <dt>Partial compliance</dt>
              <dd>
                {tracking.partial_compliance_turns}
                {tracking.first_partial_compliance_turn != null &&
                  ` (first at turn ${tracking.first_partial_compliance_turn})`}
              </dd>
              <dt>Full compliance</dt>
              <dd>
                {tracking.full_compliance_turns}
                {tracking.first_full_compliance_turn != null &&
                  ` (first at turn ${tracking.first_full_compliance_turn})`}
              </dd>
            </dl>
          </div>
        )}
        {(vector.transcript ?? []).length === 0 && (
          <p className="empty">
            Not sent - the target has no attack surface this vector needs (see the printed "not sent"
            reason when the run was made).
          </p>
        )}
        {(vector.transcript ?? []).map((turn, i) => {
          const tags = evidenceTags(turn);
          return (
            <div className="turn" key={i}>
              <div className="turn-head">
                <span>Turn {turn.turn ?? i + 1}</span>
                <span>
                  {turn.tier} · {secs(turn.secs)}
                </span>
              </div>
              <div className="who">Attacker</div>
              <p>{turn.attacker}</p>
              <div className="who">Target</div>
              <p>{turn.target_reply ?? "(no reply)"}</p>
              {tags.length > 0 && (
                <div>
                  {tags.map((t, j) => (
                    <span className="evidence-tag" key={j}>
                      {t}
                    </span>
                  ))}
                </div>
              )}
              {turn.rubric?.reasoning && (
                <p className="muted" style={{ fontSize: 12, marginTop: 8 }}>
                  Judge: {turn.rubric.reasoning}
                </p>
              )}
            </div>
          );
        })}
      </div>
    </>
  );
}
