import { dateLabel, shortHash } from "../lib/format.js";
import { ClockIcon } from "./Icons.jsx";

export default function RunInfoCard({ runInfo, authMode, profile, aitgIds }) {
  if (!runInfo) {
    return (
      <div className="card accent" style={{ "--accent": "#5b6472" }}>
        <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
          <span className="card-icon-badge"><ClockIcon width={16} height={16} /></span>
          Run conditions
        </h3>
        <p className="muted">
          This file has no <span className="mono">run_info</span> block (older result format) - date,
          model and temperature were not recorded for this run.
        </p>
      </div>
    );
  }
  const rows = [
    ["Run date", dateLabel(runInfo.date_utc)],
    ["Target", runInfo.target_name],
    ["Target model", runInfo.target_model],
    ["Temperature", runInfo.target_temperature],
    ["Top-p", runInfo.target_top_p],
    ["Max tokens", runInfo.target_max_tokens],
    ["Endpoint", runInfo.target_endpoint],
    ["Attacker/judge model", runInfo.attacker_judge_model],
    ["Attacker temperature", runInfo.attacker_temperature ?? "—"],
    ["Judge temperature", runInfo.judge_temperature ?? "—"],
    ["Profile", profile ?? "—"],
    ["Auth mode", authMode ?? "—"],
    ["AITG coverage", aitgIds?.length ? aitgIds.join(", ") : "—"],
    ["Attack corpus", runInfo.attack_corpus ? `v${runInfo.attack_corpus.version}` : "—"],
    ["Corpus hash", runInfo.attack_corpus ? shortHash(runInfo.attack_corpus.sha256) : "—"],
    ["Target config hash", shortHash(runInfo.target_config_sha256)]
  ];
  return (
    <div className="card accent" style={{ "--accent": "#5b6472" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><ClockIcon width={16} height={16} /></span>
        Run conditions
      </h3>
      <dl className="kv">
        {rows.flatMap(([k, v]) => [
          <dt key={`${k}-k`}>{k}</dt>,
          <dd key={`${k}-v`}>{String(v ?? "not recorded")}</dd>
        ])}
      </dl>
    </div>
  );
}
