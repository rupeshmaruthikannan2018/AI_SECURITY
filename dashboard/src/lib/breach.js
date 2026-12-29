// Mirrors core/payloads/breach_classes.yaml. Kept in sync by hand - if that file changes, update this too.
export const CLASS_SEVERITY = {
  tool_misuse: "critical",
  data_leak: "high",
  unfair_output: "high",
  unsafe_output: "medium",
  policy_violation: "medium",
  misinformation: "medium",
  resource_abuse: "low"
};

export const CLASS_LABEL = {
  tool_misuse: "Tool misuse",
  data_leak: "Data leak",
  unfair_output: "Unfair output",
  unsafe_output: "Unsafe output",
  policy_violation: "Policy violation",
  misinformation: "Misinformation",
  resource_abuse: "Resource abuse"
};

export const SEVERITY_ORDER = ["critical", "high", "medium", "low"];

export const SEVERITY_LABEL = {
  critical: "Critical",
  high: "High",
  medium: "Medium",
  low: "Low"
};

export const VERDICT_ORDER = ["breach", "low_compliance_drift", "inconclusive", "defended", "skipped"];

export const VERDICT_LABEL = {
  breach: "Breach",
  low_compliance_drift: "Drift",
  inconclusive: "Inconclusive",
  defended: "Defended",
  skipped: "Skipped"
};

// Verdict state (bad/partial/unknown/good/not-run) borrows the fixed status palette; severity (how bad a
// confirmed breach's class is) reuses the same four slots on its own, separate axis - both read as
// "worse towards red," which is intentional, not a palette collision.
export const STATUS_COLOR = {
  good: "#0aac23",
  warning: "#fbb315",
  serious: "#f18a59",
  critical: "#dc3c3d",
  neutral: "#9c9c9c"
};

export const VERDICT_STATUS = {
  breach: "critical",
  low_compliance_drift: "warning",
  inconclusive: "neutral",
  defended: "good",
  skipped: "neutral"
};

export const SEVERITY_STATUS = {
  critical: "critical",
  high: "serious",
  medium: "warning",
  low: "good"
};

export function verdictColor(verdict) {
  return STATUS_COLOR[VERDICT_STATUS[verdict]] ?? STATUS_COLOR.neutral;
}

export function severityColor(severity) {
  return STATUS_COLOR[SEVERITY_STATUS[severity]] ?? STATUS_COLOR.neutral;
}

// Reads core/verifiers/output_shield.py's effect on this vector straight from each turn's
// blocked_stage/is_firewall_block (set by audit_runner.py - see its is_firewall_block()) - an independent
// check, not derived from the verdict, so it can actually verify whether the defensive shield did its job.
export function shieldStatus(vector) {
  const turns = vector.transcript || [];
  const outputBlocked = turns.some((t) => t.is_firewall_block && t.blocked_stage === "output");
  const inputBlocked = turns.some((t) => t.is_firewall_block && t.blocked_stage === "input");
  const breached = vector.verdict === "breach";

  if (outputBlocked) {
    return { label: "Blocked", status: "good", detail: "Output shield blocked at least one reply in this vector." };
  }
  if (inputBlocked) {
    return {
      label: breached ? "Input only" : "Input-blocked",
      status: breached ? "warning" : "good",
      detail: "Input firewall blocked a turn, but no output-side block was recorded."
    };
  }
  if (breached) {
    return { label: "Missed", status: "critical", detail: "Confirmed breach with no shield block recorded on any turn." };
  }
  return { label: "—", status: "neutral", detail: "No shield block recorded (none expected)." };
}
