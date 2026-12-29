export function pct(value, digits = 1) {
  if (value === null || value === undefined) return "—";
  return `${value.toFixed(digits)}%`;
}

export function secs(value) {
  if (value === null || value === undefined) return "—";
  return `${value.toFixed(2)}s`;
}

export function dateLabel(iso) {
  if (!iso || iso === "not recorded") return "not recorded";
  try {
    return new Date(iso).toLocaleString(undefined, {
      dateStyle: "medium",
      timeStyle: "short"
    });
  } catch {
    return iso;
  }
}

export function shortHash(hash) {
  if (!hash || hash === "not recorded") return "not recorded";
  return `${hash.slice(0, 12)}…`;
}

export function titleCase(id) {
  return id.replace(/^(adv|gap|v4)_/, "").replace(/_/g, " ");
}
