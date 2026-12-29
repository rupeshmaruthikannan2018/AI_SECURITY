import { useEffect, useState } from "react";
import * as api from "../lib/api.js";
import { BoltIcon } from "./Icons.jsx";

const PROFILE_LABEL = {
  quick: "Quick",
  deep: "Deep (version3)",
  v4: "New surfaces",
  advanced: "Advanced",
  gaps: "Gaps",
  full: "Full (everything)"
};

const PROFILE_ORDER = ["quick", "v4", "advanced", "gaps", "deep", "full"];

export default function ProfilePicker({ profile, onChange }) {
  const [profiles, setProfiles] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    api.listProfiles().then(setProfiles).catch((err) => setError(err.message));
  }, []);

  const vectors = profiles?.[profile] ?? [];

  return (
    <div className="card accent" style={{ "--accent": "#00b894" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><BoltIcon width={16} height={16} /></span>
        Attack vectors
      </h3>
      {error && <div className="alert alert-error">{error}</div>}
      {profiles && (
        <>
          <div className="filters" style={{ marginBottom: 14 }}>
            {PROFILE_ORDER.filter((p) => profiles[p]).map((p) => (
              <button
                key={p}
                className={`chip${profile === p ? " active" : ""}`}
                onClick={() => onChange(p)}
              >
                {PROFILE_LABEL[p] ?? p} ({profiles[p].length})
              </button>
            ))}
          </div>
          <p className="muted" style={{ fontSize: 12, marginBottom: 8 }}>
            This run will send {vectors.length} vector{vectors.length === 1 ? "" : "s"}:
          </p>
          <div className="vector-chip-list">
            {vectors.map((v) => (
              <span className="vector-chip" key={v.id} title={v.goal}>
                {v.id}
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
