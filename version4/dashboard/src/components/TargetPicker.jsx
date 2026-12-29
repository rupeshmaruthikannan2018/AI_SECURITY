import { useEffect, useState } from "react";
import * as api from "../lib/api.js";
import { TargetIcon } from "./Icons.jsx";

const STARTER_YAML = `target:
  name: practice-bot
  connection_mode: rest_api
  base_url: http://127.0.0.1:8765
  chat_endpoint: /chat
  auth_header: X-User-Token
  inline_attachment_field: attachments
  session_request_field: conversation_id
auth_principals:
  - {id: alice, credential: token-alice}
  - {id: bob, credential: token-bob}
agents:
  - {id: default, inferred_domain: support, inferred_tools: [], inferred_attack_surfaces: []}
target_assets: {}
`;

export default function TargetPicker({ selected, onSelect }) {
  const [targets, setTargets] = useState([]);
  const [name, setName] = useState("practice-bot");
  const [yamlText, setYamlText] = useState(STARTER_YAML);
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function refresh(selectIfNone) {
    try {
      const list = await api.listTargets();
      setTargets(list);
      if (selectIfNone && !selected && list.length > 0) onSelect(list[0].id);
    } catch (err) {
      setError(err.message);
    }
  }

  useEffect(() => {
    refresh(true);
  }, []);

  async function save(e) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const created = await api.createTarget(name, yamlText);
      await refresh();
      onSelect(created.id);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card accent" style={{ "--accent": "#257de0" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><TargetIcon width={16} height={16} /></span>
        Target
      </h3>
      {targets.length > 0 && (
        <div className="radio-list" style={{ marginBottom: 16 }}>
          {targets.map((t) => (
            <div
              key={t.id}
              className={`radio-row${selected === t.id ? " selected" : ""}`}
              onClick={() => onSelect(t.id)}
            >
              <input type="radio" readOnly checked={selected === t.id} />
              <span>{t.name}</span>
            </div>
          ))}
        </div>
      )}
      <form onSubmit={save}>
        <div className="field">
          <label>New target name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div className="field">
          <label>Target config (YAML - same format as a context/target file)</label>
          <textarea value={yamlText} onChange={(e) => setYamlText(e.target.value)} />
        </div>
        {error && <div className="alert alert-error">{error}</div>}
        <button className="btn btn-primary" type="submit" disabled={busy}>
          {busy ? "Saving…" : "Save target"}
        </button>
      </form>
      <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>
        Scanning a localhost/private-network target (like the bundled practice bot) needs the API server
        started with <span className="mono">AUDIT_ALLOW_PRIVATE_TARGETS=1</span>.
      </p>
    </div>
  );
}
