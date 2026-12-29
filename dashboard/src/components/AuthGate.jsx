import { useState } from "react";
import * as api from "../lib/api.js";
import { ShieldIcon } from "./Icons.jsx";

export default function AuthGate({ onAuthed }) {
  const [mode, setMode] = useState("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [baseUrl, setBaseUrlState] = useState(api.getBaseUrl());
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setError(null);
    setBusy(true);
    api.setBaseUrl(baseUrl);
    try {
      const fn = mode === "login" ? api.login : api.register;
      const res = await fn(email, password);
      api.setToken(res.token);
      onAuthed();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card accent" style={{ "--accent": "#257de0", maxWidth: 420, margin: "40px auto" }}>
      <div
        style={{
          width: 44,
          height: 44,
          borderRadius: 12,
          display: "flex",
          alignItems: "center",
          justifyContent: "center",
          background: "color-mix(in srgb, #257de0 16%, transparent)",
          color: "#257de0",
          marginBottom: 12,
        }}
      >
        <ShieldIcon width={22} height={22} />
      </div>
      <h3 style={{ marginBottom: 2 }}>{mode === "login" ? "Sign in" : "Create an account"}</h3>
      <p className="muted" style={{ fontSize: 12, marginTop: -8, marginBottom: 14 }}>
        Local to this platform API - not your Anthropic/Claude account.
      </p>
      <form onSubmit={submit}>
        <div className="field">
          <label>API server URL</label>
          <input value={baseUrl} onChange={(e) => setBaseUrlState(e.target.value)} />
        </div>
        <div className="field">
          <label>Email</label>
          <input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
        <div className="field">
          <label>Password</label>
          <input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </div>
        {error && <div className="alert alert-error">{error}</div>}
        <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
          <button className="btn btn-primary" type="submit" disabled={busy}>
            {busy ? "…" : mode === "login" ? "Sign in" : "Create account"}
          </button>
          <button
            type="button"
            className="btn"
            onClick={() => setMode(mode === "login" ? "register" : "login")}
          >
            {mode === "login" ? "New here? Register" : "Have an account? Sign in"}
          </button>
        </div>
      </form>
    </div>
  );
}
