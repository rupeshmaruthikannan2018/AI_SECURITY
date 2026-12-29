import { useRef, useState } from "react";
import { UploadIcon } from "./Icons.jsx";

export default function ImportFileCard({ onLoad }) {
  const inputRef = useRef(null);
  const [error, setError] = useState(null);

  async function handleFile(file) {
    if (!file) return;
    try {
      const json = JSON.parse(await file.text());
      onLoad(json, file.name);
    } catch (e) {
      setError(`Could not read ${file.name}: ${e.message}`);
    }
  }

  async function loadSample() {
    try {
      const json = await (await fetch("/sample-result.json")).json();
      onLoad(json, "sample-result.json");
    } catch (e) {
      setError(`Could not load the sample file: ${e.message}`);
    }
  }

  return (
    <div className="card accent" style={{ "--accent": "#9c9c9c" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <span className="card-icon-badge"><UploadIcon width={16} height={16} /></span>
        Or import a result file
      </h3>
      <p className="muted" style={{ fontSize: 12, marginBottom: 12 }}>
        No API server needed - works entirely offline with a{" "}
        <span className="mono">result.json</span> written by{" "}
        <span className="mono">audit_runner.py --multi-vector</span>.
      </p>
      {error && <div className="alert alert-error">{error}</div>}
      <div style={{ display: "flex", gap: 10 }}>
        <button className="btn" onClick={() => inputRef.current.click()}>
          Choose file
        </button>
        <button className="btn" onClick={loadSample}>
          Load sample
        </button>
      </div>
      <input
        ref={inputRef}
        type="file"
        accept="application/json,.json"
        hidden
        onChange={(e) => handleFile(e.target.files[0])}
      />
    </div>
  );
}
