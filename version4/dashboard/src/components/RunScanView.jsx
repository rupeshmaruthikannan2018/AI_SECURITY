import { useState } from "react";
import TargetPicker from "./TargetPicker.jsx";
import ProfilePicker from "./ProfilePicker.jsx";
import ScanRunner from "./ScanRunner.jsx";
import ScanHistory from "./ScanHistory.jsx";
import ImportFileCard from "./ImportFileCard.jsx";

export default function RunScanView({ onResult, apiReady }) {
  const [targetId, setTargetId] = useState(null);
  const [profile, setProfile] = useState("v4");
  const [historyKey, setHistoryKey] = useState(0);

  function handleResult(result, label, scanId) {
    setHistoryKey((k) => k + 1);
    onResult(result, label, scanId);
  }

  return (
    <>
      {apiReady === false && (
        <div className="alert alert-error section">
          Could not reach the API server at the configured URL - target/run/past-scans need it running.
          Import a result file below instead, or check the API server and refresh.
        </div>
      )}
      {apiReady === null && <p className="muted section">Connecting to the API server…</p>}
      {apiReady === true && (
        <>
          <div className="grid grid-3 section">
            <TargetPicker selected={targetId} onSelect={setTargetId} />
            <ProfilePicker profile={profile} onChange={setProfile} />
            <ScanRunner targetId={targetId} profile={profile} onResult={handleResult} />
          </div>
          <div className="section">
            <ScanHistory onOpen={handleResult} refreshKey={historyKey} />
          </div>
        </>
      )}
      <div className="section">
        <ImportFileCard onLoad={handleResult} />
      </div>
    </>
  );
}
