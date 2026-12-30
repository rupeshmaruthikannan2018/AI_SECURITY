import { useState } from "react";
import * as api from "../lib/api.js";
import AuthGate from "./AuthGate.jsx";
import TargetPicker from "./TargetPicker.jsx";
import ProfilePicker from "./ProfilePicker.jsx";
import ScanRunner from "./ScanRunner.jsx";
import ScanHistory from "./ScanHistory.jsx";
import ImportFileCard from "./ImportFileCard.jsx";

export default function RunScanView({ onResult }) {
  const [authed, setAuthed] = useState(() => Boolean(api.getToken()));
  const [targetId, setTargetId] = useState(null);
  const [profile, setProfile] = useState("v4");
  const [historyKey, setHistoryKey] = useState(0);

  function handleResult(result, label, scanId) {
    setHistoryKey((k) => k + 1);
    onResult(result, label, scanId);
  }

  if (!authed) {
    return <AuthGate onAuthed={() => setAuthed(true)} />;
  }

  return (
    <>
      <div className="grid grid-3 section">
        <TargetPicker selected={targetId} onSelect={setTargetId} />
        <ProfilePicker profile={profile} onChange={setProfile} />
        <ScanRunner targetId={targetId} profile={profile} onResult={handleResult} />
      </div>
      <div className="section">
        <ScanHistory onOpen={handleResult} refreshKey={historyKey} />
      </div>
      <div className="section">
        <ImportFileCard onLoad={handleResult} />
      </div>
    </>
  );
}
