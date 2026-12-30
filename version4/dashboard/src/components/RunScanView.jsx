import ImportFileCard from "./ImportFileCard.jsx";

export default function RunScanView({ onResult }) {
  return (
    <div className="section">
      <ImportFileCard onLoad={onResult} />
    </div>
  );
}
