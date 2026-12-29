export default function StatTile({ label, value, hint, accent, icon }) {
  return (
    <div className="stat-tile" style={accent ? { "--stat-accent": accent } : undefined}>
      <div className="stat-tile-top">
        <div className="label">{label}</div>
        {icon && (
          <div className="stat-icon card-icon-badge" style={{ "--accent": accent }}>
            {icon}
          </div>
        )}
      </div>
      <div className="value" style={accent ? { color: accent } : undefined}>
        {value}
      </div>
      {hint && <div className="hint">{hint}</div>}
    </div>
  );
}
