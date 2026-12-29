import { useEffect, useState } from "react";

export default function BarList({ rows }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  const [grown, setGrown] = useState(false);

  useEffect(() => {
    setGrown(false);
    const id = requestAnimationFrame(() => setGrown(true));
    return () => cancelAnimationFrame(id);
  }, [rows]);

  return (
    <div>
      {rows.map((r, i) => (
        <div className="bar-row" key={r.label} style={{ animationDelay: `${i * 40}ms` }}>
          <span>{r.label}</span>
          <div className="bar-track">
            <div
              className="bar-fill"
              style={{
                width: grown ? `${(r.value / max) * 100}%` : 0,
                background: r.color,
                transition: `width 0.6s cubic-bezier(0.16, 1, 0.3, 1) ${i * 60}ms`
              }}
            />
          </div>
          <span className="count">{r.value}</span>
        </div>
      ))}
    </div>
  );
}
