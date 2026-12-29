export default function Badge({ color, label, title }) {
  return (
    <span className="badge" style={{ background: `${color}1a`, color }} title={title}>
      <span className="badge-dot" style={{ background: color }} />
      {label}
    </span>
  );
}
