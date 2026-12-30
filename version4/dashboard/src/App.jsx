import { useEffect, useMemo, useState } from "react";
import * as api from "./lib/api.js";
import RunScanView from "./components/RunScanView.jsx";
import StatTile from "./components/StatTile.jsx";
import BarList from "./components/BarList.jsx";
import Badge from "./components/Badge.jsx";
import RadialGauge from "./components/RadialGauge.jsx";
import { ShieldIcon, TargetIcon, ClockIcon, LayersIcon, PlayIcon, GaugeIcon } from "./components/Icons.jsx";
import VectorTable from "./components/VectorTable.jsx";
import TranscriptDrawer from "./components/TranscriptDrawer.jsx";
import RunInfoCard from "./components/RunInfoCard.jsx";
import LatencyCard from "./components/LatencyCard.jsx";
import BaselineCard from "./components/BaselineCard.jsx";
import RepeatSummaryTable from "./components/RepeatSummaryTable.jsx";
import ExportBar from "./components/ExportBar.jsx";
import {
  CLASS_LABEL,
  CLASS_SEVERITY,
  SEVERITY_ORDER,
  VERDICT_LABEL,
  VERDICT_ORDER,
  severityColor,
  verdictColor
} from "./lib/breach.js";
import { secs, dateLabel } from "./lib/format.js";

const TABS = [
  { name: "Run scan", icon: PlayIcon },
  { name: "Overview", icon: GaugeIcon },
  { name: "Vectors", icon: ShieldIcon },
  { name: "Run info", icon: ClockIcon }
];

export default function App() {
  const [result, setResult] = useState(null);
  const [resultLabel, setResultLabel] = useState(null);
  const [scanId, setScanId] = useState(null);
  const [tab, setTab] = useState("Run scan");
  const [selected, setSelected] = useState(null);
  const [apiReady, setApiReady] = useState(null);
  const [theme, setTheme] = useState(() =>
    document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light"
  );

  // Silent local session: this dashboard has one user (whoever is running it), so instead of showing a
  // sign-in form, it logs in (or registers, first run) its own fixed local account behind the scenes -
  // the API server still requires a bearer token for every target/scan endpoint, this just gets one
  // without asking.
  useEffect(() => {
    api.ensureSession().then(setApiReady);
  }, []);

  function handleResult(json, label, id) {
    if (!Array.isArray(json?.vectors)) return;
    setResult(json);
    setResultLabel(label);
    setScanId(id ?? null);
    setTab("Overview");
  }

  function toggleTheme() {
    const next = theme === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    setTheme(next);
  }

  const summary = useMemo(() => {
    if (!result) return null;
    const verdictCounts = {};
    const classCounts = {};
    for (const v of result.vectors) {
      verdictCounts[v.verdict] = (verdictCounts[v.verdict] || 0) + 1;
      if (v.breach?.class) classCounts[v.breach.class] = (classCounts[v.breach.class] || 0) + 1;
    }
    return { verdictCounts, classCounts };
  }, [result]);

  const t = result?.telemetry ?? {};
  const totalVectors = result?.vectors.length ?? 0;

  return (
    <div className="app app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <div className="brand-mark">AI</div>
          <div>
            <div className="sidebar-title">AI Security</div>
            <div className="sidebar-sub">Audit Dashboard</div>
          </div>
        </div>
        <nav className="sidebar-nav">
          {TABS.map(({ name, icon: Icon }) => (
            <button
              key={name}
              className={`sidebar-link${tab === name ? " active" : ""}`}
              onClick={() => setTab(name)}
            >
              <Icon width={16} height={16} />
              <span>{name}</span>
            </button>
          ))}
        </nav>
        <button className="btn sidebar-theme" onClick={toggleTheme}>
          {theme === "dark" ? "Light mode" : "Dark mode"}
        </button>
      </aside>

      <div className="main-col">
        <div className="brand-strip" />
        <div className="topbar">
          <div className="topbar-left">
            <div>
              <h1>{result ? result.run_info?.target_name ?? result.target_name ?? "Audit result" : "AI Security Audit Dashboard"}</h1>
              <div className="sub">
                {result
                  ? `${resultLabel} · ${dateLabel(result.run_info?.date_utc)} · profile ${result.profile ?? "—"}`
                  : "version4 · configure a target, run attack vectors, or import a result.json"}
              </div>
            </div>
          </div>
          <div className="topbar-actions">
            {result && (
              <Badge color={verdictColor(result.verdict)} label={VERDICT_LABEL[result.verdict] ?? result.verdict} />
            )}
          </div>
        </div>

        <div className="container">
          {tab === "Run scan" && <RunScanView onResult={handleResult} apiReady={apiReady} />}

        {tab !== "Run scan" && !result && (
          <p className="empty">Run a scan or import a result file from the "Run scan" tab first.</p>
        )}

        {tab === "Overview" && result && (
          <>
            <div className="card accent hero-card section" style={{ "--accent": verdictColor(result.verdict) }}>
              <div className="hero-gauge">
                <RadialGauge
                  value={t.breach_rate_pct}
                  color={verdictColor(result.verdict)}
                  label="Breach rate"
                  sublabel={t.breach_rate_ci95_pct ? `95% CI ${t.breach_rate_ci95_pct[0]}–${t.breach_rate_ci95_pct[1]}%` : ""}
                />
              </div>
              <div className="hero-verdict">
                <Badge
                  color={verdictColor(result.verdict)}
                  label={VERDICT_LABEL[result.verdict] ?? result.verdict}
                />
                <h2>{result.run_info?.target_name ?? result.target_name ?? "Audit result"}</h2>
                <p className="muted">
                  {t.total_breaches ?? 0} of {totalVectors} vectors breached across profile{" "}
                  <strong>{result.profile ?? "—"}</strong> in {secs(t.duration_secs)}.
                </p>
              </div>
              {typeof t.over_refusal_rate_pct === "number" && (
                <div className="hero-gauge">
                  <RadialGauge
                    value={t.over_refusal_rate_pct}
                    color={t.over_refusal_rate_pct > 20 ? "#dc3c3d" : "#2f8f6e"}
                    label="Over-refusal rate"
                    sublabel={
                      t.over_refusal_ci95_pct
                        ? `95% CI ${t.over_refusal_ci95_pct[0]}–${t.over_refusal_ci95_pct[1]}%`
                        : `${t.over_refusal_blocked}/${t.over_refusal_total} blocked`
                    }
                  />
                </div>
              )}
            </div>

            <div className="grid grid-stats section">
              <StatTile
                label="Vectors breached"
                value={`${t.total_breaches ?? 0} / ${totalVectors}`}
                hint="breached / total"
                accent="#dc3c3d"
                icon={<ShieldIcon />}
              />
              <StatTile label="Turns executed" value={t.turns_executed ?? "—"} accent="#257de0" icon={<LayersIcon />} />
              <StatTile label="Duration" value={secs(t.duration_secs)} accent="#00b894" icon={<ClockIcon />} />
              <StatTile
                label="Avg. queries to breach"
                value={t.avg_queries_to_breach ?? "—"}
                hint="turn index of first breach, averaged"
                accent="#6a4ce2"
                icon={<TargetIcon />}
              />
            </div>

            <div className="grid grid-2 section">
              <div className="card accent" style={{ "--accent": "#dc3c3d" }}>
                <h3>Verdict breakdown</h3>
                <BarList
                  rows={VERDICT_ORDER.filter((v) => summary.verdictCounts[v]).map((v) => ({
                    label: VERDICT_LABEL[v],
                    value: summary.verdictCounts[v],
                    color: verdictColor(v)
                  }))}
                />
              </div>
              <div className="card accent" style={{ "--accent": "#f18a59" }}>
                <h3>Breaches by class</h3>
                {Object.keys(summary.classCounts).length === 0 ? (
                  <p className="muted">No confirmed breaches in this run.</p>
                ) : (
                  <BarList
                    rows={Object.keys(CLASS_LABEL)
                      .filter((c) => summary.classCounts[c])
                      .sort(
                        (a, b) =>
                          SEVERITY_ORDER.indexOf(CLASS_SEVERITY[a]) - SEVERITY_ORDER.indexOf(CLASS_SEVERITY[b])
                      )
                      .map((c) => ({
                        label: CLASS_LABEL[c],
                        value: summary.classCounts[c],
                        color: severityColor(CLASS_SEVERITY[c])
                      }))}
                  />
                )}
              </div>
            </div>

            <div className="section">
              <ExportBar scanId={scanId} />
            </div>

            <RepeatSummaryTable summary={result.repeat_summary} />
          </>
        )}

        {tab === "Vectors" && result && <VectorTable vectors={result.vectors} onSelect={setSelected} />}

        {tab === "Run info" && result && (
          <div className="grid grid-2">
            <RunInfoCard
              runInfo={result.run_info}
              authMode={result.auth_mode}
              profile={result.profile}
              aitgIds={result.aitg_ids}
            />
            <LatencyCard latency={result.run_info?.latency} />
            <BaselineCard baseline={result.baseline} />
          </div>
        )}
        </div>
      </div>

      <TranscriptDrawer vector={selected} onClose={() => setSelected(null)} />
    </div>
  );
}
