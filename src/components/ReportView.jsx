import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { getProKey } from "../api.js";
import Anatomy from "./Anatomy.jsx";

function verdictTone(verdictId) {
  if (verdictId === "safe") return "safe";
  if (verdictId === "phishing") return "bad";
  return "warn";
}

function RiskBar({ risk }) {
  const [pos, setPos] = useState(0);
  const clamped = Math.max(0, Math.min(100, Number(risk) || 0));

  useEffect(() => {
    const id = requestAnimationFrame(() => {
      setPos(clamped);
    });
    return () => {
      cancelAnimationFrame(id);
    };
  }, [clamped]);

  return (
    <div className="risk-bar-wrap" aria-label={`Risk score ${clamped} out of 100`}>
      <div className="risk-track">
        <div className="risk-zone safe" />
        <div className="risk-zone warn" />
        <div className="risk-zone bad" />
        <div className="risk-marker" style={{ left: `${pos}%` }}>
          <div className="risk-stem" />
          <div className="risk-badge">{clamped}</div>
        </div>
      </div>
      <div className="risk-labels">
        <span>0–29 Looks safe</span>
        <span>30–59 Suspicious</span>
        <span>60–100 Likely phishing</span>
      </div>
    </div>
  );
}

function LevelIcon({ level }) {
  if (level === "bad") {
    return (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path
          d="M4.5 4.5L11.5 11.5M11.5 4.5L4.5 11.5"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  if (level === "warn") {
    return (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path
          d="M8 4.5V8.5M8 11.5H8.01"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
        />
      </svg>
    );
  }
  if (level === "good") {
    return (
      <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
        <path
          d="M3.5 8.5L6.5 11.5L12.5 5"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
    );
  }
  return (
    <svg width="14" height="14" viewBox="0 0 16 16" fill="none" aria-hidden="true">
      <path
        d="M8 7V11.5M8 4.5H8.01"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
      />
    </svg>
  );
}

const SIGNAL_GROUPS = [
  { level: "bad", heading: "Red flags" },
  { level: "warn", heading: "Worth a closer look" },
  { level: "good", heading: "Good signs" },
  { level: "info", heading: "For your information" },
];

export default function ReportView({ report }) {
  const [copied, setCopied] = useState(false);
  const proKey = getProKey();

  const verdict = report.verdict || {};
  const tone = verdictTone(verdict.id);
  const tech = report.technical || {};
  const modelScore = Math.max(0, Math.min(100, report.model?.phishing ?? 0));
  const coverage = report.coverage || { verified: 0, total: 25 };
  const signals = report.signals || [];

  const formattedDate = report.created_at
    ? new Date(report.created_at).toLocaleString()
    : "";

  async function handleCopy() {
    const shareUrl = `${window.location.origin}/r/${report.id}`;
    try {
      await navigator.clipboard.writeText(shareUrl);
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    } catch {
      // Clipboard blocked; ignore silently.
    }
  }

  function handleDownloadJson() {
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishnet-${report.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  const verdictColor =
    tone === "safe"
      ? "var(--safe)"
      : tone === "bad"
        ? "var(--bad)"
        : "var(--warn)";

  return (
    <div className="report-view">
      <section className="report-card">
        <div className="report-head">
          <div>
            <p className="muted" style={{ margin: "0 0 6px", fontSize: "0.9rem" }}>
              Result for <strong>{report.domain || report.host}</strong>
              {formattedDate ? ` · ${formattedDate}` : ""}
            </p>
            <h1 style={{ color: verdictColor, margin: 0 }}>{verdict.label}</h1>
          </div>
          <span className={`verdict-pill ${verdict.id === "unreachable" ? "unreachable" : tone}`}>
            Risk {report.risk}/100
          </span>
        </div>

        <p className="advice">{verdict.advice}</p>

        <RiskBar risk={report.risk} />

        <div className="report-actions" style={{ marginTop: "20px" }}>
          {report.saved !== false && (
            <button type="button" className="btn btn-ghost btn-sm" onClick={handleCopy}>
              {copied ? "Link copied" : "Copy report link"}
            </button>
          )}
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={() => window.print()}
          >
            Print or save as PDF
          </button>
          {proKey ? (
            <button
              type="button"
              className="btn btn-ghost btn-sm"
              onClick={handleDownloadJson}
            >
              Download JSON
            </button>
          ) : (
            <Link to="/bulk" className="btn btn-ghost btn-sm">
              Downloads need Pro
            </Link>
          )}
        </div>

        {report.saved === false && (
          <p className="muted" style={{ margin: "12px 0 0", fontSize: "0.9rem" }}>
            This result could not be saved, so it has no link to share and won&apos;t
            appear in your history.
          </p>
        )}
      </section>

      <section className="panel">
        <h2>Where this link really goes</h2>
        <Anatomy value={report.url} domain={report.domain} tone={tone} />
      </section>

      <section className="panel">
        <h2>Findings</h2>
        {signals.length === 0 ? (
          <p className="muted" style={{ margin: 0 }}>
            No notable signals were recorded for this link.
          </p>
        ) : (
          <div style={{ display: "grid", gap: "18px" }}>
            {SIGNAL_GROUPS.map(({ level, heading }) => {
              const items = signals.filter((s) => s.level === level);
              if (items.length === 0) return null;
              return (
                <div key={level}>
                  <h3 style={{ marginBottom: "8px" }}>{heading}</h3>
                  <ul className="findings">
                    {items.map((sig, idx) => (
                      <li key={`${sig.key}-${idx}`} className={`finding ${level}`}>
                        <span className="finding-icon">
                          <LevelIcon level={level} />
                        </span>
                        <div className="finding-body">
                          <div className="finding-title">{sig.title}</div>
                          {sig.detail && (
                            <div className="finding-detail">{sig.detail}</div>
                          )}
                        </div>
                        {sig.points > 0 && (
                          <span className="finding-pts">+{sig.points} risk</span>
                        )}
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })}
          </div>
        )}

        {report.unverified && report.unverified.length > 0 && (
          <p className="muted" style={{ marginTop: "16px", marginBottom: 0, fontSize: "0.92rem" }}>
            Could not check: {report.unverified.join(", ")}. The score does not
            guess about these.
          </p>
        )}
      </section>

      <details className="tech-details">
        <summary>Technical details and model scores</summary>

        <dl className="kv-grid">
          <div className="kv-item">
            <dt>Secure connection</dt>
            <dd>
              {tech.https ? "Verified HTTPS" : "Not verified"}
              {tech.certificate_issuer ? ` (${tech.certificate_issuer})` : ""}
            </dd>
          </div>
          <div className="kv-item">
            <dt>Certificate age</dt>
            <dd>
              {tech.certificate_age_days != null
                ? `${tech.certificate_age_days} days`
                : "Unknown"}
            </dd>
          </div>
          <div className="kv-item">
            <dt>Domain age</dt>
            <dd>
              {tech.domain_age_days != null
                ? `${tech.domain_age_days} days`
                : "Unknown"}
            </dd>
          </div>
          <div className="kv-item">
            <dt>Redirects</dt>
            <dd>
              {tech.redirects && tech.redirects.length > 0
                ? `${tech.redirects.length} hop(s)`
                : "None"}
            </dd>
          </div>
          <div className="kv-item">
            <dt>Final address</dt>
            <dd className="mono" style={{ fontSize: "0.85rem" }}>
              {tech.final_url || report.url}
            </dd>
          </div>
          <div className="kv-item">
            <dt>Coverage</dt>
            <dd>
              Signals measured: {coverage.verified} of {coverage.total}
            </dd>
          </div>
        </dl>

        <div style={{ marginTop: "18px" }}>
          <h3 style={{ marginBottom: "8px" }}>What the model thinks</h3>
          <div className="model-bars">
            <div className="model-row">
              <span>Phishing chance</span>
              <div className="model-bar-track">
                <div
                  className="model-bar-fill"
                  style={{ width: `${modelScore}%` }}
                />
              </div>
              <span className="mono" style={{ textAlign: "right" }}>
                {modelScore}%
              </span>
            </div>
          </div>
          <p className="muted" style={{ margin: "10px 0 0", fontSize: "0.88rem" }}>
            The model is one part of the score. It only raises the alarm when
            another warning sign agrees.
          </p>
        </div>
      </details>
    </div>
  );
}
