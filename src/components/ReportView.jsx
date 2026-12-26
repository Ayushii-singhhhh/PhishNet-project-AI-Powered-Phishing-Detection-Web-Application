import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { getProKey } from "../api.js";
import {
  age,
  findings,
  goodSigns,
  isDeadEnd,
  judgedSite,
  reasons,
  summary,
  timeAgo,
  topReasons,
} from "../lib/plain.js";
import { copyLink, shareReport, whatsappLink } from "../lib/share.js";
import Anatomy from "./Anatomy.jsx";
import Feedback from "./Feedback.jsx";
import Icon from "./Icon.jsx";
import StatusIcon from "./StatusIcon.jsx";

export const VERDICTS = {
  phishing: {
    tone: "bad",
    icon: "bad",
    headline: "Don't open this link",
    status: (r) => `Likely phishing · Risk ${r.risk} of 100`,
  },
  suspicious: {
    tone: "warn",
    icon: "warn",
    headline: "Be careful with this link",
    status: (r) => `Suspicious · Risk ${r.risk} of 100`,
  },
  safe: {
    tone: "safe",
    icon: "good",
    headline: "Looks safe",
    status: (r, why) =>
      `${why.length ? "No strong warning signs" : "No warning signs"} · Risk ${r.risk} of 100`,
  },
  unreachable: {
    tone: "none",
    icon: "unknown",
    headline: "We couldn't check this link",
    status: (r) =>
      (isDeadEnd(r) ? "Destination unknown" : "Site didn't answer") +
      (r.risk >= 30 ? " · Some warning signs" : ""),
  },
};

const WHY_HEADING = { safe: "Worth knowing", unreachable: "Warning signs" };

const GROUPS = [
  ["bad", "Red flags"],
  ["warn", "Worth a closer look"],
  ["good", "Good signs"],
  ["info", "For your information"],
];

function Findings({ items }) {
  return (
    <ul className="reasons">
      {items.map((item) => (
        <li key={item.title} className="reason">
          <StatusIcon tone={item.level} />
          <div>
            <div className="reason-title">{item.title}</div>
            {item.detail && <div className="reason-detail">{item.detail}</div>}
          </div>
        </li>
      ))}
    </ul>
  );
}

function Destination({ report, tone }) {
  const { destination } = report;
  const judgedTarget = destination && judgedSite(report) === destination.domain;
  const brand = findings(report).find((f) => f.facts?.brand && f.facts.official);
  const imitates = brand && ["brand_impersonation", "page_brand"].includes(brand.key);
  const prefix = imitates ? "fake prefix" : tone === "safe" ? "part of site" : undefined;
  return (
    <section className="card">
      <h2>Where it really goes</h2>
      <Anatomy
        value={report.url}
        domain={report.domain}
        tone={judgedTarget ? "" : tone}
        subCaption={prefix}
      />
      {destination && (
        <>
          <p className="card-text">It then sends you to:</p>
          <Anatomy
            value={destination.url}
            domain={destination.domain}
            tone={judgedTarget ? tone : ""}
            subCaption={prefix}
          />
        </>
      )}
      {brand && (
        <p className="card-text">
          {imitates ? `This is not ${brand.facts.brand}.` : `This may not be ${brand.facts.brand}.`}{" "}
          The {imitates ? "real" : "main"} {brand.facts.brand} website is {brand.facts.official}.
        </p>
      )}
    </section>
  );
}

function Steps({ tone, children }) {
  return <ol className={`todo ${tone}`}>{children}</ol>;
}

function WhatToDo({ verdict }) {
  if (verdict === "phishing") {
    return (
      <section className="card">
        <h2>What to do now</h2>
        <Steps tone="bad">
          <li>Don&apos;t enter your password, OTP, UPI PIN or card details.</li>
          <li>Already typed something? Change that password and call your bank now.</li>
          <li>
            Lost money in India? Call the cybercrime helpline 1930, or report at cybercrime.gov.in.
          </li>
        </Steps>
        <div className="pair">
          <a className="btn btn-danger" href="tel:1930">
            <Icon name="phone" size={18} /> Call 1930
          </a>
          <a
            className="btn btn-danger-plain"
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
          >
            Report online
          </a>
        </div>
      </section>
    );
  }
  if (verdict === "suspicious") {
    return (
      <section className="card">
        <h2>What to do now</h2>
        <Steps tone="warn">
          <li>Don&apos;t sign in or pay through this link.</li>
          <li>Open the company&apos;s app, or type its address yourself.</li>
          <li>
            Already typed something? Change that password and call your bank. Lost money in India?{" "}
            <a href="tel:1930">Call 1930</a>.
          </li>
        </Steps>
      </section>
    );
  }
  if (verdict === "unreachable") {
    return (
      <section className="card">
        <h2>What to do now</h2>
        <Steps tone="none">
          <li>Look for spelling mistakes in the address.</li>
          <li>Weren&apos;t expecting this link? Don&apos;t open it.</li>
          <li>Try again later. The site may be down, removed or blocking checks.</li>
        </Steps>
      </section>
    );
  }
  return null;
}

function Actions({ report }) {
  const [copied, setCopied] = useState(false);
  const verdict = report.verdict?.id;
  const saved = report.saved !== false;

  async function run(action) {
    if (await action(report)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 2500);
    }
  }

  return (
    <div className="actions">
      {verdict === "phishing" ? (
        <a
          className="btn btn-brand"
          href={whatsappLink(report)}
          target="_blank"
          rel="noopener noreferrer"
        >
          <Icon name="share" size={18} /> Warn others on WhatsApp
        </a>
      ) : verdict === "unreachable" ? (
        <Link
          className="btn btn-brand"
          to="/"
          state={{ url: report.url.replace(/\?\.\.\.$/, "") }}
        >
          Try again
        </Link>
      ) : (
        <Link className="btn btn-brand" to="/">
          Check another link
        </Link>
      )}
      {saved && (
        <button
          type="button"
          className="btn btn-plain"
          onClick={() => run(verdict === "phishing" ? copyLink : shareReport)}
        >
          {copied ? "Link copied" : verdict === "phishing" ? "Copy result link" : "Share result"}
        </button>
      )}
      {!saved && (
        <p className="card-text" style={{ margin: 0 }}>
          This result could not be saved, so it has no link to share and won&apos;t appear in your
          history.
        </p>
      )}
    </div>
  );
}

function Technical({ report }) {
  const tech = report.technical || {};
  const chance = Math.max(0, Math.min(100, report.model?.phishing ?? 0));
  const coverage = report.coverage || { verified: 0, total: 25 };
  const scored = findings(report).filter((f) => f.points > 0);
  const days = (n) => (n == null ? "Unknown" : age(n));

  function downloadJson() {
    const url = URL.createObjectURL(
      new Blob([JSON.stringify(report, null, 2)], { type: "application/json" })
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = `phishnet-${report.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <details className="card fold">
      <summary>
        Technical details and scores <Icon name="down" />
      </summary>
      <dl className="kv-grid">
        {[
          ["Risk score", `${report.risk} of 100`],
          ["Model's phishing chance", `${chance}%`],
          [
            "Connection",
            tech.https
              ? `Verified HTTPS${tech.certificate_issuer ? ` (${tech.certificate_issuer})` : ""}`
              : "Not verified",
          ],
          ["Certificate age", days(tech.certificate_age_days)],
          ["Domain age", days(tech.domain_age_days)],
          ["Redirects", tech.redirects?.length || "None"],
          ["Final address", tech.final_url || "Not reached"],
          ["Signals measured", `${coverage.verified} of ${coverage.total}`],
        ].map(([name, value]) => (
          <div className="kv-item" key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {scored.length > 0 && (
        <>
          <h3>Points added by warning signs</h3>
          <ul className="points">
            {scored.map((f) => (
              <li key={f.title}>
                <span>{f.title}</span>
                <span className="mono">+{f.points}</span>
              </li>
            ))}
          </ul>
        </>
      )}
      <p className="card-text">
        Warning signs add at most 60 points to the model&apos;s estimate, and a link on a scam list
        scores 100. Without a warning sign, the model alone cannot raise the alarm.
        {report.unverified?.length > 0 && ` Could not check: ${report.unverified.join(", ")}.`}
      </p>
      <div className="fold-actions">
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => window.print()}>
          Print or save as PDF
        </button>
        {getProKey() && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={downloadJson}>
            Download JSON
          </button>
        )}
      </div>
    </details>
  );
}

export function ResultBar({ report }) {
  const navigate = useNavigate();
  const [copied, setCopied] = useState(false);
  return (
    <div className="result-bar">
      <button
        type="button"
        className="icon-btn"
        aria-label="Back"
        onClick={() => (window.history.state?.idx > 0 ? navigate(-1) : navigate("/"))}
      >
        <Icon name="back" size={24} />
      </button>
      <span className="result-bar-title">{copied ? "Link copied" : "Result"}</span>
      {report && report.saved !== false && (
        <button
          type="button"
          className="icon-btn"
          aria-label="Share result"
          onClick={async () => {
            if (await shareReport(report)) {
              setCopied(true);
              setTimeout(() => setCopied(false), 2500);
            }
          }}
        >
          <Icon name="share" size={24} />
        </button>
      )}
    </div>
  );
}

export default function ReportView({ report }) {
  const verdictId = VERDICTS[report.verdict?.id] ? report.verdict.id : "unreachable";
  const verdict = VERDICTS[verdictId];
  const all = findings(report);
  const why = reasons(report);
  const good = goodSigns(report);
  const safe = verdictId === "safe";
  const actions = <Actions report={report} />;

  return (
    <div className="result">
      <div className="result-col">
        <section className={`verdict-card ${verdict.tone}`}>
          <span className="verdict-icon">
            <Icon name={verdict.icon} size={26} />
          </span>
          <h1>{verdict.headline}</h1>
          <p className="verdict-status">{verdict.status(report, why)}</p>
          <p className="verdict-summary">{summary(report)}</p>
          <p className="verdict-note">
            {safe && `Still, only sign in if you meant to visit ${judgedSite(report)}. `}
            {verdictId === "unreachable" && "Not checked does not mean safe. "}
            Checked {timeAgo(report.created_at)}.
          </p>
        </section>

        <Destination report={report} tone={verdict.tone} />
        <WhatToDo verdict={verdictId} />
        {!safe && actions}
      </div>

      <div className="result-col">
        {all.length > 0 && (
          <section className="card">
            {safe && good.length > 0 && (
              <>
                <h2>Good signs</h2>
                <Findings items={good} />
              </>
            )}
            {why.length > 0 && (
              <>
                <h2>{WHY_HEADING[verdictId] || "Why we think so"}</h2>
                <Findings items={topReasons(report)} />
              </>
            )}
            {why.length === 0 && !safe && <h2>What we could see</h2>}
            <details className="fold inner">
              <summary>
                {all.length === 1 ? "See the 1 check" : `See all ${all.length} checks`}{" "}
                <Icon name="down" />
              </summary>
              {GROUPS.map(([level, heading]) => {
                const items = all.filter((f) => f.level === level);
                return (
                  items.length > 0 && (
                    <div key={level}>
                      <h3>{heading}</h3>
                      <Findings items={items} />
                    </div>
                  )
                );
              })}
            </details>
          </section>
        )}
        {safe && actions}
        {report.saved !== false && <Feedback key={report.id} report={report} />}
        <Technical report={report} />
        <p className="result-note">
          PhishNet estimates risk and can be wrong. Always confirm requests for OTPs or payments in
          the official app. {verdictId === "phishing" && <Link to="/">Check another link</Link>}
        </p>
      </div>
    </div>
  );
}
