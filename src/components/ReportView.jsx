import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";

import { getProKey } from "../api.js";
import { t } from "../lib/language.js";
import {
  advice,
  age,
  findings,
  goodSigns,
  headline,
  isKnown,
  judgedSite,
  reasons,
  summary,
  timeAgo,
  topReasons,
  whyUnseen,
} from "../lib/plain.js";
import { copyLink, shareReport, whatsappLink } from "../lib/share.js";
import Anatomy from "./Anatomy.jsx";
import Feedback from "./Feedback.jsx";
import Icon from "./Icon.jsx";
import LanguageButton from "./LanguageButton.jsx";
import { Rich } from "./Prose.jsx";
import StatusIcon from "./StatusIcon.jsx";

export const VERDICTS = {
  phishing: { tone: "bad", icon: "bad" },
  suspicious: { tone: "warn", icon: "warn" },
  safe: { tone: "safe", icon: "good" },
  unreachable: { tone: "none", icon: "unknown" },
};

const LEVELS = ["bad", "warn", "good", "info"];

function status(report, verdict, why) {
  const risk = t.result.risk(report.risk);
  if (verdict === "unreachable") {
    const what = t.result[whyUnseen(report)];
    const more = why.some((r) => r.key !== "shortener" && r.key !== "site_suspended");
    return more ? `${what} · ${t.result.someSigns}` : what;
  }
  if (verdict === "safe") {
    if (!isKnown(report)) return risk; // the headline says the rest
    return `${why.length > 0 ? t.result.noStrongSigns : t.result.noSigns} · ${risk}`;
  }
  return `${t.verdicts[verdict].label} · ${risk}`;
}

function whyHeading(verdict) {
  if (verdict === "safe") return t.result.worthKnowing;
  return verdict === "unreachable" ? t.result.warningSigns : t.result.why;
}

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
  const { fakePrefix, partOfSite } = t.address;
  const prefix = imitates ? fakePrefix : tone === "safe" ? partOfSite : undefined;
  return (
    <section className="card">
      <h2>{t.result.whereItGoes}</h2>
      <Anatomy
        value={report.url}
        domain={report.domain}
        tone={judgedTarget ? "" : tone}
        subCaption={prefix}
      />
      {destination && (
        <>
          <p className="card-text">{t.result.thenSendsYou}</p>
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
          {(imitates ? t.result.isNot : t.result.mayNotBe)(brand.facts.brand)}{" "}
          {(imitates ? t.result.realSite : t.result.mainSite)(brand.facts.brand, brand.facts.official)}
        </p>
      )}
    </section>
  );
}

function WhatToDo({ report }) {
  const verdict = report.verdict?.id;
  const steps = advice(report);
  if (!steps) return null;
  return (
    <section className="card">
      <h2>{t.result.todo}</h2>
      <ol className={`todo ${VERDICTS[verdict].tone}`}>
        {steps.map((step) => (
          <li key={step}>
            <Rich text={step} />
          </li>
        ))}
      </ol>
      {verdict === "phishing" && (
        <div className="pair">
          <a className="btn btn-danger" href="tel:1930">
            <Icon name="phone" size={18} /> {t.result.call}
          </a>
          <a
            className="btn btn-danger-plain"
            href="https://cybercrime.gov.in"
            target="_blank"
            rel="noopener noreferrer"
          >
            {t.result.reportOnline}
          </a>
        </div>
      )}
    </section>
  );
}

function Actions({ report, unseen }) {
  const [copied, setCopied] = useState(false);
  const verdict = report.verdict?.id;
  const saved = report.saved !== false;
  const mayOpenLater = unseen === "noAnswer" || unseen === "deadEnd";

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
          <Icon name="share" size={18} /> {t.result.warnOthers}
        </a>
      ) : mayOpenLater ? (
        <Link
          className="btn btn-brand"
          to="/"
          state={{ url: report.url.replace(/\?\.\.\.$/, "") }}
        >
          {t.result.tryAgain}
        </Link>
      ) : (
        <Link className="btn btn-brand" to="/">
          {t.result.checkAnother}
        </Link>
      )}
      {saved && (
        <button
          type="button"
          className="btn btn-plain"
          onClick={() => run(verdict === "phishing" ? copyLink : shareReport)}
        >
          {copied
            ? t.result.copied
            : verdict === "phishing"
              ? t.result.copyLink
              : t.result.share}
        </button>
      )}
      {!saved && (
        <p className="card-text" style={{ margin: 0 }}>
          {t.result.notSaved}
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
  const say = t.technical;
  const days = (n) => (n == null ? say.unknown : age(n));
  const unverified = (report.unverified || []).map((name) => say.unverified[name] || name);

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
        {say.heading} <Icon name="down" />
      </summary>
      <dl className="kv-grid">
        {[
          [say.score, say.outOf(report.risk, 100)],
          [say.modelChance, `${chance}%`],
          [
            say.connection,
            tech.https
              ? `${say.verified}${tech.certificate_issuer ? ` (${tech.certificate_issuer})` : ""}`
              : say.notVerified,
          ],
          [say.certificateAge, days(tech.certificate_age_days)],
          [say.domainAge, days(tech.domain_age_days)],
          [say.redirects, tech.redirects?.length || say.none],
          [say.finalAddress, tech.final_url || say.notReached],
          [say.measured, say.outOf(coverage.verified, coverage.total)],
        ].map(([name, value]) => (
          <div className="kv-item" key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      {scored.length > 0 && (
        <>
          <h3>{say.points}</h3>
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
        {say.howScored}
        {unverified.length > 0 && ` ${say.couldNotCheck(unverified.join(", "))}`}
      </p>
      <div className="fold-actions">
        <button type="button" className="btn btn-ghost btn-sm" onClick={() => window.print()}>
          {say.print}
        </button>
        {getProKey() && (
          <button type="button" className="btn btn-ghost btn-sm" onClick={downloadJson}>
            {say.download}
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
        aria-label={t.result.back}
        onClick={() => (window.history.state?.idx > 0 ? navigate(-1) : navigate("/"))}
      >
        <Icon name="back" size={24} />
      </button>
      <span className="result-bar-title">{copied ? t.result.copied : t.result.title}</span>
      <LanguageButton />
      {report && report.saved !== false && (
        <button
          type="button"
          className="icon-btn"
          aria-label={t.result.share}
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
  const unseen = verdictId === "unreachable" && whyUnseen(report);
  const actions = <Actions report={report} unseen={unseen} />;

  return (
    <div className="result">
      <div className="result-col">
        <section className={`verdict-card ${verdict.tone}`}>
          <span className="verdict-icon">
            <Icon name={verdict.icon} size={26} />
          </span>
          <h1>{headline(report)}</h1>
          <p className="verdict-status">{status(report, verdictId, why)}</p>
          <p className="verdict-summary">{summary(report)}</p>
          <p className="verdict-note">
            {safe && `${t.result.onlyIfMeant(judgedSite(report))} `}
            {unseen && `${t.result.notCheckedNotSafe} `}
            {t.result.checked(timeAgo(report.created_at))}
          </p>
        </section>

        <Destination report={report} tone={verdict.tone} />
        <WhatToDo report={report} />
        {!safe && actions}
      </div>

      <div className="result-col">
        {all.length > 0 && (
          <section className="card">
            {safe && good.length > 0 && (
              <>
                <h2>{t.result.groups.good}</h2>
                <Findings items={good} />
              </>
            )}
            {why.length > 0 && (
              <>
                <h2>{whyHeading(verdictId)}</h2>
                <Findings items={topReasons(report)} />
              </>
            )}
            {unseen && good.length > 0 && (
              <>
                <h2>{t.result.whatWeSaw}</h2>
                <Findings items={good} />
              </>
            )}
            <details className="fold inner">
              <summary>
                {t.result.seeAll(all.length)} <Icon name="down" />
              </summary>
              {LEVELS.map((level) => {
                const items = all.filter((f) => f.level === level);
                return (
                  items.length > 0 && (
                    <div key={level}>
                      <h3>{t.result.groups[level]}</h3>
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
          {t.result.note}{" "}
          {verdictId === "phishing" && <Link to="/">{t.result.checkAnother}</Link>}
        </p>
      </div>
    </div>
  );
}
