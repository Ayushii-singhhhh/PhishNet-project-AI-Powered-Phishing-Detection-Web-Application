import { useEffect, useState } from "react";

import { getModelInfo } from "../api.js";
import { Rich } from "../components/Prose.jsx";
import { t } from "../lib/language.js";
import useTitle from "../lib/useTitle.js";

function pct(val) {
  if (val == null) return "—";
  return `${(val * 100).toFixed(1)}%`;
}

export default function About() {
  useTitle(`${t.about.title} — PhishNet`);

  const [metrics, setMetrics] = useState(null);

  useEffect(() => {
    let cancelled = false;
    getModelInfo()
      .then((data) => {
        if (!cancelled) setMetrics(data);
      })
      .catch(() => {
        if (!cancelled) setMetrics(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const modelEntries = metrics?.models ? Object.entries(metrics.models) : [];

  return (
    <>
      <section className="panel">
        <h1>{t.about.heading}</h1>
        <p className="muted">{t.about.lead}</p>

        <ol className="steps">
          {t.about.steps.map(([title, text], i) => (
            <li key={title} className="step-item">
              <span className="step-num">{i + 1}</span>
              <div className="step-body">
                <h3>{title}</h3>
                <p>{text}</p>
              </div>
            </li>
          ))}
        </ol>
      </section>

      <section className="panel">
        <h2>{t.about.accuracy}</h2>
        {modelEntries.length > 0 ? (
          <>
            <p className="muted">
              <Rich text={t.about.measured(metrics.samples_test, metrics.samples_total)} />
            </p>
            <div className="table-wrap" style={{ marginBottom: "14px" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    {t.about.columns.map((name) => (
                      <th key={name}>{name}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {modelEntries.map(([name, m]) => (
                    <tr key={name}>
                      <td style={{ fontWeight: 600 }}>{t.about.models[name] || name}</td>
                      <td className="mono">{pct(m.accuracy)}</td>
                      <td className="mono">{pct(m.precision)}</td>
                      <td className="mono">{pct(m.recall)}</td>
                      <td className="mono">{pct(m.f1)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <p className="muted">{t.about.noMetrics}</p>
        )}

        <p className="muted" style={{ marginBottom: 0 }}>
          {t.about.caution}
        </p>
      </section>

      <section className="panel">
        <h2>{t.about.faq}</h2>
        <div className="faq-list">
          {t.about.questions.map(([question, answer]) => (
            <details key={question} className="faq-item">
              <summary>{question}</summary>
              <p>
                <Rich text={answer} />
              </p>
            </details>
          ))}
        </div>
      </section>
    </>
  );
}
