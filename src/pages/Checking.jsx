import { useEffect, useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { scanUrl } from "../api.js";
import Icon from "../components/Icon.jsx";
import Radar from "../components/Radar.jsx";
import { VERDICTS } from "../components/ReportView.jsx";
import StatusIcon from "../components/StatusIcon.jsx";
import { t } from "../lib/language.js";
import { age } from "../lib/plain.js";
import useTitle from "../lib/useTitle.js";

const STEPS = ["address", "lists", "age", "certificate", "page"];
const SHOW_FOUND_MS = 900; // long enough to read the verdict
const SLOW_START_MS = 4000;

function Step({ name, result, started }) {
  let value = started ? t.checking.now : t.checking.next;
  let icon = (
    <svg className={started ? "step-ring spinning" : "step-ring"} viewBox="0 0 24 24">
      <circle cx="12" cy="12" r="10.75" />
      {started && <circle className="arc" cx="12" cy="12" r="10.75" pathLength="4" />}
    </svg>
  );
  if (result) {
    const { status, days } = result;
    value =
      days === undefined
        ? t.checking.outcomes[name]?.[status] || t.checking.done
        : t.checking.old(age(days));
    icon = <StatusIcon tone={status === "done" ? "good" : status} />;
  }
  return (
    <li className={`check-step ${result ? result.status : started ? "now" : "next"}`}>
      {icon}
      <span>{t.checking.steps[name]}</span>
      <span className="check-value">{value}</span>
    </li>
  );
}

export default function Checking() {
  useTitle(`${t.checking.title} — PhishNet`);
  const navigate = useNavigate();
  const url = useLocation().state?.url;
  const [results, setResults] = useState({});
  const [slow, setSlow] = useState(false);
  const [verdict, setVerdict] = useState(null); // null until the check is finished

  useEffect(() => {
    if (!url) return undefined;
    const controller = new AbortController();
    const { signal } = controller;
    const timers = [setTimeout(() => setSlow(true), SLOW_START_MS)];
    setResults({});
    setVerdict(null);

    scanUrl(url, {
      signal,
      onStep: (result) => {
        if (!signal.aborted) setResults((all) => ({ ...all, [result.step]: result }));
      },
    })
      .then((report) => {
        if (signal.aborted) return;
        setVerdict(VERDICTS[report.verdict?.id] ? report.verdict.id : "unreachable");
        const open = () => navigate(`/r/${report.id}`, { replace: true, state: { report } });
        timers.push(setTimeout(open, SHOW_FOUND_MS));
      })
      .catch((err) => {
        if (!signal.aborted) navigate("/", { replace: true, state: { url, error: { code: err.code } } });
      });

    return () => {
      controller.abort();
      timers.forEach(clearTimeout);
    };
  }, [url, navigate]);

  if (!url) return <Navigate to="/" replace />;

  const cancel = () => navigate("/", { replace: true, state: { url } });
  const finished = Object.keys(results).length;
  let { note } = t.checking;
  if (slow && finished === 0) note = t.checking.slow;
  if (verdict) note = t.checking.opening;

  return (
    <>
      <div className="result-bar">
        <button type="button" className="icon-btn" aria-label={t.checking.stop} onClick={cancel}>
          <Icon name="back" size={24} />
        </button>
        <span className="result-bar-title">{t.checking.bar}</span>
      </div>

      <section className="checking">
        <Radar tone={verdict ? VERDICTS[verdict].tone : "looking"} />
        <div>
          <p className="checked-link">
            <Icon name="link" size={18} />
            <span className="mono">{url}</span>
          </p>
          <h1>{verdict ? t.verdicts[verdict].headline : t.checking.heading}</h1>
          <p className="checking-note" role="status">
            {note}
          </p>
          <ol className="check-steps">
            {STEPS.map((name, i) => (
              <Step
                key={name}
                name={name}
                result={results[name]}
                started={i === 0 || finished > 0}
              />
            ))}
          </ol>
          <button type="button" className="btn btn-plain" onClick={cancel}>
            {t.checking.cancel}
          </button>
        </div>
      </section>
    </>
  );
}
