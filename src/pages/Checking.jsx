import { useEffect, useState } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";

import { scanUrl } from "../api.js";
import Icon from "../components/Icon.jsx";
import StatusIcon from "../components/StatusIcon.jsx";
import { age } from "../lib/plain.js";
import useTitle from "../lib/useTitle.js";

const STEPS = [
  ["address", "Reading the address"],
  ["lists", "Checking scam lists"],
  ["age", "Website age"],
  ["certificate", "Security certificate"],
  ["page", "Looking at the page"],
];

const OUTCOMES = {
  lists: { bad: "On a scam list", warn: "Site was reported" },
  age: { unknown: "Not known" },
  certificate: { warn: "Not valid", unknown: "None found" },
  page: { unknown: "No answer" },
};

const SHOW_FINISHED_MS = 500; // long enough to see the last tick
const SLOW_START_MS = 4000;

function Step({ name, label, result, started }) {
  let value = started ? "Checking" : "Next";
  let icon = <span className={started ? "step-ring spinning" : "step-ring"} />;
  if (result) {
    const { status, days } = result;
    value = days === undefined ? OUTCOMES[name]?.[status] || "Done" : `${age(days)} old`;
    icon = <StatusIcon tone={status === "done" ? "good" : status} />;
  }
  return (
    <li className={`check-step ${result ? result.status : started ? "now" : "next"}`}>
      {icon}
      <span>{label}</span>
      <span className="check-value">{value}</span>
    </li>
  );
}

export default function Checking() {
  useTitle("Checking a link — PhishNet");
  const navigate = useNavigate();
  const url = useLocation().state?.url;
  const [results, setResults] = useState({});
  const [slow, setSlow] = useState(false);

  useEffect(() => {
    if (!url) return undefined;
    const controller = new AbortController();
    const { signal } = controller;
    const timers = [setTimeout(() => setSlow(true), SLOW_START_MS)];
    setResults({});

    scanUrl(url, {
      signal,
      onStep: (result) => {
        if (!signal.aborted) setResults((all) => ({ ...all, [result.step]: result }));
      },
    })
      .then((report) => {
        if (signal.aborted) return;
        const open = () => navigate(`/r/${report.id}`, { replace: true, state: { report } });
        timers.push(setTimeout(open, SHOW_FINISHED_MS));
      })
      .catch((err) => {
        if (!signal.aborted) navigate("/", { replace: true, state: { url, error: err.message } });
      });

    return () => {
      controller.abort();
      timers.forEach(clearTimeout);
    };
  }, [url, navigate]);

  if (!url) return <Navigate to="/" replace />;

  const cancel = () => navigate("/", { replace: true, state: { url } });
  const finished = Object.keys(results).length;

  return (
    <>
      <div className="result-bar">
        <button type="button" className="icon-btn" aria-label="Stop and go back" onClick={cancel}>
          <Icon name="back" size={24} />
        </button>
        <span className="result-bar-title">Checking</span>
      </div>

      <section className="checking">
        <p className="checked-link">
          <Icon name="link" size={18} />
          <span className="mono">{url}</span>
        </p>
        <h1>Checking this link…</h1>
        <p className="checking-note" role="status">
          {slow && finished === 0
            ? "Our server is waking up. This can take a minute if nobody has used it for a while."
            : "Usually a few seconds. The link never opens on your device."}
        </p>
        <progress max={STEPS.length} value={finished} aria-label="Checks finished" />
        <ol className="check-steps">
          {STEPS.map(([name, label], i) => (
            <Step
              key={name}
              name={name}
              label={label}
              result={results[name]}
              started={i === 0 || finished > 0}
            />
          ))}
        </ol>
        <button type="button" className="btn btn-plain" onClick={cancel}>
          Cancel
        </button>
      </section>
    </>
  );
}
