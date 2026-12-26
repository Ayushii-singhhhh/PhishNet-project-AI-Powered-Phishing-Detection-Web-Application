import { useState } from "react";

import { sendFeedback } from "../api.js";
import { t } from "../lib/language.js";
import ErrorBanner from "./ErrorBanner.jsx";

// For a clear verdict people say yes or no. Otherwise they tell us what it really was.
function ask(verdict) {
  const { wasItRight, yes, no, whatIsIt, scam, safe } = t.feedback;
  if (verdict === "phishing") return [wasItRight, [yes, "phishing"], [no, "legitimate"]];
  if (verdict === "safe") return [wasItRight, [yes, "legitimate"], [no, "phishing"]];
  return [whatIsIt, [scam, "phishing"], [safe, "legitimate"]];
}

export default function Feedback({ report }) {
  const [question, ...answers] = ask(report.verdict?.id);
  const [label, setLabel] = useState("");
  const [comment, setComment] = useState("");
  const [step, setStep] = useState("ask"); // ask, tell, done
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  async function send(newLabel, text, next) {
    setBusy(true);
    setError(null);
    try {
      await sendFeedback(report.id, newLabel, text);
      setLabel(newLabel);
      setStep(next);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card feedback">
      <h2>{question}</h2>
      {step === "ask" && (
        <div className="pair">
          {answers.map(([text, value]) => (
            <button
              key={value}
              type="button"
              className="btn btn-plain"
              disabled={busy}
              onClick={() => send(value, "", text === t.feedback.yes ? "done" : "tell")}
            >
              {text}
            </button>
          ))}
        </div>
      )}
      {step === "tell" && (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            send(label, comment, "done");
          }}
        >
          <label htmlFor="feedback-comment" className="card-text">
            {t.feedback.tellMore}
          </label>
          <textarea
            id="feedback-comment"
            className="comment"
            rows={3}
            maxLength={1000}
            value={comment}
            onChange={(e) => setComment(e.target.value)}
          />
          <button type="submit" className="btn btn-plain" disabled={busy || !comment.trim()}>
            {t.feedback.send}
          </button>
        </form>
      )}
      <p className="card-text" role="status" style={{ margin: 0 }}>
        {step === "done" && t.feedback.thanks}
      </p>
      <ErrorBanner error={error} />
    </section>
  );
}
