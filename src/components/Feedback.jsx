import { useState } from "react";

import { sendFeedback } from "../api.js";

// For a clear verdict people say yes or no. Otherwise they tell us what it really was.
const QUESTIONS = {
  phishing: ["Was this result right?", ["Yes", "phishing"], ["No, it's wrong", "legitimate"]],
  safe: ["Was this result right?", ["Yes", "legitimate"], ["No, it's wrong", "phishing"]],
  other: ["Do you know what this link is?", ["It's a scam", "phishing"], ["It's safe", "legitimate"]],
};

export default function Feedback({ report }) {
  const verdict = report.verdict?.id;
  const [question, ...answers] = QUESTIONS[verdict] || QUESTIONS.other;
  const [label, setLabel] = useState("");
  const [comment, setComment] = useState("");
  const [step, setStep] = useState("ask"); // ask, tell, done
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function send(newLabel, text, next) {
    setBusy(true);
    setError("");
    try {
      await sendFeedback(report.id, newLabel, text);
      setLabel(newLabel);
      setStep(next);
    } catch (err) {
      setError(err.message);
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
              onClick={() => send(value, "", text === "Yes" ? "done" : "tell")}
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
            Thanks, noted. Want to tell us more? Please leave out personal details.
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
            Send
          </button>
        </form>
      )}
      <p className="card-text" role="status" style={{ margin: 0 }}>
        {step === "done" && "Thank you. This helps us get better."}
      </p>
      {error && (
        <div className="error-banner" role="alert">
          {error}
        </div>
      )}
    </section>
  );
}
