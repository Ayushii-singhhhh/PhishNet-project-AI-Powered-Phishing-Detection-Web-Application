import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { clearHistory, getHistory } from "../api.js";
import useTitle from "../lib/useTitle.js";

function verdictBadge(verdictId) {
  if (verdictId === "safe") return { cls: "safe", label: "Looks safe" };
  if (verdictId === "phishing") return { cls: "bad", label: "Likely phishing" };
  if (verdictId === "unreachable") {
    return { cls: "unreachable", label: "Not reachable" };
  }
  return { cls: "warn", label: "Suspicious" };
}

export default function History() {
  useTitle("Scan history — PhishNet");

  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [clearing, setClearing] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getHistory()
      .then((res) => {
        if (!cancelled) {
          setItems(res.items || []);
          setLoading(false);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setError(err.message || "Could not load history.");
          setLoading(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleClear() {
    if (!window.confirm("Delete your saved scan history?")) {
      return;
    }
    setClearing(true);
    setError("");
    try {
      await clearHistory();
      setItems([]);
    } catch (err) {
      setError(err.message || "Could not clear history.");
    } finally {
      setClearing(false);
    }
  }

  return (
    <section className="panel">
      <div className="history-head">
        <div>
          <h1 style={{ marginBottom: "4px" }}>Recent scans</h1>
          <p className="muted" style={{ margin: 0 }}>
            Saved under your anonymous browser ID and deleted after 90 days.
            Query parameters are never stored.
          </p>
        </div>
        {items.length > 0 && (
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleClear}
            disabled={clearing}
          >
            {clearing ? "Deleting..." : "Delete my history"}
          </button>
        )}
      </div>

      {error && (
        <div className="error-banner" role="alert">
          {error}
        </div>
      )}

      {loading ? (
        <p className="muted">Loading history...</p>
      ) : error && items.length === 0 ? null : items.length === 0 ? (
        <div style={{ paddingBlock: "16px" }}>
          <p className="muted" style={{ marginBottom: "14px" }}>
            No scans recorded yet for this browser.
          </p>
          <Link to="/" className="btn btn-primary">
            Check your first link
          </Link>
        </div>
      ) : (
        <div className="history-list">
          {items.map((item) => {
            const badge = verdictBadge(item.verdict);
            const dateStr = item.created_at
              ? new Date(item.created_at).toLocaleDateString()
              : "";
            return (
              <Link
                key={item.id}
                to={`/r/${item.id}`}
                className="history-row"
              >
                <span className="history-url" title={item.url}>
                  {item.url}
                </span>
                <span className={`verdict-pill ${badge.cls}`} style={{ fontSize: "0.8rem", padding: "3px 10px" }}>
                  {badge.label}
                </span>
                <span className="mono" style={{ fontWeight: 600, fontSize: "0.88rem" }}>
                  {item.risk}/100
                </span>
                <span className="history-date">{dateStr}</span>
              </Link>
            );
          })}
        </div>
      )}
    </section>
  );
}
