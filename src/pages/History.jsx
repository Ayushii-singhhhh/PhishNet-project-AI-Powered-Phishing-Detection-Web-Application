import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { clearHistory, deleteCheck, getHistory } from "../api.js";
import Icon from "../components/Icon.jsx";
import StatusIcon from "../components/StatusIcon.jsx";
import { timeAgo } from "../lib/plain.js";
import useTitle from "../lib/useTitle.js";

const VERDICTS = {
  phishing: ["bad", "Likely phishing"],
  suspicious: ["warn", "Suspicious"],
  safe: ["good", "Looks safe"],
  unreachable: ["unknown", "Couldn't check"],
};

function daysAgo(date) {
  const midnight = (d) => new Date(d).setHours(0, 0, 0, 0);
  return Math.round((midnight(new Date()) - midnight(date)) / 86_400_000);
}

function dayName(date) {
  const days = daysAgo(date);
  if (days < 1) return "Today";
  if (days === 1) return "Yesterday";
  return date.toLocaleDateString("en-IN", { weekday: "long", day: "numeric", month: "long" });
}

function when(date) {
  return daysAgo(date) < 1
    ? timeAgo(date)
    : date.toLocaleTimeString("en-IN", { hour: "numeric", minute: "2-digit" });
}

// The server sends the newest first, so checks from one day are next to each other.
function byDay(items) {
  const days = [];
  for (const item of items) {
    const name = dayName(new Date(item.created_at));
    if (days.at(-1)?.name !== name) days.push({ name, items: [] });
    days.at(-1).items.push(item);
  }
  return days;
}

function Row({ item, onDelete }) {
  const [tone, label] = VERDICTS[item.verdict] || VERDICTS.unreachable;
  return (
    <li className="history-row">
      <Link to={`/r/${item.id}`} className="history-link">
        <StatusIcon tone={tone} />
        <span className="history-text">
          <span className="history-site mono">{item.domain}</span>
          <span className={`history-verdict ${tone}`}>
            {label} · {when(new Date(item.created_at))}
          </span>
        </span>
        <span className="history-url mono wide-only">{item.url}</span>
      </Link>
      <button
        type="button"
        className="icon-btn"
        aria-label={`Delete the check of ${item.domain}`}
        onClick={() => onDelete(item)}
      >
        <Icon name="trash" />
      </button>
    </li>
  );
}

export default function History() {
  useTitle("History — PhishNet");

  const [items, setItems] = useState(null); // null until loaded
  const [search, setSearch] = useState("");
  const [error, setError] = useState("");
  const [said, setSaid] = useState("");

  useEffect(() => {
    let cancelled = false;
    getHistory()
      .then((res) => !cancelled && setItems(res.items))
      .catch((err) => !cancelled && setError(err.message));
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleClear() {
    if (!window.confirm("Delete all your checks? Links to their results will stop working.")) return;
    setError("");
    try {
      await clearHistory();
      setItems([]);
      setSaid("All checks deleted.");
    } catch (err) {
      setError(err.message);
    }
  }

  async function handleDelete(item) {
    if (!window.confirm(`Delete the check of ${item.domain}? The link to its result will stop working.`)) {
      return;
    }
    setError("");
    try {
      await deleteCheck(item.id);
    } catch (err) {
      // 404: it was already deleted, for example in another tab.
      if (err.status !== 404) {
        setError(err.message);
        return;
      }
    }
    setItems((all) => all.filter((i) => i.id !== item.id));
    setSaid(`Deleted the check of ${item.domain}.`);
  }

  const wanted = search.trim().toLowerCase();
  const shown = (items || []).filter((i) => `${i.domain} ${i.url}`.toLowerCase().includes(wanted));

  return (
    <section className="history">
      <div className="history-head">
        <h1>History</h1>
        {items?.length > 0 && (
          <button type="button" className="text-btn" onClick={handleClear}>
            Clear all
          </button>
        )}
      </div>
      <p className="sr" role="status">
        {said}
      </p>

      {error && (
        <div className="error-banner" role="alert">
          {error}
        </div>
      )}
      {!items && !error && <p className="muted">Loading your checks…</p>}

      {items?.length === 0 && (
        <div className="card">
          <h2>No checks yet</h2>
          <p className="card-text">Links you check in this browser appear here.</p>
          <Link to="/" className="btn btn-brand">
            Check a link
          </Link>
        </div>
      )}

      {items?.length > 0 && (
        <>
          <label htmlFor="history-search">Search your checks</label>
          <div className="search-field">
            <Icon name="search" />
            <input
              id="history-search"
              type="search"
              placeholder="Website name"
              autoCapitalize="none"
              autoComplete="off"
              spellCheck={false}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          {shown.length === 0 && <p className="muted">No check matches “{search.trim()}”.</p>}
          {byDay(shown).map((day) => (
            <div key={day.name}>
              <h2>{day.name}</h2>
              <ul className="history-list">
                {day.items.map((item) => (
                  <Row key={item.id} item={item} onDelete={handleDelete} />
                ))}
              </ul>
            </div>
          ))}
        </>
      )}

      <p className="result-note">
        Kept for 90 days under a random ID in this browser, not your name.{" "}
        <Link to="/privacy">Privacy policy</Link>
      </p>
    </section>
  );
}
