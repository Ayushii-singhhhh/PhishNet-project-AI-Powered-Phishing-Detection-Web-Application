import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { clearHistory, deleteCheck, getHistory } from "../api.js";
import ErrorBanner from "../components/ErrorBanner.jsx";
import Icon from "../components/Icon.jsx";
import { Rich } from "../components/Prose.jsx";
import { VERDICTS } from "../components/ReportView.jsx";
import StatusIcon from "../components/StatusIcon.jsx";
import { t } from "../lib/language.js";
import { timeAgo } from "../lib/plain.js";
import useTitle from "../lib/useTitle.js";

function daysAgo(date) {
  const midnight = (d) => new Date(d).setHours(0, 0, 0, 0);
  return Math.round((midnight(new Date()) - midnight(date)) / 86_400_000);
}

function dayName(date) {
  const days = daysAgo(date);
  if (days < 1) return t.history.today;
  if (days === 1) return t.history.yesterday;
  return date.toLocaleDateString(t.locale, { weekday: "long", day: "numeric", month: "long" });
}

function when(date) {
  return daysAgo(date) < 1
    ? timeAgo(date)
    : date.toLocaleTimeString(t.locale, { hour: "numeric", minute: "2-digit" });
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
  const verdict = VERDICTS[item.verdict] ? item.verdict : "unreachable";
  const tone = VERDICTS[verdict].icon;
  return (
    <li className="history-row">
      <Link to={`/r/${item.id}`} className="history-link">
        <StatusIcon tone={tone} />
        <span className="history-text">
          <span className="history-site mono">{item.domain}</span>
          <span className={`history-verdict ${tone}`}>
            {t.verdicts[verdict].label} · {when(new Date(item.created_at))}
          </span>
        </span>
        <span className="history-url mono wide-only">{item.url}</span>
      </Link>
      <button
        type="button"
        className="icon-btn"
        aria-label={t.history.remove(item.domain)}
        onClick={() => onDelete(item)}
      >
        <Icon name="trash" />
      </button>
    </li>
  );
}

export default function History() {
  useTitle(`${t.menu.history} — PhishNet`);

  const [items, setItems] = useState(null); // null until loaded
  const [search, setSearch] = useState("");
  const [error, setError] = useState(null);
  const [said, setSaid] = useState("");

  useEffect(() => {
    let cancelled = false;
    getHistory()
      .then((res) => !cancelled && setItems(res.items))
      .catch((err) => !cancelled && setError(err));
    return () => {
      cancelled = true;
    };
  }, []);

  async function handleClear() {
    if (!window.confirm(t.history.askClear)) return;
    setError(null);
    try {
      await clearHistory();
      setItems([]);
      setSaid(t.history.cleared);
    } catch (err) {
      setError(err);
    }
  }

  async function handleDelete(item) {
    if (!window.confirm(t.history.askRemove(item.domain))) return;
    setError(null);
    try {
      await deleteCheck(item.id);
    } catch (err) {
      // It may already be deleted, for example in another tab.
      if (err.code !== "not_found") {
        setError(err);
        return;
      }
    }
    setItems((all) => all.filter((i) => i.id !== item.id));
    setSaid(t.history.removed(item.domain));
  }

  const wanted = search.trim().toLowerCase();
  const shown = (items || []).filter((i) => `${i.domain} ${i.url}`.toLowerCase().includes(wanted));

  return (
    <section className="history">
      <div className="history-head">
        <h1>{t.menu.history}</h1>
        {items?.length > 0 && (
          <button type="button" className="text-btn" onClick={handleClear}>
            {t.history.clearAll}
          </button>
        )}
      </div>
      <p className="sr" role="status">
        {said}
      </p>

      <ErrorBanner error={error} />
      {!items && !error && <p className="muted">{t.history.loading}</p>}

      {items?.length === 0 && (
        <div className="card">
          <h2>{t.history.none}</h2>
          <p className="card-text">{t.history.noneText}</p>
          <Link to="/" className="btn btn-brand">
            {t.menu.check}
          </Link>
        </div>
      )}

      {items?.length > 0 && (
        <>
          <label htmlFor="history-search">{t.history.search}</label>
          <div className="search-field">
            <Icon name="search" />
            <input
              id="history-search"
              type="search"
              placeholder={t.history.searchHint}
              autoCapitalize="none"
              autoComplete="off"
              spellCheck={false}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          {shown.length === 0 && <p className="muted">{t.history.noMatch(search.trim())}</p>}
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
        <Rich text={t.history.kept} />
      </p>
    </section>
  );
}
