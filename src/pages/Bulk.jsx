import { useState } from "react";
import { Link } from "react-router-dom";

import {
  bulkCsv,
  bulkScan,
  checkProKey,
  getProKey,
  setProKey,
} from "../api.js";
import useTitle from "../lib/useTitle.js";

function verdictTone(verdictId) {
  if (verdictId === "safe") return "safe";
  if (verdictId === "phishing") return "bad";
  if (verdictId === "unreachable") return "unreachable";
  return "warn";
}

function parseLines(text) {
  return (text || "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
}

export default function Bulk() {
  useTitle("Bulk link check — PhishNet");

  const [storedKey, setStoredKey] = useState(() => getProKey());
  const [keyInput, setKeyInput] = useState("");
  const [keyBusy, setKeyBusy] = useState(false);
  const [keyError, setKeyError] = useState("");

  const [urlsText, setUrlsText] = useState("");
  const [scanBusy, setScanBusy] = useState(false);
  const [csvBusy, setCsvBusy] = useState(false);
  const [scanError, setScanError] = useState("");
  const [results, setResults] = useState([]);

  const urls = parseLines(urlsText);

  async function handleUnlock(e) {
    e.preventDefault();
    const candidate = keyInput.trim();
    if (!candidate) {
      setKeyError("Please enter your Pro access key.");
      return;
    }
    setKeyBusy(true);
    setKeyError("");
    try {
      await checkProKey(candidate);
      setProKey(candidate);
      setStoredKey(candidate);
      setKeyInput("");
    } catch (err) {
      setKeyError(err.message || "Invalid Pro access key.");
    } finally {
      setKeyBusy(false);
    }
  }

  function handleRemoveKey() {
    setProKey("");
    setStoredKey("");
    setResults([]);
    setScanError("");
  }

  async function handleFileLoad(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const extracted = text
      .split(/\r?\n/)
      .map((line) => line.split(",")[0].trim().replace(/^["']|["']$/g, ""))
      .filter((cell, idx) => {
        if (!cell) return false;
        if (idx === 0 && cell.toLowerCase() === "url") return false;
        return true;
      });
    setUrlsText(extracted.join("\n"));
    e.target.value = "";
  }

  async function handleBulkScan() {
    if (urls.length === 0) {
      setScanError("Paste at least one link first.");
      return;
    }
    setScanBusy(true);
    setScanError("");
    try {
      const data = await bulkScan(urls, storedKey);
      setResults(data.results || []);
    } catch (err) {
      setScanError(err.message || "Bulk scan failed.");
    } finally {
      setScanBusy(false);
    }
  }

  async function handleCsvDownload() {
    if (urls.length === 0) {
      setScanError("Paste at least one link first.");
      return;
    }
    setCsvBusy(true);
    setScanError("");
    try {
      const blob = await bulkCsv(urls, storedKey);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "phishnet-bulk.csv";
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setScanError(err.message || "CSV download failed.");
    } finally {
      setCsvBusy(false);
    }
  }

  if (!storedKey) {
    return (
      <section className="panel" style={{ maxWidth: "540px" }}>
        <h1>Bulk link check</h1>
        <p className="muted">
          Bulk scanning and CSV/JSON exports require a Pro access key configured
          on the server.
        </p>

        <form onSubmit={handleUnlock} style={{ display: "grid", gap: "12px" }}>
          <label htmlFor="pro-key-input" style={{ fontWeight: 600 }}>
            Pro access key
          </label>
          <input
            id="pro-key-input"
            type="password"
            className="url-input"
            value={keyInput}
            onChange={(e) => {
              setKeyInput(e.target.value);
              if (keyError) setKeyError("");
            }}
            placeholder="Enter Pro access key"
            disabled={keyBusy}
          />
          <div>
            <button type="submit" className="btn btn-primary" disabled={keyBusy}>
              {keyBusy ? "Checking key..." : "Unlock bulk check"}
            </button>
          </div>
        </form>

        {keyError && (
          <div className="error-banner" role="alert">
            {keyError}
          </div>
        )}
      </section>
    );
  }

  return (
    <>
      <section className="panel">
        <div className="history-head">
          <div>
            <h1 style={{ marginBottom: "4px" }}>Bulk link check</h1>
            <p className="muted" style={{ margin: 0 }}>
              Paste multiple links or load a CSV/text file to scan them in one
              batch.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm"
            onClick={handleRemoveKey}
          >
            Remove key
          </button>
        </div>

        <label htmlFor="bulk-urls" className="sr">
          Links to check, one per line
        </label>
        <textarea
          id="bulk-urls"
          className="bulk-textarea"
          placeholder="One link per line"
          value={urlsText}
          onChange={(e) => {
            setUrlsText(e.target.value);
            if (scanError) setScanError("");
          }}
          disabled={scanBusy || csvBusy}
        />

        <div className="report-actions" style={{ marginTop: "14px" }}>
          <button
            type="button"
            className="btn btn-primary"
            onClick={handleBulkScan}
            disabled={scanBusy || csvBusy || urls.length === 0}
          >
            {scanBusy
              ? "Checking..."
              : `Check ${urls.length} ${urls.length === 1 ? "link" : "links"}`}
          </button>

          <label className="btn btn-ghost" style={{ cursor: "pointer" }}>
            Load a CSV or text file
            <input
              type="file"
              accept=".csv,.txt"
              onChange={handleFileLoad}
              style={{ display: "none" }}
            />
          </label>

          <button
            type="button"
            className="btn btn-ghost"
            onClick={handleCsvDownload}
            disabled={scanBusy || csvBusy || urls.length === 0}
          >
            {csvBusy ? "Preparing CSV..." : "Download CSV report"}
          </button>
        </div>

        {scanError && (
          <div className="error-banner" role="alert">
            {scanError}
          </div>
        )}
      </section>

      {results.length > 0 && (
        <section className="panel">
          <h2>Results ({results.length})</h2>
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Link</th>
                  <th>Verdict</th>
                  <th>Risk</th>
                  <th>Report</th>
                </tr>
              </thead>
              <tbody>
                {results.map((row, idx) => {
                  if (row.error) {
                    return (
                      <tr key={`err-${idx}`}>
                        <td className="mono">{row.url}</td>
                        <td colSpan={3} style={{ color: "var(--bad)" }}>
                          {row.error}
                        </td>
                      </tr>
                    );
                  }
                  const verdict = row.verdict || {};
                  const tone = verdictTone(verdict.id);
                  return (
                    <tr key={row.id || idx}>
                      <td className="mono">{row.url}</td>
                      <td>
                        <span
                          className={`verdict-pill ${tone}`}
                          style={{ fontSize: "0.8rem", padding: "3px 10px" }}
                        >
                          {verdict.label}
                        </span>
                      </td>
                      <td className="mono">{row.risk}/100</td>
                      <td>
                        <Link to={`/r/${row.id}`}>Open</Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
