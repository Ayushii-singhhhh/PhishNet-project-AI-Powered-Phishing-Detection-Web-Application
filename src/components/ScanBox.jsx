import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { scanUrl } from "../api.js";
import Anatomy from "./Anatomy.jsx";
import Icon from "./Icon.jsx";

const EXAMPLES = [
  { label: "A real address", url: "https://www.paypal.com/signin" },
  {
    label: "A look-alike",
    url: "https://paypal.com.account-verify.top/login",
  },
  {
    label: "A bank scam style",
    url: "http://sbi-kyc-update.xyz/netbanking",
  },
];

// People often copy a whole SMS, not just the link in it.
function findLink(text) {
  const link = text.match(/https?:\/\/\S+/i);
  return link ? link[0].replace(/[.,;!?)"']+$/, "") : text.trim();
}

export default function ScanBox({ initial = "" }) {
  const [url, setUrl] = useState(initial);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const navigate = useNavigate();
  const inputRef = useRef(null);

  async function runScan(target) {
    const trimmed = (target || "").trim();
    if (!trimmed) {
      setError("Please paste a website address to check.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const report = await scanUrl(trimmed);
      navigate(`/r/${report.id}`, { state: { report } });
    } catch (err) {
      setError(err.message || "Could not scan that link.");
    } finally {
      setBusy(false);
    }
  }

  async function handlePaste() {
    setError("");
    try {
      const link = findLink(await navigator.clipboard.readText());
      setUrl(link);
      if (!link) setError("There is nothing to paste. Copy the link first.");
    } catch {
      setError("Your browser blocked pasting. Press and hold in the box, then tap Paste.");
      inputRef.current?.focus();
    }
  }

  function handleSubmit(e) {
    e.preventDefault();
    runScan(url);
  }

  function handleChipClick(exampleUrl) {
    setUrl(exampleUrl);
    runScan(exampleUrl);
  }

  return (
    <div className="scan-box">
      <form className="scan-form" onSubmit={handleSubmit} noValidate>
        <label htmlFor="scan-url-input" className="sr">
          Website address to check
        </label>
        <div className="url-field">
          <input
            ref={inputRef}
            id="scan-url-input"
            className="url-input"
            type="text"
            inputMode="url"
            autoCapitalize="none"
            spellCheck={false}
            autoComplete="off"
            placeholder="Paste a link, for example https://example.com/login"
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (error) setError("");
            }}
            disabled={busy}
          />
          {!url && navigator.clipboard?.readText && (
            <button type="button" className="paste-btn" onClick={handlePaste}>
              <Icon name="paste" size={18} /> Paste
            </button>
          )}
        </div>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Checking..." : "Check link"}
        </button>
      </form>

      {url.trim() && <Anatomy value={url} />}

      {busy && (
        <p className="muted" style={{ marginTop: "12px", marginBottom: 0 }}>
          Reading the address, the domain&apos;s age, the certificate and the
          page. This takes up to 10 seconds.
        </p>
      )}

      {error && (
        <div className="error-banner" role="alert">
          {error}
        </div>
      )}

      {!url.trim() && !busy && (
        <div className="chips">
          <span className="chips-label">Try an example:</span>
          {EXAMPLES.map((ex) => (
            <button
              key={ex.url}
              type="button"
              className="chip"
              onClick={() => handleChipClick(ex.url)}
            >
              {ex.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
