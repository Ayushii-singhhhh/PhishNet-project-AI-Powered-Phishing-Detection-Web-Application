import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { t } from "../lib/language.js";
import Anatomy from "./Anatomy.jsx";
import ErrorBanner from "./ErrorBanner.jsx";
import Icon from "./Icon.jsx";

const EXAMPLES = {
  real: "https://www.paypal.com/signin",
  lookalike: "https://paypal.com.account-verify.top/login",
  bank: "http://sbi-kyc-update.xyz/netbanking",
};

// People often copy a whole SMS, not just the link in it.
function findLink(text) {
  const link = text.match(/https?:\/\/\S+/i);
  return link ? link[0].replace(/[.,;!?)"']+$/, "") : text.trim();
}

export default function ScanBox({ initial = "", problem = null }) {
  const [url, setUrl] = useState(initial);
  const [error, setError] = useState(problem);
  const navigate = useNavigate();
  const inputRef = useRef(null);

  function check(link) {
    const trimmed = link.trim();
    if (!trimmed) {
      setError({ code: "empty" });
      return;
    }
    navigate("/check", { state: { url: trimmed } });
  }

  async function handlePaste() {
    setError(null);
    try {
      const link = findLink(await navigator.clipboard.readText());
      setUrl(link);
      if (!link) setError({ code: "nothing_to_paste" });
    } catch {
      setError({ code: "paste_blocked" });
      inputRef.current?.focus();
    }
  }

  function handleSubmit(e) {
    e.preventDefault();
    check(url);
  }

  return (
    <div className="scan-box">
      <form className="scan-form" onSubmit={handleSubmit} noValidate>
        <label htmlFor="scan-url-input" className="sr">
          {t.box.label}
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
            placeholder={t.box.placeholder}
            value={url}
            onChange={(e) => {
              setUrl(e.target.value);
              if (error) setError(null);
            }}
          />
          {!url && navigator.clipboard?.readText && (
            <button type="button" className="paste-btn" onClick={handlePaste}>
              <Icon name="paste" size={18} /> {t.box.paste}
            </button>
          )}
        </div>
        <button type="submit" className="btn btn-primary">
          {t.box.check}
        </button>
      </form>

      {url.trim() && <Anatomy value={url} />}

      <ErrorBanner error={error} />

      {!url.trim() && (
        <div className="chips">
          <span className="chips-label">{t.box.tryExample}</span>
          {Object.entries(EXAMPLES).map(([name, link]) => (
            <button key={name} type="button" className="chip" onClick={() => check(link)}>
              {t.box.examples[name]}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
