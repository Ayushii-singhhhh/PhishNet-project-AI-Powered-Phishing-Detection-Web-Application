import { useRef, useState } from "react";
import { useNavigate } from "react-router-dom";

import { t } from "../lib/language.js";
import { readPasted } from "../lib/links.js";
import Anatomy from "./Anatomy.jsx";
import ErrorBanner from "./ErrorBanner.jsx";
import Icon from "./Icon.jsx";

const EXAMPLES = {
  real: "https://www.paypal.com/signin",
  lookalike: "https://paypal.com.account-verify.top/login",
  bank: "http://sbi-kyc-update.xyz/netbanking",
};

export default function ScanBox({ initial = "", problem = null }) {
  const [text, setText] = useState(initial);
  const [fromMessage, setFromMessage] = useState(false); // the text is a link taken out of one
  const [error, setError] = useState(problem);
  const navigate = useNavigate();
  const inputRef = useRef(null);
  const checkRef = useRef(null);
  const { link, choices, isMessage } = readPasted(text);

  function change(value) {
    setText(value);
    setFromMessage(false);
    setError(null);
  }

  // Keeps only the link of a pasted message, if it is clear which one is meant.
  function take(pasted) {
    const found = readPasted(pasted);
    if (!found.link && found.choices.length === 0) {
      change("");
      setError({ code: pasted.trim() ? "no_link" : "nothing_to_paste" });
      return false;
    }
    change(found.link || pasted.trim().replace(/\s+/g, " "));
    setFromMessage(found.isMessage);
    return true;
  }

  async function handlePasteButton() {
    try {
      if (take(await navigator.clipboard.readText())) checkRef.current?.focus();
    } catch {
      setError({ code: "paste_blocked" });
      inputRef.current?.focus();
    }
  }

  function handlePaste(e) {
    const pasted = e.clipboardData.getData("text");
    if (!/\s/.test(pasted.trim())) return; // an ordinary link goes in at the cursor, as usual
    e.preventDefault();
    take(pasted);
  }

  function handleClear() {
    change("");
    inputRef.current?.focus();
  }

  function check(address) {
    navigate("/check", { state: { url: address } });
  }

  function handleSubmit(e) {
    e.preventDefault();
    if (link) check(link);
    else if (choices.length > 0) setError({ code: "choose_link" });
    else setError({ code: text.trim() ? "no_link" : "empty" });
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
            value={text}
            onPaste={handlePaste}
            onChange={(e) => change(e.target.value)}
          />
          {text ? (
            <button
              type="button"
              className="clear-btn"
              aria-label={t.box.clear}
              title={t.box.clear}
              onClick={handleClear}
            >
              <Icon name="clear" size={18} />
            </button>
          ) : (
            navigator.clipboard?.readText && (
              <button type="button" className="paste-btn" onClick={handlePasteButton}>
                <Icon name="paste" size={18} /> {t.box.paste}
              </button>
            )
          )}
        </div>
        <button ref={checkRef} type="submit" className="btn btn-primary">
          {t.box.check}
        </button>
      </form>

      {link && <Anatomy value={link} />}

      <ErrorBanner error={error} />

      {choices.length > 0 && (
        <div className="link-choices" role="group" aria-labelledby="which-link">
          <p id="which-link">{t.box.whichLink}</p>
          {choices.map((address) => (
            <button key={address} type="button" className="link-choice" onClick={() => check(address)}>
              <Icon name="link" size={18} />
              <span className="mono">{address}</span>
            </button>
          ))}
        </div>
      )}

      {(fromMessage || (isMessage && link) || choices.length > 0) && (
        <p className="box-note" role="status">
          {t.box.onlyLink}
        </p>
      )}

      {!text.trim() && (
        <div className="chips">
          <span className="chips-label">{t.box.tryExample}</span>
          {Object.entries(EXAMPLES).map(([name, address]) => (
            <button key={name} type="button" className="chip" onClick={() => check(address)}>
              {t.box.examples[name]}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
