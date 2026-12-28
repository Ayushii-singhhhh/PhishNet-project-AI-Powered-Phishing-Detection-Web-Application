import { useEffect, useState } from "react";

import { getContact } from "../api.js";
import ErrorBanner from "../components/ErrorBanner.jsx";
import Prose from "../components/Prose.jsx";
import { t } from "../lib/language.js";
import useTitle from "../lib/useTitle.js";

export default function Contact() {
  useTitle(`${t.menu.contact} — PhishNet`);

  const [email, setEmail] = useState(null); // null until loaded, "" if none is set up
  const [error, setError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    getContact()
      .then((res) => !cancelled && setEmail(res.email))
      .catch((err) => !cancelled && setError(err));
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <article className="panel prose">
      <h1>{t.contact.heading}</h1>
      <Prose blocks={t.contact.urgent} />
      {email && (
        <p>
          <a className="btn btn-brand" href={`mailto:${email}`}>
            {email}
          </a>
        </p>
      )}
      {email === "" && <p>{t.contact.noEmail}</p>}
      {email === null && !error && <p className="muted">{t.contact.loading}</p>}
      <ErrorBanner error={error} />
      <Prose blocks={t.contact.body} />
    </article>
  );
}
