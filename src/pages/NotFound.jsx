import { Link } from "react-router-dom";

import { t } from "../lib/language.js";
import useTitle from "../lib/useTitle.js";

export default function NotFound() {
  useTitle(`${t.notFound.title} — PhishNet`);

  return (
    <section className="panel">
      <h1>{t.notFound.title}</h1>
      <p className="muted">{t.notFound.text}</p>
      <Link to="/" className="btn btn-primary">
        {t.notFound.back}
      </Link>
    </section>
  );
}
