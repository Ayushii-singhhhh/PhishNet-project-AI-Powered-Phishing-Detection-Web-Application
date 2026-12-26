import Prose from "../components/Prose.jsx";
import { t } from "../lib/language.js";
import useTitle from "../lib/useTitle.js";

export default function Privacy() {
  useTitle(`${t.menu.privacy} — PhishNet`);

  return (
    <article className="panel prose">
      <h1>{t.menu.privacy}</h1>
      <p className="muted">{t.privacy.updated}</p>
      <Prose blocks={t.privacy.body} />
    </article>
  );
}
