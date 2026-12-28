import { useLocation } from "react-router-dom";

import { Rich } from "../components/Prose.jsx";
import ScanBox from "../components/ScanBox.jsx";
import { t } from "../lib/language.js";
import useTitle from "../lib/useTitle.js";

export default function Home() {
  useTitle(t.home.title);
  const { state } = useLocation();

  return (
    <>
      {/* Coming back from a check, people want the box at once. */}
      <section className={state?.url ? "hero still" : "hero"}>
        <h1>{t.home.heading}</h1>
        <p className="hero-lead">{t.home.lead}</p>
        <ScanBox initial={state?.url} problem={state?.error} />
      </section>

      <section className="band-3" aria-label={t.home.cardsLabel}>
        {t.home.cards.map(([title, text]) => (
          <article key={title} className="info-card">
            <h3>{title}</h3>
            <p>
              <Rich text={text} />
            </p>
          </article>
        ))}
      </section>
    </>
  );
}
