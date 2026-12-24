import { Link, useLocation } from "react-router-dom";

import ScanBox from "../components/ScanBox.jsx";
import useTitle from "../lib/useTitle.js";

export default function Home() {
  useTitle("PhishNet: free phishing link checker");
  const { state } = useLocation();

  return (
    <>
      {/* Coming back from a check, people want the box at once. */}
      <section className={state?.url ? "hero still" : "hero"}>
        <h1>Paste the link. See where it really goes.</h1>
        <p className="hero-lead">
          Got a link by SMS, WhatsApp or email and not sure about it? Paste it
          below before you tap — PhishNet inspects the real domain, registration
          age, TLS certificate, and page signals.
        </p>
        <ScanBox initial={state?.url} problem={state?.error} />
      </section>

      <section className="band-3" aria-label="How to read a link">
        <article className="info-card">
          <h3>The part that matters is the end of the domain</h3>
          <p>
            In <span className="mono">paypal.com.account-verify.top</span>,{" "}
            <span className="mono">paypal.com</span> is just a prefix anyone can
            add. The real owner is <span className="mono">account-verify.top</span>.
          </p>
        </article>

        <article className="info-card">
          <h3>A padlock is not a safety stamp</h3>
          <p>
            HTTPS only means your connection to that server is encrypted. Scammers
            routinely get free certificates for look-alike domains.
          </p>
        </article>

        <article className="info-card">
          <h3>An estimate, with the reasons shown</h3>
          <p>
            PhishNet combines scam lists, a machine-learning model and security rules, and shows every
            finding so you can judge for yourself.{" "}
            <Link to="/about">How PhishNet works</Link>.
          </p>
        </article>
      </section>
    </>
  );
}
