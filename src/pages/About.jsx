import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { getModelInfo } from "../api.js";
import useTitle from "../lib/useTitle.js";

function pct(val) {
  if (val == null) return "—";
  return `${(val * 100).toFixed(1)}%`;
}

export default function About() {
  useTitle("How PhishNet works — PhishNet");

  const [metrics, setMetrics] = useState(null);

  useEffect(() => {
    let cancelled = false;
    getModelInfo()
      .then((data) => {
        if (!cancelled) setMetrics(data);
      })
      .catch(() => {
        if (!cancelled) setMetrics(null);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const modelEntries = metrics?.models ? Object.entries(metrics.models) : [];

  return (
    <>
      <section className="panel">
        <h1>How PhishNet decides</h1>
        <p className="muted">
          Every scan combines structural URL analysis, live network checks, and
          machine learning without ever executing untrusted JavaScript.
        </p>

        <ol className="steps">
          <li className="step-item">
            <span className="step-num">1</span>
            <div className="step-body">
              <h3>Read the address</h3>
              <p>
                PhishNet splits the URL into scheme, userinfo, subdomains, and
                the true registrable owner domain, checking for IP hosts, URL
                shorteners, punycode, and brand look-alikes.
              </p>
            </div>
          </li>

          <li className="step-item">
            <span className="step-num">2</span>
            <div className="step-body">
              <h3>Look at the site</h3>
              <p>
                In parallel, the server checks DNS resolution, inspects the TLS
                certificate, queries RDAP for domain age and expiration, and
                safely fetches up to 1.5 MB of HTML with SSRF protections.
              </p>
            </div>
          </li>

          <li className="step-item">
            <span className="step-num">3</span>
            <div className="step-body">
              <h3>Check scam lists and ask the model</h3>
              <p>
                Links already reported to OpenPhish or phishunt are flagged at
                once. For the rest, a gradient-boosting model trained on the UCI
                Phishing Websites data estimates the risk. Anything that could
                not be measured is left out, never guessed.
              </p>
            </div>
          </li>

          <li className="step-item">
            <span className="step-num">4</span>
            <div className="step-body">
              <h3>Combine with rules</h3>
              <p>
                The model&apos;s estimate is combined with rules you can see in
                the report, such as copied brands, brand-new domains, or pages
                asking for a password, into a 0–100 score. The model cannot raise
                the alarm unless another warning sign agrees.
              </p>
            </div>
          </li>
        </ol>
      </section>

      <section className="panel">
        <h2>How accurate is it?</h2>
        {modelEntries.length > 0 ? (
          <>
            <p className="muted">
              Measured on a held-out test set of{" "}
              <strong>{metrics.samples_test}</strong> unique, non-contradictory
              rows (from <strong>{metrics.samples_total}</strong> total unique
              samples after de-duplicating the UCI dataset):
            </p>
            <div className="table-wrap" style={{ marginBottom: "14px" }}>
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Model</th>
                    <th>Accuracy</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1</th>
                  </tr>
                </thead>
                <tbody>
                  {modelEntries.map(([name, m]) => (
                    <tr key={name}>
                      <td style={{ fontWeight: 600 }}>{name}</td>
                      <td className="mono">{pct(m.accuracy)}</td>
                      <td className="mono">{pct(m.precision)}</td>
                      <td className="mono">{pct(m.recall)}</td>
                      <td className="mono">{pct(m.f1)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <p className="muted">Model evaluation metrics are loading or unavailable.</p>
        )}

        <p className="muted" style={{ marginBottom: 0 }}>
          These figures come from a 2015 dataset with duplicates removed, and
          phishing has changed since then. On live scam links the detection rate
          is lower, which is why PhishNet also uses scam lists and brand checks.
          Treat every score as an estimate, not a guarantee.
        </p>
      </section>

      <section className="panel">
        <h2>Frequently asked questions</h2>
        <div className="faq-list">
          <details className="faq-item">
            <summary>Can PhishNet be wrong?</summary>
            <p>
              Yes. A newly launched legitimate site may look suspicious, and a
              compromised well-known host or brand-new phishing kit may score low.
              Always verify unexpected login, OTP, or payment requests directly.
            </p>
          </details>

          <details className="faq-item">
            <summary>Why does a site say &ldquo;Could not reach this site&rdquo;?</summary>
            <p>
              Either the domain did not resolve in DNS, the server refused or
              timed out, or it targeted a private/non-standard port blocked by
              SSRF protections. Unmeasured page features are treated as neutral.
            </p>
          </details>

          <details className="faq-item">
            <summary>Do you open the link in a browser?</summary>
            <p>
              No. The server fetches only raw HTML/XML up to 1.5 MB over
              validated public IP addresses and never executes JavaScript,
              renders images, or runs plugins.
            </p>
          </details>

          <details className="faq-item">
            <summary>What do you store?</summary>
            <p>
              Reports are saved so shareable <span className="mono">/r/id</span>{" "}
              links and your browser history work. URL query values are replaced
              with <span className="mono">?...</span> before storage, and history
              is keyed only to a random anonymous browser ID. Reports are
              deleted after 90 days, or sooner if you clear your history.
              If you tell us whether a result was right, your answer is saved
              with that report and deleted with it. The{" "}
              <Link to="/privacy">privacy policy</Link> has the details.
            </p>
          </details>
        </div>
      </section>
    </>
  );
}
