import { useEffect, useState } from "react";
import { Link } from "react-router-dom";

import { getContact } from "../api.js";
import useTitle from "../lib/useTitle.js";

export default function Contact() {
  useTitle("Contact — PhishNet");

  const [email, setEmail] = useState(null); // null until loaded, "" if none is set up
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    getContact()
      .then((res) => !cancelled && setEmail(res.email))
      .catch((err) => !cancelled && setError(err.message));
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <article className="panel prose">
      <h1>Contact us</h1>

      <h2>Lost money or shared an OTP?</h2>
      <p>
        Don&apos;t wait for our answer. Call your bank now. In India, also call the cybercrime
        helpline <a href="tel:1930">1930</a> or report it at{" "}
        <a href="https://cybercrime.gov.in" target="_blank" rel="noopener noreferrer">
          cybercrime.gov.in
        </a>
        .
      </p>

      <h2>Write to us</h2>
      {email && (
        <p>
          <a className="btn btn-brand" href={`mailto:${email}`}>
            {email}
          </a>
        </p>
      )}
      {email === "" && <p>Our email address will be here soon.</p>}
      {email === null && !error && <p className="muted">Loading our email address…</p>}
      {error && (
        <div className="error-banner" role="alert">
          {error}
        </div>
      )}
      <p>Please never send us passwords, OTPs, PINs or card numbers.</p>

      <h2>A result is wrong</h2>
      <p>
        Open the result and answer the question near the end of the page. If it is about your own
        website, write to us and include the address of the result.
      </p>

      <h2>Have a result removed</h2>
      <p>
        If you made the check, delete it on the <Link to="/history">History</Link> page. Otherwise
        write to us and include the address of the result. Our{" "}
        <Link to="/privacy">privacy policy</Link> explains what we save.
      </p>

      <h2>Report a security problem in PhishNet</h2>
      <p>
        Write to us and describe how to repeat it. Please don&apos;t make it public before it is
        fixed.
      </p>
    </article>
  );
}
