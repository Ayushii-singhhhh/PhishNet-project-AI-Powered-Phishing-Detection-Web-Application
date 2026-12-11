import { Link } from "react-router-dom";

import useTitle from "../lib/useTitle.js";

export default function NotFound() {
  useTitle("Page not found — PhishNet");

  return (
    <section className="panel">
      <h1>Page not found</h1>
      <p className="muted">
        We couldn&apos;t find that page. You can return to the scanner to check
        a link.
      </p>
      <Link to="/" className="btn btn-primary">
        Back to link checker
      </Link>
    </section>
  );
}
