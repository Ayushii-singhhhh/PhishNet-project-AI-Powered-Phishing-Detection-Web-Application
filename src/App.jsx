import { useEffect } from "react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";

import AetherBackground from "./components/AetherBackground.jsx";
import Home from "./pages/Home.jsx";
import Report from "./pages/Report.jsx";
import History from "./pages/History.jsx";
import Bulk from "./pages/Bulk.jsx";
import About from "./pages/About.jsx";
import NotFound from "./pages/NotFound.jsx";

export function Logo({ className = "brand-mark" }) {
  return (
    <svg
      className={className}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
    >
      <rect width="64" height="64" rx="14" fill="#8b5cf6" />
      <path
        d="M32 12L17 18.5V31.5C17 41.2 23.4 49.9 32 52.5C40.6 49.9 47 41.2 47 31.5V18.5L32 12Z"
        stroke="#ffffff"
        strokeWidth="3.5"
        strokeLinejoin="round"
      />
      <path
        d="M25 32.5L30 37.5L40 26.5"
        stroke="#ffffff"
        strokeWidth="3.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function ScrollTop() {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
}

export default function App() {
  // The result page has its own bar on phones and its own closing note.
  const isResult = useLocation().pathname.startsWith("/r/");
  return (
    <>
      <AetherBackground />
      <a className="skip" href="#main">
        Skip to content
      </a>
      <ScrollTop />

      <header className={isResult ? "site-header wide-only" : "site-header"}>
        <div className="wrap header-inner">
          <Link to="/" className="brand">
            <Logo />
            <span>PhishNet</span>
          </Link>
          <nav className="nav" aria-label="Primary">
            <NavLink to="/" end className="nav-link">
              Check a link
            </NavLink>
            <NavLink to="/history" className="nav-link">
              History
            </NavLink>
            <NavLink to="/bulk" className="nav-link">
              Bulk check
            </NavLink>
            <NavLink to="/about" className="nav-link">
              How it works
            </NavLink>
          </nav>
        </div>
      </header>

      <main id="main" className="wrap">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/r/:id" element={<Report />} />
          <Route path="/history" element={<History />} />
          <Route path="/bulk" element={<Bulk />} />
          <Route path="/about" element={<About />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>

      {!isResult && (
        <footer className="site-footer">
          <div className="wrap footer-inner">
            <span>
              PhishNet estimates risk. It cannot prove that a website is safe or
              that it is a scam. Always verify unexpected requests for logins,
              OTPs, or payments through official channels.
            </span>
            <span>
              Privacy: query values are stripped before storage; history is tied
              only to an anonymous browser ID.
            </span>
          </div>
        </footer>
      )}
    </>
  );
}
