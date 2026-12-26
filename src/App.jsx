import { useEffect } from "react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";

import AetherBackground from "./components/AetherBackground.jsx";
import Icon from "./components/Icon.jsx";
import Home from "./pages/Home.jsx";
import Report from "./pages/Report.jsx";
import Checking from "./pages/Checking.jsx";
import History from "./pages/History.jsx";
import Bulk from "./pages/Bulk.jsx";
import About from "./pages/About.jsx";
import Contact from "./pages/Contact.jsx";
import Privacy from "./pages/Privacy.jsx";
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

// The home page's menu entry, which also stands for the checking screen.
function HomeLink({ className, children }) {
  const checking = useLocation().pathname === "/check";
  return (
    <NavLink to="/" end className={checking ? `${className} active` : className}>
      {children}
    </NavLink>
  );
}

// The menu on phones. Bulk check needs a Pro key, so it is only in the footer there.
function TabBar() {
  return (
    <nav className="tab-bar" aria-label="Primary">
      <HomeLink className="tab">
        <Icon name="shield" size={22} />
        Check a link
      </HomeLink>
      <NavLink to="/history" className="tab">
        <Icon name="clock" size={22} />
        History
      </NavLink>
      <NavLink to="/about" className="tab">
        <Icon name="book" size={22} />
        How it works
      </NavLink>
    </nav>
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
  const { pathname } = useLocation();
  const isResult = pathname.startsWith("/r/");
  const isChecking = pathname === "/check";
  // These pages have a bar of their own on phones.
  const ownBar = isResult || isChecking || pathname === "/history";
  return (
    <>
      {!isChecking && <AetherBackground />}
      <a className="skip" href="#main">
        Skip to content
      </a>
      <ScrollTop />

      <header className={ownBar ? "site-header wide-only" : "site-header"}>
        <div className="wrap header-inner">
          <Link to="/" className="brand">
            <Logo />
            <span>PhishNet</span>
          </Link>
          <nav className="nav" aria-label="Primary">
            <HomeLink className="nav-link">Check a link</HomeLink>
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
          <Route path="/check" element={<Checking />} />
          <Route path="/r/:id" element={<Report />} />
          <Route path="/history" element={<History />} />
          <Route path="/bulk" element={<Bulk />} />
          <Route path="/about" element={<About />} />
          <Route path="/privacy" element={<Privacy />} />
          <Route path="/contact" element={<Contact />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </main>

      {!isResult && !isChecking && (
        <footer className="site-footer">
          <div className="wrap footer-inner">
            <span>
              PhishNet estimates risk. It cannot prove that a website is safe or
              that it is a scam. Always verify unexpected requests for logins,
              OTPs, or payments through official channels.
            </span>
            <nav className="footer-links" aria-label="More">
              <Link to="/bulk" className="phone-only">
                Bulk check
              </Link>
              <Link to="/privacy">Privacy policy</Link>
              <Link to="/contact">Contact</Link>
            </nav>
          </div>
        </footer>
      )}
      {!isResult && <TabBar />}
    </>
  );
}
