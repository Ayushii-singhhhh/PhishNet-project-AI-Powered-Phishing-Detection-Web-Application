import { parseAddress } from "../lib/url.js";

function truncateTail(tail) {
  if (!tail) return "";
  return tail.length > 42 ? `${tail.slice(0, 42)}...` : tail;
}

export default function Anatomy({ value, domain, tone = "", subCaption = "anyone can add this" }) {
  const parsed = parseAddress(value, domain);
  if (!parsed || !parsed.host) {
    return null;
  }

  const isHttps = parsed.scheme.toLowerCase() === "https://";
  const ownerToneClass = tone ? ` ${tone}` : "";

  return (
    <div
      className="anatomy"
      role="group"
      aria-label={`URL breakdown: real owner is ${parsed.domain}`}
    >
      {parsed.scheme && (
        <span className="seg muted">
          <span className="seg-text">{parsed.scheme}</span>
          <span className="seg-cap">
            {isHttps ? "encrypted" : "not encrypted"}
          </span>
        </span>
      )}

      {parsed.userinfo && (
        <span className="seg userinfo">
          <span className="seg-text">{parsed.userinfo}@</span>
          <span className="seg-cap">hides the real site</span>
        </span>
      )}

      {parsed.sub && (
        <span className="seg sub">
          <span className="seg-text">{parsed.sub}</span>
          <span className="seg-cap">{subCaption}</span>
        </span>
      )}

      <span className={`seg owner${ownerToneClass}`}>
        <span className="seg-text">{parsed.domain}</span>
        <span className="seg-cap">
          {parsed.isIp ? "bare IP number" : "real owner"}
        </span>
      </span>

      {parsed.port && (
        <span className="seg muted">
          <span className="seg-text">:{parsed.port}</span>
          <span className="seg-cap">port</span>
        </span>
      )}

      {parsed.tail && (
        <span className="seg muted">
          <span className="seg-text">{truncateTail(parsed.tail)}</span>
          <span className="seg-cap">page</span>
        </span>
      )}
    </div>
  );
}
