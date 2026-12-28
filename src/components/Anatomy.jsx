import { t } from "../lib/language.js";
import { parseAddress } from "../lib/url.js";

function truncateTail(tail) {
  if (!tail) return "";
  return tail.length > 42 ? `${tail.slice(0, 42)}...` : tail;
}

export default function Anatomy({
  value,
  domain,
  tone = "",
  subCaption = t.address.anyoneCanAdd,
}) {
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
      aria-label={t.address.label(parsed.domain)}
    >
      {parsed.scheme && (
        <span className="seg muted">
          <span className="seg-text">{parsed.scheme}</span>
          <span className="seg-cap">
            {isHttps ? t.address.encrypted : t.address.notEncrypted}
          </span>
        </span>
      )}

      {parsed.userinfo && (
        <span className="seg userinfo">
          <span className="seg-text">{parsed.userinfo}@</span>
          <span className="seg-cap">{t.address.hidesSite}</span>
        </span>
      )}

      {parsed.sub && (
        <span className="seg sub">
          <span className="seg-text">{parsed.sub}</span>
          <span className="seg-cap">
            {parsed.sub.toLowerCase() === "www." ? t.address.partOfSite : subCaption}
          </span>
        </span>
      )}

      <span className={`seg owner${ownerToneClass}`}>
        <span className="seg-text">{parsed.domain}</span>
        <span className="seg-cap">
          {parsed.isIp ? t.address.ipNumber : t.address.owner}
        </span>
      </span>

      {parsed.port && (
        <span className="seg muted">
          <span className="seg-text">:{parsed.port}</span>
          <span className="seg-cap">{t.address.port}</span>
        </span>
      )}

      {parsed.tail && (
        <span className="seg muted">
          <span className="seg-text">{truncateTail(parsed.tail)}</span>
          <span className="seg-cap">{t.address.page}</span>
        </span>
      )}
    </div>
  );
}
