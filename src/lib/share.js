import { language, t } from "./language.js";
import { judgedSite, summary } from "./plain.js";

// WhatsApp turns anything like "site.top" into a link people can tap, so break it up.
export function unlink(text) {
  return text.replace(/\.(?=[\p{L}\p{N}-]{2,})/gu, "[.]");
}

// Whoever opens the link reads it in the sender's language, unless they have chosen their own.
export function reportLink(report) {
  const page = report.saved === false ? "" : `/r/${report.id}`;
  return `${window.location.origin}${page}${language === "en" ? "" : `?lang=${language}`}`;
}

function shortAddress(url) {
  const address = url.replace(/^https?:\/\//, "").replace(/\?\.\.\.$/, "").replace(/\/$/, "");
  return address.length > 60 ? `${address.slice(0, 60)}…` : address;
}

export function shareText(report) {
  const { share } = t.verdicts[report.verdict?.id] || t.verdicts.unreachable;
  return share(
    unlink(shortAddress(report.url)),
    unlink(summary(report)),
    unlink(judgedSite(report))
  );
}

export function whatsappLink(report) {
  return `https://wa.me/?text=${encodeURIComponent(`${shareText(report)}\n${reportLink(report)}`)}`;
}

// Returns true if the link was copied. On phones the share sheet opens instead.
export async function shareReport(report) {
  const url = reportLink(report);
  if (navigator.share && window.matchMedia("(pointer: coarse)").matches) {
    await navigator.share({ title: t.result.shareTitle, text: shareText(report), url }).catch(() => {});
    return false;
  }
  return copyLink(report);
}

export async function copyLink(report) {
  const url = reportLink(report);
  try {
    await navigator.clipboard.writeText(url);
    return true;
  } catch {
    window.prompt(t.result.copyThis, url);
    return false;
  }
}
