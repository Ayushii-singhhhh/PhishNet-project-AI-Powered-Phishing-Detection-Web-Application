import { judgedSite, summary } from "./plain.js";

// WhatsApp turns anything like "site.top" into a link people can tap, so break it up.
export function unlink(text) {
  return text.replace(/\.(?=[\p{L}\p{N}-]{2,})/gu, "[.]");
}

export function reportLink(report) {
  return report.saved === false
    ? window.location.origin
    : `${window.location.origin}/r/${report.id}`;
}

function shortAddress(url) {
  const address = url.replace(/^https?:\/\//, "").replace(/\?\.\.\.$/, "").replace(/\/$/, "");
  return address.length > 60 ? `${address.slice(0, 60)}…` : address;
}

export function shareText(report) {
  const link = unlink(shortAddress(report.url));
  const why = unlink(summary(report));
  switch (report.verdict?.id) {
    case "phishing":
      return `⚠️ Don't open this link: ${link}\nPhishNet says it is likely phishing. ${why}`;
    case "suspicious":
      return `⚠️ Be careful with this link: ${link}\nPhishNet found warning signs. ${why}`;
    case "safe":
      return `PhishNet checked ${unlink(judgedSite(report))}: it looks safe.`;
    default:
      return `PhishNet could not check this link: ${link}\nThat does not mean it is safe.`;
  }
}

export function whatsappLink(report) {
  return `https://wa.me/?text=${encodeURIComponent(`${shareText(report)}\n${reportLink(report)}`)}`;
}

// Returns true if the link was copied. On phones the share sheet opens instead.
export async function shareReport(report) {
  const url = reportLink(report);
  if (navigator.share && window.matchMedia("(pointer: coarse)").matches) {
    await navigator.share({ title: "PhishNet result", text: shareText(report), url }).catch(() => {});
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
    window.prompt("Copy this link:", url);
    return false;
  }
}
