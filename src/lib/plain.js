// Turns the server's findings into words anyone can follow, in the visitor's language.

import { t } from "./language.js";

export function age(days) {
  if (days < 1) return t.age.underDay;
  if (days < 60) return t.age.days(days);
  if (days < 730) return t.age.months(Math.round(days / 30));
  return t.age.years(Math.round(days / 365));
}

export function timeAgo(iso) {
  const minutes = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (!Number.isFinite(minutes)) return "";
  if (minutes < 1) return t.ago.now;
  if (minutes < 60) return t.ago.minutes(minutes);
  if (minutes < 1440) return t.ago.hours(Math.floor(minutes / 60));
  return t.ago.days(Math.floor(minutes / 1440));
}

export function errorText(error) {
  return t.errors[error.code] || t.errors.failed;
}

// The website the findings are about: where the link ends up, if that is what was judged.
export function judgedSite(report) {
  return report.judged || report.domain || report.host;
}

const SAME_WORDS = {
  feat_UsingIP: "ip_host",
  feat_ShortURL: "shortener",
  "feat_Symbol@": "at_symbol",
};

// Which entry of the text files describes a finding.
function entry(signal, report) {
  if (signal.key !== "feat_HTTPS") return SAME_WORDS[signal.key] || signal.key;
  if (signal.level === "good") return "feat_HTTPS_good";
  if (signal.level === "warn") return "feat_HTTPS_unchecked";
  return report.url.startsWith("https") ? "feat_HTTPS_failed" : "feat_HTTPS_none";
}

// All findings in plain words, without two that say the same thing.
export function findings(report) {
  const site = judgedSite(report);
  const issuer = report.technical?.certificate_issuer;
  const seen = new Set();
  const list = [];
  for (const signal of report.signals || []) {
    // Reports saved before findings carried facts keep the server's own wording.
    const { facts } = signal;
    const words = facts && t.findings[entry(signal, report)];
    const [title, detail = "", clause = ""] = words
      ? words(signal, facts, site, age(facts.days), issuer)
      : [signal.title, signal.detail];
    if (seen.has(title)) continue;
    seen.add(title);
    // Red is only for what raised the score: many real sites have a hyphen or outside images.
    const level = signal.level === "bad" && !signal.points ? "warn" : signal.level;
    list.push({ ...signal, level, title, detail, clause });
  }
  return list;
}

const BEST_SIGNS = [
  "well_known_site",
  "restricted_ending",
  "domain_established",
  "feat_HTTPS",
  "feat_AgeofDomain",
];

// The good signs worth showing first.
export function goodSigns(report) {
  const rank = (f) => (BEST_SIGNS.indexOf(f.key) + BEST_SIGNS.length) % BEST_SIGNS.length;
  const good = findings(report)
    .filter((f) => f.level === "good")
    .sort((a, b) => rank(a) - rank(b));
  // "More than 6 months old" adds nothing next to "Online for about 8 years".
  const established = good.some((f) => f.key === "domain_established");
  return good.filter((f) => !(established && f.key === "feat_AgeofDomain")).slice(0, 3);
}

// The strongest reasons, without two that make the same point.
export function topReasons(report) {
  const seen = new Set();
  return reasons(report)
    .filter((r) => !r.clause || (!seen.has(r.clause) && seen.add(r.clause)))
    .slice(0, 3);
}

// The findings that raised the score, strongest first.
export function reasons(report) {
  const found = findings(report)
    .filter((f) => f.points > 0)
    .sort((a, b) => b.points - a.points);
  const chance = Math.round(report.model?.phishing ?? 0);
  if (found.length > 0 && found.length < 3 && chance >= 50) {
    const [title, detail, clause] = t.findings.model({ chance });
    found.push({ key: "model", level: "warn", points: 0, title, detail, clause });
  }
  return found;
}

function sentence(clauses) {
  const parts = [...new Set(clauses.filter(Boolean))].slice(0, 3);
  return parts.length > 0 ? t.sentence(parts) : "";
}

function signal(report, key) {
  return (report.signals || []).find((s) => s.key === key);
}

// Why we could not check the link: an entry of t.result and t.summary.
export function whyUnseen(report) {
  if (signal(report, "opens_chat")) return "opensChat";
  if (signal(report, "shortener")) return "deadEnd"; // it did not show where it leads
  if (signal(report, "site_suspended")) return "shutDown";
  return signal(report, "page_blank") ? "emptyPage" : "noAnswer";
}

// What people should do now, step by step. Nothing if we found no danger.
export function advice(report) {
  const { steps } = t.result;
  const verdict = report.verdict?.id;
  if (signal(report, "app_download")) return steps.app;
  return (verdict === "unreachable" && steps[whyUnseen(report)]) || steps[verdict];
}

// "Looks safe" is only for websites we know. For others we can only say what we didn't find.
export function headline(report) {
  const words = t.verdicts[report.verdict?.id] || t.verdicts.unreachable;
  if (words !== t.verdicts.safe) return words.headline;
  if (isKnown(report)) return words.headlineKnown;
  return reasons(report).length > 0 ? words.headlineSome : words.headline;
}

export function isKnown(report) {
  return Boolean(signal(report, "well_known_site"));
}

export function summary(report) {
  const site = judgedSite(report);
  const why = sentence(reasons(report).map((r) => r.clause));
  const verdict = report.verdict?.id;
  const days = report.technical?.domain_age_days;
  const online = days > 730 ? age(days) : "";
  if (verdict === "unreachable") {
    const unseen = whyUnseen(report);
    if (unseen === "deadEnd") return t.summary.deadEnd;
    if (unseen === "opensChat") {
      return t.summary.opensChat(signal(report, "opens_chat").facts.brand);
    }
    const rest = unseen === "shutDown" ? "" : why || t.summary.addressFine(online);
    return `${t.summary[unseen]} ${rest}`.trim();
  }
  if (verdict !== "safe") return why || t.summary.likeScams;
  const known = signal(report, "well_known_site");
  if (known?.facts?.brand) return t.summary.belongsTo(site, known.facts.brand, online);
  if (known) return t.summary.wellKnown(site, online);
  if (why) return t.summary.noStrongSigns(why);
  return online ? t.summary.noSignsAndOld(online) : t.summary.noSigns;
}
