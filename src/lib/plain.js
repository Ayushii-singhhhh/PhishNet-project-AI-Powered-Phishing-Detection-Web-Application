// Turns the server's findings into words anyone can follow.

export function age(days) {
  if (days < 1) return "less than a day";
  if (days === 1) return "1 day";
  if (days < 60) return `${days} days`;
  if (days < 730) return `${Math.round(days / 30)} months`;
  return `about ${Math.round(days / 365)} years`;
}

export function timeAgo(iso) {
  const minutes = Math.floor((Date.now() - new Date(iso).getTime()) / 60000);
  if (!Number.isFinite(minutes)) return "";
  const say = (n, unit) => `${n} ${unit}${n === 1 ? "" : "s"} ago`;
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 1440) return say(Math.floor(minutes / 60), "hour");
  return say(Math.floor(minutes / 1440), "day");
}

// The website the findings are about: where the link ends up, if that is what was judged.
export function judgedSite(report) {
  return report.judged || report.domain || report.host;
}

// Each entry returns [title, explanation, clause for the summary sentence].
const WORDS = {
  reported: (s, f) => [
    "Reported as a scam",
    `This link is on ${f.source ? `${f.source}'s` : "our"} list of scam links.`,
    "it has been reported as a scam",
  ],
  final_blocklisted: (s) => [
    "Passes through a reported scam address",
    `It goes through ${s.detail} before the final page.`,
    "it passes through an address reported as a scam",
  ],
  reported_elsewhere: (s, f) => [
    "Another page on this site was reported",
    `${f.source} lists a different page here as a scam.`,
    "another page on the same site was reported as a scam",
  ],
  host_warning: () => [
    "Flagged by its hosting company",
    "The company that runs the server shows a phishing warning for this page.",
    "its hosting company has flagged it as phishing",
  ],
  brand_impersonation: (s, f, site) => [
    `Pretends to be ${f.brand}`,
    `The address imitates ${f.brand}, but the site belongs to ${site}.`,
    `it pretends to be ${f.brand}`,
  ],
  brand_same_name: (s, f, site) => [
    `Uses the name ${f.brand}`,
    `The main ${f.brand} website is ${f.official}, not ${site}.`,
    `it uses the name ${f.brand} on a different address`,
  ],
  brand_inside_name: (s, f) => [
    `Has ${f.brand} in its name`,
    `The main ${f.brand} website is ${f.official}.`,
    `it has ${f.brand} in its name`,
  ],
  brand_in_path: (s, f) => [
    `Mentions ${f.brand} in the link`,
    `Anyone can put a brand name after the "/". The real site is ${f.official}.`,
    `it mentions ${f.brand} but is not the real site`,
  ],
  page_brand: (s, f) => [
    `The page says it is ${f.brand}`,
    `The real ${f.brand} website is ${f.official}.`,
    `it pretends to be ${f.brand}`,
  ],
  free_hosting: () => [
    "On a free page anyone can make",
    "Nobody checks who publishes there.",
    "it is on a free page anyone can make",
  ],
  risky_tld: (s, f) => [
    `Ends in ${f.ending}`,
    "Scam sites use this ending more often than most.",
    `its address ends in ${f.ending}, which is common for scams`,
  ],
  scam_keywords: (s) => [
    "Scam-style words in the link",
    `It uses words like: ${s.detail}.`,
    "its address uses words common in scams",
  ],
  shortener: () => [
    "Hides where it leads",
    "A short link doesn't show the real website until you open it.",
    "it hides where it leads",
  ],
  ip_host: () => [
    "Uses a number instead of a name",
    "Real companies use a website name, not a bare number.",
    "it uses a bare number instead of a website name",
  ],
  password_no_https: () => [
    "Asks for a password without encryption",
    "Someone on the same network could read what you type.",
    "it asks for your password without encryption",
  ],
  at_symbol: () => [
    "Has an @ in the address",
    "An @ can be used to hide the real website name.",
    "its address has an @, which can hide the real website",
  ],
  domain_very_new: (s, f) => [
    "Brand-new website",
    `Registered ${age(f.days)} ago. Banks and big shops use websites that are years old.`,
    `the website is ${age(f.days)} old`,
  ],
  domain_new: (s, f) => [
    "Fairly new website",
    `Registered ${age(f.days)} ago.`,
    `the website is ${age(f.days)} old`,
  ],
  domain_established: (s, f) => [
    `Online for ${age(f.days)}`,
    "Scam sites are usually days or weeks old.",
  ],
  new_cert: () => [
    "New security certificate",
    "Issued less than a week ago. Common on new sites, good or bad.",
    "its security certificate is only days old",
  ],
  password_young_domain: (s, f) => [
    f.password ? "Asks for a password" : "Asks for an OTP, PIN or card details",
    "The page has a form for this, on a site with no long history.",
    f.password ? "it asks for your password" : "it asks for an OTP, PIN or card details",
  ],
  dns_unresolved: () => [
    "Address not found",
    "No website exists at this name right now.",
    "no website exists at this name right now",
  ],
  well_known_site: (s, f, site) => [
    "Well-known website",
    f.brand
      ? `${site} really belongs to ${f.brand}.`
      : `${site} is on our list of popular, established sites.`,
  ],
  cross_domain_redirect: (s, f) => [
    `Sends you to ${f.site}`,
    f.shortened
      ? "This is where the short link really leads."
      : "You end up on a different website than the link shows.",
    f.shortened ? null : `it sends you on to ${f.site}`,
  ],
  punycode: () => [
    "Uses look-alike letters",
    "Some letters come from another alphabet and only look ordinary.",
    "its address uses look-alike letters",
  ],

  feat_UsingIP: () => WORDS.ip_host(),
  feat_ShortURL: () => WORDS.shortener(),
  "feat_Symbol@": () => WORDS.at_symbol(),
  feat_LongURL: (s) => [s.level === "bad" ? "Very long address" : "Long address"],
  "feat_Redirecting//": () => ["Extra // in the address"],
  "feat_PrefixSuffix-": () => [
    "Has a hyphen in its name",
    "Common in copycat addresses, but many real sites have one too.",
  ],
  feat_SubDomains: (s) => [
    s.level === "bad" ? "Several names before the real one" : "Has a name before the real one",
    "Only the last part shows who owns the site.",
  ],
  feat_HTTPS: (s, f, site, report) => {
    const issuer = report.technical?.certificate_issuer;
    if (s.level === "good") {
      return ["Secure connection", issuer ? `Valid certificate issued by ${issuer}.` : "Valid certificate."];
    }
    if (s.level === "warn") return ["Certificate could not be checked"];
    return report.url.startsWith("https")
      ? ["Secure connection failed"]
      : ["No encryption", "What you type could be read by others on the way."];
  },
  feat_DomainRegLen: () => [
    "Registration ends within a year",
    "Normal for many sites, and common for scam sites.",
  ],
  feat_Favicon: () => ["Its icon comes from another website"],
  feat_NonStdPort: () => ["Unusual port number in the address"],
  feat_HTTPSDomainURL: () => ['Has "https" in its name', "It is there to look secure."],
  feat_RequestURL: () => ["Pictures come from other websites"],
  feat_AnchorURL: () => ["Links on the page lead elsewhere or nowhere"],
  feat_LinksInScriptTags: () => ["Page code comes from other websites"],
  feat_ServerFormHandler: (s) => [
    s.level === "bad" ? "Has a form with no clear destination" : "A form sends data to another website",
  ],
  feat_InfoEmail: () => ["A form sends what you type by email"],
  feat_AbnormalURL: () => ["The page names a different website as its own"],
  feat_WebsiteForwarding: () => ["Forwards you several times"],
  feat_StatusBarCust: () => ["Tries to change what your browser shows about links"],
  feat_DisableRightClick: () => ["Blocks right-click"],
  feat_UsingPopupWindow: () => ["Opens pop-up windows"],
  feat_IframeRedirection: () => ["Contains a hidden page"],
  feat_AgeofDomain: (s) => [
    s.level === "good" ? "More than 6 months old" : "Less than 6 months old",
  ],
  feat_DNSRecording: () => ["No registration record found"],
};

// All findings in plain words, without two that say the same thing.
export function findings(report) {
  const site = judgedSite(report);
  const seen = new Set();
  const list = [];
  for (const signal of report.signals || []) {
    // Reports saved before findings carried facts keep the server's own wording.
    const words = signal.facts && WORDS[signal.key];
    const [title, detail = "", clause = ""] = words
      ? words(signal, signal.facts, site, report)
      : [signal.title, signal.detail];
    if (seen.has(title)) continue;
    seen.add(title);
    // Red is only for what raised the score: many real sites have a hyphen or outside images.
    const level = signal.level === "bad" && !signal.points ? "warn" : signal.level;
    list.push({ ...signal, level, title, detail, clause });
  }
  return list;
}

const BEST_SIGNS = ["well_known_site", "domain_established", "feat_HTTPS", "feat_AgeofDomain"];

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
    found.push({
      key: "model",
      level: "warn",
      points: 0,
      title: "Looks like known scam pages",
      detail: `Our model puts the chance of phishing at ${chance}%.`,
      clause: "it looks like known scam pages",
    });
  }
  return found;
}

export function sentence(clauses) {
  const parts = [...new Set(clauses.filter(Boolean))].slice(0, 3);
  if (parts.length === 0) return "";
  const last = parts.pop();
  const joined =
    parts.length === 0
      ? last
      : `${parts.join(", ")}${parts.length > 1 ? "," : ""} and ${last}`;
  return `${joined[0].toUpperCase()}${joined.slice(1)}.`;
}

// A short link that did not show where it leads.
export function isDeadEnd(report) {
  return (
    report.verdict?.id === "unreachable" &&
    (report.signals || []).some((s) => s.key === "shortener")
  );
}

export function summary(report) {
  const site = judgedSite(report);
  const why = sentence(reasons(report).map((r) => r.clause));
  const verdict = report.verdict?.id;
  if (isDeadEnd(report)) return "We couldn't see which website this short link leads to.";
  if (verdict === "unreachable") {
    return `The website didn't answer, so we couldn't look at the page. ${why}`.trim();
  }
  if (verdict !== "safe") {
    return why || "It shares several signs with known scam pages.";
  }
  const known = (report.signals || []).find((s) => s.key === "well_known_site");
  const days = report.technical?.domain_age_days;
  const online = days > 730 ? `, online for ${age(days)}` : "";
  if (known?.facts?.brand) return `${site} really belongs to ${known.facts.brand}${online}.`;
  if (known) return `${site} is a well-known website${online}.`;
  if (why) return `We found no strong warning signs, but ${why[0].toLowerCase()}${why.slice(1)}`;
  return days > 730
    ? `We found no warning signs. The website has been online for ${age(days)}.`
    : "We found no warning signs on this website.";
}
