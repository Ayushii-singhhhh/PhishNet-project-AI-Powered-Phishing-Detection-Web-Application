// All English text of the website. hi.js has the same entries in Hindi: when you change one
// file, change the other too. "npm test" finds entries that are missing.
//
// A link is written [like this](/about), an address `like this` and bold text **like this**.
// In long pages, "## " starts a heading and [ ] around several texts makes a list.

export default {
  locale: "en-IN",

  menu: {
    label: "Primary",
    more: "More",
    skip: "Skip to content",
    check: "Check a link",
    history: "History",
    about: "How it works",
    privacy: "Privacy policy",
    contact: "Contact",
    note: "PhishNet estimates risk. It cannot prove that a website is safe or that it is a scam. Always verify unexpected requests for logins, OTPs, or payments through official channels.",
  },

  home: {
    title: "PhishNet: free phishing link checker",
    heading: "Paste the link. See where it really goes.",
    lead: "Got a link by SMS, WhatsApp or email and not sure about it? Paste it below before you tap — PhishNet inspects the real domain, registration age, TLS certificate, and page signals.",
    cardsLabel: "How to read a link",
    cards: [
      [
        "The part that matters is the end of the domain",
        "In `paypal.com.account-verify.top`, `paypal.com` is just a prefix anyone can add. The real owner is `account-verify.top`.",
      ],
      [
        "A padlock is not a safety stamp",
        "HTTPS only means your connection to that server is encrypted. Scammers routinely get free certificates for look-alike domains.",
      ],
      [
        "An estimate, with the reasons shown",
        "PhishNet combines scam lists, a machine-learning model and security rules, and shows every finding so you can judge for yourself. [How PhishNet works](/about).",
      ],
    ],
  },

  box: {
    label: "Link or message to check",
    placeholder: "Paste a link or message",
    paste: "Paste",
    clear: "Clear",
    check: "Check link",
    whichLink: "Which link do you want to check?",
    onlyLink: "Only the link is sent to PhishNet. The rest of the message stays on your device.",
    tryExample: "Try an example:",
    examples: { real: "A real address", lookalike: "A look-alike", bank: "A bank scam style" },
  },

  // The names under the parts of an address.
  address: {
    label: (domain) => `URL breakdown: real owner is ${domain}`,
    encrypted: "encrypted",
    notEncrypted: "not encrypted",
    hidesSite: "hides the real site",
    anyoneCanAdd: "anyone can add this",
    fakePrefix: "fake prefix",
    partOfSite: "part of site",
    owner: "real owner",
    ipNumber: "bare IP number",
    port: "port",
    page: "page",
  },

  errors: {
    empty: "Paste a link or message first.",
    no_link: "There is no link in this text. PhishNet can only check links.",
    choose_link: "Choose one of the links below first.",
    nothing_to_paste: "There is nothing to paste. Copy the link or message first.",
    paste_blocked: "Your browser blocked pasting. Press and hold in the box, then tap Paste.",
    too_long: "This link is too long to check.",
    bad_characters: "A link can't have spaces, quotes or < > in it. Paste only the link itself.",
    not_web: "Only links that start with http:// or https:// can be checked.",
    not_an_address: "This doesn't look like a website address. Check it for typing mistakes.",
    too_many: "That was too many in one minute. Please wait a moment and try again.",
    not_found: "This result does not exist or has been deleted.",
    storage: "Saved scans can't be reached right now. Please try again in a minute.",
    no_connection: "Cannot reach the PhishNet server. Please check your connection and try again.",
    stopped: "The check stopped before it was finished. Please try again.",
    failed: "Something went wrong. Please try again in a minute.",
  },

  checking: {
    title: "Checking a link",
    bar: "Checking",
    heading: "Checking this link…",
    note: "Usually a few seconds. The link never opens on your device.",
    slow: "Our server is waking up. This can take a minute if nobody has used it for a while.",
    opening: "Opening the result…",
    stop: "Stop and go back",
    cancel: "Cancel",
    steps: {
      address: "Reading the address",
      lists: "Checking scam lists",
      age: "Website age",
      certificate: "Security certificate",
      page: "Looking at the page",
    },
    now: "Checking",
    next: "Next",
    done: "Done",
    old: (age) => `${age} old`,
    outcomes: {
      lists: { bad: "On a scam list", warn: "Site was reported" },
      age: { unknown: "Not known" },
      certificate: { warn: "Not valid", unknown: "None found" },
      page: { unknown: "Couldn't read it" },
    },
  },

  verdicts: {
    phishing: {
      label: "Likely phishing",
      headline: "Don't open this link",
      share: (link, why) =>
        `⚠️ Don't open this link: ${link}\nPhishNet says it is likely phishing. ${why}`,
    },
    suspicious: {
      label: "Suspicious",
      headline: "Be careful with this link",
      share: (link, why) =>
        `⚠️ Be careful with this link: ${link}\nPhishNet found warning signs. ${why}`,
    },
    safe: {
      label: "No strong warning signs",
      headline: "No warning signs found",
      headlineSome: "No strong warning signs",
      headlineKnown: "Looks safe", // only for websites we know
      share: (link, why) => `PhishNet checked this link: ${link}\n${why}`,
    },
    unreachable: {
      label: "Couldn't check",
      headline: "We couldn't check this link",
      share: (link) =>
        `PhishNet could not check this link: ${link}\nThat does not mean it is safe.`,
    },
  },

  result: {
    title: "Result",
    back: "Back",
    share: "Share result",
    shareTitle: "PhishNet result",
    copied: "Link copied",
    copyLink: "Copy result link",
    copyThis: "Copy this link:",
    warnOthers: "Warn others on WhatsApp",
    tryAgain: "Try again",
    checkAnother: "Check another link",
    notSaved:
      "This result could not be saved, so it has no link to share and won't appear in your history.",
    note: "PhishNet estimates risk and can be wrong. Always confirm requests for OTPs or payments in the official app.",

    risk: (points) => `Risk ${points} of 100`,
    noSigns: "No warning signs",
    noStrongSigns: "No strong warning signs",
    someSigns: "Some warning signs",
    noAnswer: "The page didn't open",
    emptyPage: "The page was empty",
    shutDown: "The website is shut down",
    deadEnd: "Destination unknown",
    opensChat: "It opens a chat or group",
    onlyIfMeant: (site) => `Still, only sign in if you meant to visit ${site}.`,
    notCheckedNotSafe: "Not checked does not mean safe.",
    checked: (ago) => `Checked ${ago}.`,

    whereItGoes: "Where it really goes",
    thenSendsYou: "It then sends you to:",
    isNot: (brand) => `This is not ${brand}.`,
    mayNotBe: (brand) => `This may not be ${brand}.`,
    realSite: (brand, site) => `The real ${brand} website is ${site}.`,
    mainSite: (brand, site) => `The main ${brand} website is ${site}.`,

    todo: "What to do now",
    steps: {
      phishing: [
        "Don't enter your password, OTP, UPI PIN or card details.",
        "Already typed something? Change that password and call your bank now.",
        "Lost money in India? Call the cybercrime helpline 1930, or report at cybercrime.gov.in.",
      ],
      suspicious: [
        "Don't sign in or pay through this link.",
        "Open the company's app, or type its address yourself.",
        "Already typed something? Change that password and call your bank. Lost money in India? [Call 1930](tel:1930).",
      ],
      unreachable: [
        "Look for spelling mistakes in the address.",
        "Weren't expecting this link? Don't open it.",
        "Try again later. The site may be down, removed or blocking checks.",
      ],
      emptyPage: [
        "Look for spelling mistakes in the address.",
        "Weren't expecting this link? Don't open it.",
        "Open the company's app, or type its address yourself.",
      ],
      shutDown: [
        "Weren't expecting this link? Delete the message.",
        "Already typed something there? Change that password and call your bank.",
      ],
      deadEnd: [
        "Weren't expecting this link? Don't open it.",
        "Ask the sender for the full address, and check that one here.",
      ],
      opensChat: [
        "Don't know who sent it? Don't join or reply.",
        "Never tell anyone an OTP in a chat. No bank or company asks for it.",
        "Offers of easy money, jobs or loans in a chat are often scams.",
      ],
      app: [
        "Don't install this app. Get apps only from the Play Store.",
        "Already installed it? Turn on flight mode, remove the app, and call your bank from another phone.",
        "Lost money in India? [Call 1930](tel:1930).",
      ],
    },
    call: "Call 1930",
    reportOnline: "Report online",

    why: "Why we think so",
    worthKnowing: "Worth knowing",
    warningSigns: "Warning signs",
    whatWeSaw: "What we could see",
    seeAll: (n) => (n === 1 ? "See the 1 check" : `See all ${n} checks`),
    groups: {
      bad: "Red flags",
      warn: "Worth a closer look",
      good: "Good signs",
      info: "For your information",
    },
  },

  technical: {
    heading: "Technical details and scores",
    score: "Risk score",
    modelChance: "Model's phishing chance",
    connection: "Connection",
    verified: "Verified HTTPS",
    notVerified: "Not verified",
    certificateAge: "Certificate age",
    domainAge: "Domain age",
    redirects: "Redirects",
    none: "None",
    finalAddress: "Final address",
    notReached: "Not reached",
    measured: "Signals measured",
    unknown: "Unknown",
    outOf: (n, total) => `${n} of ${total}`,
    points: "Points added by warning signs",
    howScored:
      "Warning signs add at most 60 points to the model's estimate, and a link on a scam list scores 100. Without a warning sign, the model alone cannot raise the alarm.",
    couldNotCheck: (list) => `Could not check: ${list}.`,
    unverified: {
      "Domain registration data": "Domain registration data",
      "Page content (the site did not load)": "Page content (the site did not load)",
    },
    print: "Print or save as PDF",
    download: "Download JSON",
  },

  feedback: {
    wasItRight: "Was this result right?",
    yes: "Yes",
    no: "No, it's wrong",
    whatIsIt: "Do you know what this link is?",
    scam: "It's a scam",
    safe: "It's safe",
    tellMore: "Thanks, noted. Want to tell us more? Please leave out personal details.",
    send: "Send",
    thanks: "Thank you. This helps us get better.",
  },

  report: {
    title: "Scan report",
    loading: "Loading scan report...",
    failed: "Could not open this report",
    notFound: "Report not found",
    notFoundText:
      "This report does not exist or has been deleted. Reports are kept for 90 days, or until the person who made them clears their history.",
  },

  history: {
    today: "Today",
    yesterday: "Yesterday",
    clearAll: "Clear all",
    askClear: "Delete all your checks? Links to their results will stop working.",
    cleared: "All checks deleted.",
    remove: (site) => `Delete the check of ${site}`,
    askRemove: (site) =>
      `Delete the check of ${site}? The link to its result will stop working.`,
    removed: (site) => `Deleted the check of ${site}.`,
    loading: "Loading your checks…",
    none: "No checks yet",
    noneText: "Links you check in this browser appear here.",
    search: "Search your checks",
    searchHint: "Website name",
    noMatch: (text) => `No check matches “${text}”.`,
    kept: "Kept for 90 days under a random ID in this browser, not your name. [Privacy policy](/privacy)",
  },

  notFound: {
    title: "Page not found",
    text: "We couldn't find that page. You can return to the scanner to check a link.",
    back: "Back to link checker",
  },

  // How old something is.
  age: {
    underDay: "less than a day",
    days: (n) => (n === 1 ? "1 day" : `${n} days`),
    months: (n) => `${n} months`,
    years: (n) => `about ${n} years`,
  },

  // How long ago something happened.
  ago: {
    now: "just now",
    minutes: (n) => `${n} min ago`,
    hours: (n) => (n === 1 ? "1 hour ago" : `${n} hours ago`),
    days: (n) => (n === 1 ? "1 day ago" : `${n} days ago`),
  },

  // ["it is new", "it asks for your password"] -> "It is new and it asks for your password."
  sentence: (clauses) => {
    const rest = clauses.slice(0, -1).join(", ");
    const comma = clauses.length > 2 ? "," : "";
    const all = `${rest && `${rest}${comma} and `}${clauses.at(-1)}`;
    return `${all[0].toUpperCase()}${all.slice(1)}.`;
  },

  summary: {
    deadEnd: "We couldn't see which website this short link leads to.",
    noAnswer: "The page didn't open for us, so we don't know what is on it.",
    emptyPage:
      "The page was empty for us: it needs scripts, and we never run a website's scripts. So we don't know what is on it.",
    shutDown: "Its hosting company has shut this website down, so we don't know what was on it.",
    addressFine: (age) =>
      `Its address shows no warning signs${age && `, and the website has been online for ${age}`}.`,
    opensChat: (app) =>
      `This link opens a chat, group or channel in ${app}. Anyone can make one, and we can't check who runs it.`,
    likeScams: "It shares several signs with known scam pages.",
    belongsTo: (site, brand, age) =>
      `${site} really belongs to ${brand}${age && `, online for ${age}`}.`,
    wellKnown: (site, age) => `${site} is a well-known website${age && `, online for ${age}`}.`,
    noStrongSigns: (why) =>
      `We found no strong warning signs, but ${why[0].toLowerCase()}${why.slice(1)}`,
    noSignsAndOld: (age) =>
      `We found no warning signs. The website has been online for ${age}.`,
    noSigns: "We found no warning signs on this website.",
  },

  // What the server found. Each entry returns [title, explanation, clause for the summary].
  // s is the finding, f its facts and site the website it is about.
  findings: {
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
    sent_away: (s, f) => [
      `Sent our check to ${f.site}`,
      "Scam pages do this to hide from checks. On your phone, you may see something else.",
      `it sent our check to ${f.site} instead of showing its own page`,
    ],
    site_suspended: () => [
      "Shut down by its hosting company",
      "This can happen after complaints, for example about a scam, or when a bill is unpaid.",
      "its hosting company has shut it down",
    ],
    page_blank: () => [
      "The page was empty for us",
      "It needs scripts to show anything, and we never run a website's scripts.",
    ],
    bad_certificate: () => [
      "Security certificate is not valid",
      "Browsers show a warning for this. Don't type anything private there.",
      "its security certificate is not valid",
    ],
    app_download: () => [
      "Downloads an Android app",
      "Fake bank apps spread this way and can read your OTPs. Get apps only from the Play Store.",
      "it downloads an app from outside the Play Store",
    ],
    opens_chat: (s, f) => [
      `Opens ${f.brand}`,
      "Anyone can make a chat, group or channel there. We can't check who runs it.",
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
    domain_very_new: (s, f, site, age) => [
      "Brand-new website",
      `Registered ${age} ago. Banks and big shops use websites that are years old.`,
      `the website is ${age} old`,
    ],
    domain_new: (s, f, site, age) => [
      "Fairly new website",
      `Registered ${age} ago.`,
      `the website is ${age} old`,
    ],
    domain_established: (s, f, site, age) => [
      `Online for ${age}`,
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
    restricted_ending: (s, f) => [
      `Ends in ${f.ending}`,
      {
        ".bank.in": "Only banks approved by the RBI can get this ending.",
        ".fin.in": "Only finance companies approved by the RBI can get this ending.",
      }[f.ending] || "Only government offices can get this ending.",
    ],
    cross_domain_redirect: (s, f) => [
      `Sends you to ${f.site}`,
      f.shortened
        ? "This is where the short link really leads."
        : "You end up on a different website than the link shows.",
      f.shortened ? "" : `it sends you on to ${f.site}`,
    ],
    punycode: () => [
      "Uses look-alike letters",
      "Some letters come from another alphabet and only look ordinary.",
      "its address uses look-alike letters",
    ],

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
    feat_HTTPS_good: (s, f, site, age, issuer) => [
      "Secure connection",
      issuer ? `Valid certificate issued by ${issuer}.` : "Valid certificate.",
    ],
    feat_HTTPS_unchecked: () => ["Certificate could not be checked"],
    feat_HTTPS_failed: () => ["Secure connection failed"],
    feat_HTTPS_none: () => [
      "No encryption",
      "What you type could be read by others on the way.",
    ],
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
      s.level === "bad"
        ? "Has a form with no clear destination"
        : "A form sends data to another website",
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

    model: (s) => [
      "Looks like known scam pages",
      `Our model puts the chance of phishing at ${s.chance}%.`,
      "it looks like known scam pages",
    ],
  },

  about: {
    title: "How PhishNet works",
    heading: "How PhishNet decides",
    lead: "Every scan combines structural URL analysis, live network checks, and machine learning without ever executing untrusted JavaScript.",
    steps: [
      [
        "Read the address",
        "PhishNet splits the URL into scheme, userinfo, subdomains, and the true registrable owner domain, checking for IP hosts, URL shorteners, punycode, and brand look-alikes.",
      ],
      [
        "Look at the site",
        "In parallel, the server checks DNS resolution, inspects the TLS certificate, queries RDAP for domain age and expiration, and safely fetches up to 1.5 MB of HTML with SSRF protections.",
      ],
      [
        "Check scam lists and ask the model",
        "Links already reported to OpenPhish or phishunt are flagged at once. For the rest, a gradient-boosting model trained on the UCI Phishing Websites data estimates the risk. Anything that could not be measured is left out, never guessed.",
      ],
      [
        "Combine with rules",
        "The model's estimate is combined with rules you can see in the report, such as copied brands, brand-new domains, or pages asking for a password, into a 0–100 score. The model cannot raise the alarm unless another warning sign agrees.",
      ],
    ],

    accuracy: "How accurate is it?",
    measured: (tested, total) =>
      `Measured on a held-out test set of **${tested}** unique, non-contradictory rows (from **${total}** total unique samples after de-duplicating the UCI dataset):`,
    columns: ["Model", "Accuracy", "Precision", "Recall", "F1"],
    models: {
      "PhishNet model": "PhishNet model",
      "When the page does not load": "When the page does not load",
    },
    noMetrics: "Model evaluation metrics are loading or unavailable.",
    caution:
      "These figures come from a 2015 dataset with duplicates removed, and phishing has changed since then. On live scam links the detection rate is lower, which is why PhishNet also uses scam lists and brand checks. Treat every score as an estimate, not a guarantee.",

    faq: "Frequently asked questions",
    questions: [
      [
        "Can PhishNet be wrong?",
        "Yes. A newly launched legitimate site may look suspicious, and a compromised well-known host or brand-new phishing kit may score low. Always verify unexpected login, OTP, or payment requests directly.",
      ],
      [
        "Why does it rarely say “safe”?",
        "No check can promise that. For websites we know, it says “Looks safe”. For all others, PhishNet can only tell you that it found no warning signs.",
      ],
      [
        "Why does it say “We couldn't check this link”?",
        "The page did not open for our server, showed an error, or was empty because it needs scripts, which PhishNet never runs. Private addresses and unusual ports are not opened either. When PhishNet can't see a page, it says so instead of calling it safe.",
      ],
      [
        "Do you open the link in a browser?",
        "No. The server fetches only raw HTML/XML up to 1.5 MB over validated public IP addresses and never executes JavaScript, renders images, or runs plugins.",
      ],
      [
        "What do you store?",
        "Reports are saved so shareable `/r/id` links and your browser history work. URL query values are replaced with `?...` before storage, and history is keyed only to a random anonymous browser ID. Reports are deleted after 90 days, or sooner if you clear your history. If you tell us whether a result was right, your answer is saved with that report and deleted with it. The [privacy policy](/privacy) has the details.",
      ],
    ],
  },

  privacy: {
    updated: "Last updated 28 December 2026",
    body: [
      [
        "You need no account. We don't ask for your name, email or phone number.",
        "There are no ads, no tracking and no cookies.",
        "Your checks are saved for 90 days. You can delete them sooner yourself.",
      ],

      "## What we save when you check a link",
      [
        "The link, without anything after a “?” or “#”. The rest of the address is saved, so please don't check private links, such as password resets or files shared only with you.",
        "The result, the reasons for it, and technical facts about the website.",
        "The date and time.",
        "A random ID made by your browser, so that [History](/history) shows only your own checks.",
        "Your answer and comment, if you tell us whether a result was right. Please leave personal details out of the comment.",
      ],
      "If you paste a whole message, your browser picks out the link. Only the link is sent to us, not the message.",
      "We use this to show you your results, and to find and fix mistakes in our checks.",

      "## Who can see a result",
      "Every result has its own web address. Anyone who has that address can open the result, for example because you shared it. It does not show who made the check, and we ask search engines not to list it.",

      "## What happens during a check",
      "Our server opens the link, not your device, so the website sees our server and not you. The full link is used for this, including the part we don't save. If a link was made only for you, its sender can notice that someone opened it.",
      "To learn a website's age, we ask public domain registries about its name. We download the scam lists to our own server, so their makers don't see what you check.",

      "## What stays in your browser",
      "Your browser stores the random ID, and your language if you switch it here. If you clear this website's data in your browser, we can no longer show you your old checks. They are still deleted after 90 days.",

      "## Your IP address",
      "We use it to limit how many checks one connection can make per minute. It stays in our server's memory and is not saved with your checks. Our hosting company may keep technical logs of its own that include it.",

      "## Companies that run our service",
      "Render runs our website and Neon stores the saved checks. Their servers may be outside your country. We don't sell your data or give it to advertisers.",

      "## Deleting your data",
      "On the [History](/history) page you can delete one check or all of them. The result's address stops working, and answers given about it are deleted too. Everything else is deleted after 90 days, or sooner if our storage is full. Our database company may keep a backup for a short time after that.",

      "## Questions and requests",
      "[Write to us](/contact) if you want to know what is saved, or want something corrected or deleted. There are no accounts, so please include the address of the result.",
      "If we change how we handle data, we will update this page and the date at the top.",
    ],
  },

  contact: {
    heading: "Contact us",
    urgent: [
      "## Lost money or shared an OTP?",
      "Don't wait for our answer. Call your bank now. In India, also call the cybercrime helpline [1930](tel:1930) or report it at [cybercrime.gov.in](https://cybercrime.gov.in).",
      "## Write to us",
    ],
    noEmail: "Our email address will be here soon.",
    loading: "Loading our email address…",
    body: [
      "Please never send us passwords, OTPs, PINs or card numbers.",

      "## A result is wrong",
      "Open the result and answer the question near the end of the page. If it is about your own website, write to us and include the address of the result.",

      "## Have a result removed",
      "If you made the check, delete it on the [History](/history) page. Otherwise write to us and include the address of the result. Our [privacy policy](/privacy) explains what we save.",

      "## Report a security problem in PhishNet",
      "Write to us and describe how to repeat it. Please don't make it public before it is fixed.",
    ],
  },
};
