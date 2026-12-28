import { ENDINGS } from "./tlds.js";

// Finds the links in what people paste, often a whole SMS. This runs in their browser: only the
// link is sent to our server, never the message.

const LETTER = "\\p{L}\\p{M}\\p{N}";
const PAGE = '[\\\\/?#][^\\s<>"\\p{Extended_Pictographic}]{0,3000}'; // up to a space or emoji
// A link that starts with http:// or https://
const FULL = `(https?:[\\\\/]+)([^\\s<>"'\\\\/?#,;()|*~।\\p{Extended_Pictographic}]{1,3000})(${PAGE})?`;
// "bit.ly/x" or "sbi.co.in", but no part of an email address
const NAME = `(?:[\\p{L}\\p{N}][${LETTER}_-]*\\.){1,20}\\p{L}[${LETTER}-]*`;
const BARE = `(^|[^${LETTER}@._\\\\/-])(${NAME})(?::\\d{1,5})?(?:${PAGE}|(?!\\.?[${LETTER}@]))`;

const INVISIBLE = /[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2069]/g;
const HOST = /\.[\p{L}\p{N}]|^\d+$|^\[/u; // not "http://wap", the start of a broken link
// Words with a full stop inside: "Ref.no#12", "Cust.id", "9.30.pm", "Pvt.Ltd", "B.Com"
const NOT_A_SITE = /^([^.]+\.(no|id)([/#]\d+)?|[\d.]+\.[ap]m|(pvt|co)\.ltd|[^.]\.[^.:/?#]+)$/i;
const OPENING = { ")": "(", "]": "[", "}": "{" };

function isEnding(name) {
  try {
    return ENDINGS.has(new URL(`http://a.${name}`).hostname.slice(2)); // भारत is xn--h2brj9c
  } catch {
    return false;
  }
}

// The website in a name, or "". In "blocked.Please" and "sbi-kyc.xyz.In case" a new sentence
// starts after the full stop: people forget the space.
function websiteIn(name) {
  const parts = name.split(".");
  const spelled = /^www$/i.test(parts[0]);
  while (parts.length > 1) {
    const last = parts.at(-1);
    if (isEnding(last) && (spelled || !/^\p{Lu}\p{Ll}+$/u.test(last))) return parts.join(".");
    parts.pop();
  }
  return "";
}

// Leaves out what belongs to the sentence around a link, such as a full stop or a bracket.
function trimEnd(link, before) {
  let kept = link;
  for (;;) {
    const last = kept.at(-1);
    const count = (sign) => kept.split(sign).length;
    const punctuation = ".,;:!?'’”»…|।॥".includes(last);
    const unopened = last in OPENING && count(last) > count(OPENING[last]);
    const formatting = "*_~".includes(last) && last === before; // *bold* in WhatsApp
    if (!punctuation && !unopened && !formatting) return kept;
    kept = kept.slice(0, -1);
  }
}

// Browsers read "\" as "/" and don't mind missing or extra slashes, so we must check that link.
function asBrowsersRead(link) {
  const [, address, rest] = link.match(/^([^?#]*)(.*)$/s);
  return address.replace(/\\/g, "/").replace(/^(https?:)\/*/i, "$1//") + rest;
}

function hostOf(link) {
  return link.replace(/^(https?:\/\/)?(www\.)?/i, "").split(/[/?#]/)[0].toLowerCase();
}

// The links in a text, the clearest first. "sure" is false for a bare name like "sbi.co.in":
// it may be the link, or the text may only mention it.
export function findLinks(text) {
  const clean = text
    .replace(INVISIBLE, "")
    .replace(/[\ufe0f\u20e3]/g, " ") // the second half of some emoji
    .replace(/\[\.\]/g, ".") // how warnings, ours too, write links that nobody should tap
    .replace(/\bhxxp/gi, "http");
  const pattern = new RegExp(`${FULL}|${BARE}`, "giu");
  const found = [];
  for (let match; (match = pattern.exec(clean)); ) {
    const [all, scheme, host, page = "", gap = "", name = ""] = match;
    let link = "";
    if (scheme) {
      const website = !page && /^[\p{L}\p{N}.-]+$/u.test(host) && websiteIn(host);
      if (HOST.test(host)) {
        link = trimEnd(scheme + (website || host) + page, clean[match.index - 1]);
      }
    } else {
      const written = trimEnd(all.slice(gap.length), gap);
      const onlyName = written.length <= name.length;
      if (NOT_A_SITE.test(written)) link = "";
      else if (onlyName) link = websiteIn(written);
      else if (isEnding(name.split(".").at(-1))) link = written;
      if (!link) pattern.lastIndex = match.index + gap.length + name.length; // look on after it
    }
    const url = asBrowsersRead(link);
    const sure = Boolean(scheme) || /^www\.|[/?#]/i.test(url);
    if (url && !found.some((other) => other.url === url)) found.push({ url, sure });
  }
  const sure = found.filter((link) => link.sure);
  const hosts = sure.map((link) => hostOf(link.url));
  return [...sure, ...found.filter((link) => !link.sure && !hosts.includes(hostOf(link.url)))];
}

// What to check: one link, or some to choose from if it isn't clear which one is meant.
export function readPasted(text) {
  const trimmed = text.trim();
  const isMessage = /\s/.test(trimmed);
  const links = findLinks(trimmed);
  if (links.length === 1 && (links[0].sure || !isMessage)) {
    return { link: links[0].url, choices: [], isMessage };
  }
  if (links.length === 0 && !isMessage) {
    return { link: asBrowsersRead(trimmed), choices: [], isMessage };
  }
  return { link: "", choices: links.map((link) => link.url), isMessage };
}
