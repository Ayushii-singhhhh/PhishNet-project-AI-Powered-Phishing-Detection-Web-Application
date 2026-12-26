import { useSyncExternalStore } from "react";

import en from "../text/en.js";
import hi from "../text/hi.js";

const TEXTS = { en, hi };
const LANGUAGES = Object.keys(TEXTS);
const CHOICE_KEY = "phishnet_language";
const listeners = new Set();

// The language to start with: the visitor's own choice, or else the one in a shared link
// (?lang=hi), or else the first one their browser asks for that we have.
function firstLanguage() {
  let chosen = null;
  try {
    chosen = localStorage.getItem(CHOICE_KEY);
  } catch {
    // Storage unavailable: go by the link and the browser.
  }
  const inLink = new URLSearchParams(window.location.search).get("lang");
  const wanted = [chosen, inLink, ...navigator.languages.map((l) => l.split("-")[0])];
  return wanted.find((l) => LANGUAGES.includes(l)) || "en";
}

// Both change when the visitor switches. Read t while drawing, never at the top of a file.
export let language = firstLanguage();
export let t = TEXTS[language];
document.documentElement.lang = language;

export function setLanguage(next) {
  language = next;
  t = TEXTS[next];
  document.documentElement.lang = next;
  try {
    localStorage.setItem(CHOICE_KEY, next);
  } catch {
    // The choice lasts until the page is closed.
  }
  listeners.forEach((redraw) => redraw());
}

function subscribe(redraw) {
  listeners.add(redraw);
  return () => listeners.delete(redraw);
}

// Draws a component, and everything in it, again when the language changes.
export function useLanguage() {
  return useSyncExternalStore(subscribe, () => language);
}
