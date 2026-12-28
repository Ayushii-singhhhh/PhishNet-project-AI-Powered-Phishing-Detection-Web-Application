// Run with "npm test". Finds texts that one language has and the other does not.
import assert from "node:assert/strict";
import { test } from "node:test";

import en from "./en.js";
import hi from "./hi.js";

// Calls check(path, english, hindi) for every text, and every function that makes one.
function compare(english, hindi, check, path = "") {
  assert.deepEqual(Object.keys(hindi), Object.keys(english), `entries of ${path || "the files"}`);
  for (const key of Object.keys(english)) {
    const here = path ? `${path}.${key}` : key;
    assert.equal(typeof hindi[key], typeof english[key], here);
    if (typeof english[key] === "object") compare(english[key], hindi[key], check, here);
    else check(here, english[key], hindi[key]);
  }
}

test("both languages have the same entries", () => compare(en, hi, () => {}));

test("every Hindi text is in Hindi", () => {
  compare(en, hi, (path, english, hindi) => {
    if (path !== "locale") assert.match(String(hindi), /[\u0900-\u097f]/, path);
  });
});

test("links lead to the same pages", () => {
  const pages = (text) => [...String(text).matchAll(/\]\((.+?)\)/g)].map((m) => m[1]).sort();
  compare(en, hi, (path, english, hindi) => {
    assert.deepEqual(pages(hindi), pages(english), path);
  });
});

// Facts whose value is their own name: a text that uses f.brand then contains <brand>.
function named(known) {
  return new Proxy(known, { get: (all, name) => (name in all ? all[name] : `<${name}>`) });
}

const FINDINGS = [
  named({ level: "bad" }),
  named({ level: "good", password: false, shortened: false, brand: "", source: "" }),
].map((facts) => [facts, facts, "<website>", "<age>", "<issuer>"]);

test("both languages mention the same facts", () => {
  const facts = (text) => [...new Set(String(text).match(/<\w+>/g))].sort();
  compare(en, hi, (path, english, hindi) => {
    if (typeof english !== "function" || path === "sentence") return;
    const calls = path.startsWith("findings.") ? FINDINGS : [["<first>", "<second>", "<third>"]];
    for (const args of calls) {
      assert.deepEqual(facts(hindi(...args)), facts(english(...args)), path);
    }
  });
});

test("reasons become one sentence", () => {
  assert.equal(en.sentence(["it is new"]), "It is new.");
  assert.equal(en.sentence(["it is new", "it hides"]), "It is new and it hides.");
  assert.equal(en.sentence(["it is new", "it hides", "it asks"]), "It is new, it hides, and it asks.");
  assert.equal(hi.sentence(["यह नई है"]), "यह नई है।");
  assert.equal(hi.sentence(["यह नई है", "यह छिपाता है", "यह माँगता है"]), "यह नई है, यह छिपाता है और यह माँगता है।");
});
