// Run with "npm test". The messages are made up, but written like real ones.
import assert from "node:assert/strict";
import { test } from "node:test";

import { readPasted } from "./links.js";

// One clear link: it goes into the box by itself.
const ONE_LINK = {
  "Dear customer, your SBI YONO account is blocked today. Update PAN http://sbi-kyc.xyz/pan":
    "http://sbi-kyc.xyz/pan",
  "HDFC: KYC expired.\nClick https://bit.ly/3xYzAb.\n-Team HDFC": "https://bit.ly/3xYzAb",
  "Your parcel is on hold. Pay Rs.25 at indiapost-in.top/track now": "indiapost-in.top/track",
  "आपका बिजली कनेक्शन आज रात कट जाएगा। यहाँ देखें: https://bijli-bill.top/pay।":
    "https://bijli-bill.top/pay",
  "Win a car!! 👉https://win-car.shop/a1👈 Forward to 10 friends": "https://win-car.shop/a1",
  "🎁www.free-gift.icu🎁 Only today": "www.free-gift.icu",
  "*https://bold.example.com* is what they sent": "https://bold.example.com",
  "They sent (https://example.com/a_(b)) to me": "https://example.com/a_(b)",
  'He wrote "https://example.com/x", is it real?': "https://example.com/x",
  "Call me at my.name@example.com or see https://example.org": "https://example.org",
  "Ref.no#4512 Cust.id 88, XYZ Pvt.Ltd, 9.30.pm: https://example.com/bill":
    "https://example.com/bill",
  "Amazon.in order shipped. Track: https://www.amazon.in/track": "https://www.amazon.in/track",
  "Same link twice: https://example.com/a and https://example.com/a": "https://example.com/a",
  "Open http://sbi-kyc.com.Regards SBI": "http://sbi-kyc.com",
  "Old site http://192.168.1.1/admin here": "http://192.168.1.1/admin",
  "Warning: hxxps://sbi-kyc[.]xyz/pan is fake": "https://sbi-kyc.xyz/pan",
  "Go to evil.top/?next=https://www.google.com now": "evil.top/?next=https://www.google.com",
};

for (const [message, link] of Object.entries(ONE_LINK)) {
  test(`one link: ${message.slice(0, 50)}`, () => {
    assert.deepEqual(readPasted(message), { link, choices: [], isMessage: true });
  });
}

// Not clear which link is meant: people choose. The clearest come first.
const CHOICES = {
  "Prize at amazn-gift.top today. Official site: https://www.amazon.in": [
    "https://www.amazon.in",
    "amazn-gift.top",
  ],
  "Visit https://www.sbi.co.in or http://sbi-kyc.xyz/a": [
    "https://www.sbi.co.in",
    "http://sbi-kyc.xyz/a",
  ],
  "Update KYC at sbi-kyc.xyz today": ["sbi-kyc.xyz"],
  "Is it sbi.co.in?": ["sbi.co.in"],
  "KYC pending at sbi-kyc.xyz.In case of doubt call us": ["sbi-kyc.xyz"],
  "Sites: a-one.com,b-two.com": ["a-one.com", "b-two.com"],
};

for (const [message, choices] of Object.entries(CHOICES)) {
  test(`to choose: ${message.slice(0, 50)}`, () => {
    assert.deepEqual(readPasted(message), { link: "", choices, isMessage: true });
  });
}

const NO_LINK = [
  "Electricity will be cut at 9.30.pm tonight. Call officer 98xxxxxx10",
  "Your a/c no.XX1234 is debited by Rs.500.00 on 31.12.2026. Not you? Call 1930",
  "Dear Customer.Your card is blocked.Please call us",
  "Send your OTP to care@example.com or pay raj@upi",
  "B.Com and B.Tech freshers wanted, XYZ PVT.LTD",
  "Install KYC_Update.apk and open Invoice.pdf",
  "the link was cut off: http://wap",
  "Write to www.google.com@example.com or first.last.in@example.com",
];

for (const message of NO_LINK) {
  test(`no link: ${message.slice(0, 50)}`, () => {
    assert.deepEqual(readPasted(message), { link: "", choices: [], isMessage: true });
  });
}

// Without spaces it is a link, not a message. Our server says what is wrong with it, if anything.
const ALONE = {
  "https://example.com/login": "https://example.com/login",
  " example.com ": "example.com",
  "https://example.com/a.": "https://example.com/a",
  "KYC:https://example.com/a": "https://example.com/a",
  "sbi-kyc[.]xyz": "sbi-kyc.xyz",
  "https://भारत.भारत/": "https://भारत.भारत/",
  "https://www.google.com@evil.top/": "https://www.google.com@evil.top/",
  "www.google.com@evil.top": "www.google.com@evil.top",
  "javascript:alert(1)": "javascript:alert(1)",
  "not-a-site": "not-a-site",
  "": "",
};

for (const [typed, link] of Object.entries(ALONE)) {
  test(`alone: ${typed}`, () => {
    assert.deepEqual(readPasted(typed), { link, choices: [], isMessage: false });
  });
}

test("a link is read the way browsers read it", () => {
  for (const typed of [
    "https://evil.top\\@www.google.com/login",
    "https:\\\\evil.top\\@www.google.com/login",
    "https:/evil.top/@www.google.com/login",
    "https:////evil.top/@www.google.com/login",
  ]) {
    const { link } = readPasted(typed);
    assert.equal(link, "https://evil.top/@www.google.com/login", typed);
    assert.equal(new URL(link).hostname, new URL(typed).hostname, typed);
  }
  assert.equal(readPasted("https://example.com/?a=\\b").link, "https://example.com/?a=\\b");
});

test("a link that is too long stays too long, so people hear about it", () => {
  for (const start of ["https://example.com/", "example.com/"]) {
    assert.ok(readPasted(start + "a".repeat(5000)).link.length > 2048, start);
  }
});

test("invisible letters can't hide a link", () => {
  assert.equal(readPasted("Open https://evil\u200b.top/\u202ea now").link, "https://evil.top/a");
});

test("nasty texts don't freeze the page", () => {
  const n = 100_000;
  const started = performance.now();
  for (const text of ["a.".repeat(n), `https://x.com/${")".repeat(n)}`, "https:".repeat(n), "𝐚.𝐛 ".repeat(n / 10)]) {
    readPasted(text);
  }
  assert.ok(performance.now() - started < 3000);
});
