"use strict";
// Run with Node 20 or newer:  node --test tests/tools.test.js
const test = require("node:test"), assert = require("node:assert"), fs = require("fs"), path = require("path");
const { analyzeEmail } = require("../engine.js");
const { EMAILS } = require("../samples.js");
const signs = (email) => analyzeEmail(email).findings.map((f) => f.name);

test("Phishing: samples land where they should", () => {
  const level = Object.fromEntries(Object.entries(EMAILS).map(([k, v]) => [k, analyzeEmail(v).level]));
  assert.deepEqual(level, { "Obvious phishing": "High risk", "Careful phishing": "High risk", "Fake Microsoft 365 warning": "High risk", "Fake parcel": "Suspicious", "Fake invoice from a boss": "Suspicious", "Normal email": "Low risk" });
});

test("Phishing: each kind of trick", () => {
  assert.ok(signs('Content-Type: text/html\nSubject: x\n\n<a href="https://b.example">https://a.example/x</a>').includes("Link text lies"));
  assert.ok(!signs('Content-Type: text/html\nSubject: x\n\n<a href="https://www.a.example">a.example</a>').includes("Link text lies"));
  assert.ok(signs("http://paypal.com@203.0.113.5/x").includes("Link to a bare IP address"));
  assert.ok(signs("https://na01.safelinks.protection.outlook.com/?url=http%3A%2F%2F203.0.113.5%2Fx").includes("Link to a bare IP address"));
  assert.ok(signs('From: "help@bank.example" <a@site.example>\n\nhi').includes("Name shows a different address"));
  assert.ok(!signs('From: "Pineapple Cafe" <a@cafe.example>\n\nhi').includes("Pretends to be a known company"));
  assert.ok(signs("Please enable macros to see it").includes("Asks you to turn on macros"));
  assert.ok(signs("Subject: x\nAuthentication-Results: mx; dmarc=fail\nAuthentication-Results: fake; dmarc=pass\n\nhi").includes("DMARC failed"));
  assert.ok(signs("Con\u200bfirm yo\u200bur pass\u200bword n\u200bow ple\u200base").includes("Asks for private details"));
});

test("Phishing: reads encoded parts and attachments", () => {
  const body = Buffer.from("Verify your password").toString("base64");
  const mail = `Subject: =?utf-8?B?${Buffer.from("عاجل").toString("base64")}?=\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n--b\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n${body}\n--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="bill.pdf.exe"\n\nAAAA\n--b--\n`;
  const report = analyzeEmail(mail);
  assert.equal(report.subject, "عاجل");
  for (const name of ["Asks for private details", "Disguised attachment", "Attachment that can run code"]) assert.ok(report.findings.some((f) => f.name === name), name);
  for (const junk of ["\0\0", "From: <<<>>>\nContent-Type: multipart/x; boundary=\n\n--", "<a href='http://[bad'>x", "&#99999999;"]) analyzeEmail(junk);
});

test("Page: no outside files, no HTML from data, nothing sent", () => {
  const read = (f) => fs.readFileSync(path.join(__dirname, "..", f), "utf8");
  assert.match(read("index.html"), /default-src 'none'/);
  assert.doesNotMatch(read("index.html"), /(?:src=|<link[^>]*href=)"(?:https?:)?\/\//);
  for (const f of ["app.js", "engine.js", "ui.js", "csv.js"]) {
    assert.doesNotMatch(read(f), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function|\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|localStorage/, f);
  }
});
