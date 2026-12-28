"use strict";
// The phishing rules. Text in, report out. It never opens a link or goes online.

const HIGH_AT = 60, SUSPICIOUS_AT = 25;

const BRANDS = {
  adcb: ["adcb.com"], amazon: ["amazon.com", "amazon.ae"], apple: ["apple.com", "icloud.com"], aramex: ["aramex.com"],
  "booking.com": ["booking.com"], coinbase: ["coinbase.com"], dewa: ["dewa.gov.ae"], dhl: ["dhl.com"],
  "dubai police": ["dubaipolice.gov.ae"], "emirates nbd": ["emiratesnbd.com"], "emirates post": ["emiratespost.ae", "7x.ae"],
  etisalat: ["etisalat.ae", "eand.com"], facebook: ["facebook.com", "facebookmail.com", "meta.com"], fedex: ["fedex.com"],
  icloud: ["icloud.com", "apple.com"], instagram: ["instagram.com", "facebookmail.com"], ledger: ["ledger.com"],
  linkedin: ["linkedin.com"], mastercard: ["mastercard.com"], mcafee: ["mcafee.com"], metamask: ["metamask.io"],
  microsoft: ["microsoft.com", "microsoftonline.com", "office.com", "outlook.com", "live.com"], netflix: ["netflix.com"],
  noon: ["noon.com"], norton: ["norton.com", "nortonlifelock.com"], paypal: ["paypal.com"], salik: ["salik.ae"],
  "trust wallet": ["trustwallet.com"], ups: ["ups.com"], visa: ["visa.com"], whatsapp: ["whatsapp.com", "facebookmail.com"],
};
// A short list, not the full public suffix list.
const TWO_PART = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "co.in", "co.za", "com.br", "co.ae",
  "gov.ae", "ac.ae", "net.ae", "org.ae", "com.sa", "gov.sa", "com.eg", "com.jo", "gov.jo"]);
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly", "cutt.ly", "rb.gy", "shorturl.at"]);
const THROWAWAY = [".onmicrosoft.com", ".firebaseapp.com", ".web.app", ".gserviceaccount.com"];
const FREE_HOSTING = [".run.app", ".web.app", ".firebaseapp.com", ".cloudfunctions.net", ".blogspot.com", ".pages.dev",
  ".workers.dev", ".r2.dev", ".vercel.app", ".netlify.app", ".github.io", ".weebly.com", ".wixsite.com", ".glitch.me",
  ".herokuapp.com", ".storage.googleapis.com", ".s3.amazonaws.com", ".blob.core.windows.net"];
const RUNNABLE = "exe|scr|js|jse|vbs|vbe|wsf|hta|bat|cmd|ps1|msi|com|pif|lnk|iso|img|vhd|jar|html|htm|svg|docm|xlsm|pptm|one";
const DISGUISE = /\.(pdf|docx?|xlsx?|jpg|png|txt)\.\w+$/i;

// Wording rules: [points, name, pattern, why it matters]. English and Arabic. Weak alone, so points are low.
const WORDING = [
  [10, "Pressure to act fast", /\burgent(?:ly)?\b|\bimmediately\b|within \d+ (?:hours?|minutes?)|final (?:notice|warning|reminder)|act now|before (?:close of business|end of (?:the )?day)|عاجل|فور[ااً]+|خلال \d+ ساع[ةه]/i,
    "Rushing you leaves less time to check."],
  [15, "Threat to close or block an account", /(?:account|mailbox|access|card|service)s? (?:will|has|have|may|is|are|was)(?: be| been| being)? (?:suspended|locked|closed|limited|disabled|deactivated|blocked|terminated)|سيتم (?:إيقاف|ايقاف|إغلاق|اغلاق|تعليق|حظر)/i,
    "Fear of losing an account is a common hook."],
  [15, "Asks for private details", /(?:confirm|verify|update|enter|validate|provide|send|share)(?: us)?(?: with)? (?:your |the )?(?:\w+ ){0,2}(?:password|passcode|pin|card|bank|payment|identity|account|login|credentials)|(?:تأكيد|تاكيد|تحديث|أدخل|ادخل) (?:\S+ ){0,2}(?:كلمة|بطاق|حساب|بيانات|رمز)/i,
    "Real companies do not ask for passwords or card details by email."],
  [20, "Asks for a sign-in code", /(?:send|share|forward|reply with|provide|enter|confirm|give)\W+(?:\w+\W+){0,4}(?:verification|security|authentication|one.time|otp|mfa|2fa|6.digit)(?:\W+\w+)?\W+(?:code|pin|password)|(?:send|share|reply with)\W+(?:\w+\W+){0,3}otp\b|(?:أرسل|ارسل|شارك) (?:\S+ ){0,2}رمز/i,
    "A sign-in code lets someone else into your account."],
  [20, "Asks for gift cards or an unusual payment", /(?:buy|purchase|get|send|pick up)\W+(?:\w+\W+){0,5}gift ?cards?|(?:pay|send|transfer)(?: \w+){0,3} (?:in|with|using|via|by|to)(?: \w+)? (?:bitcoin|btc|crypto(?:currency)?|usdt|western union)\b/i,
    "These payments are hard to trace or get back."],
  [25, "Wants bank details changed", /(?:new|updated?|changed?|revised)\W+(?:\w+\W+){0,3}(?:bank(?:ing)?|account|iban|payment) (?:details|account|information|instructions)|bank (?:details|account) (?:has|have) changed|(?:تغيير|تحديث) (?:\S+ ){0,2}(?:البنك|الآيبان|الحساب البنكي)/i,
    "Changing where money goes is how invoice fraud works. Call the company on a number you already have."],
  [20, "Asks you to turn on macros", /enable (?:the )?(?:macros?|editing|content)|turn on macros?/i,
    "Macros can run code from a document."],
  [5, "Mentions an invoice or payment due", /\b(?:overdue|unpaid|outstanding|attached|pending) (?:invoice|payment|balance)|invoice (?:is )?(?:attached|overdue)|فاتورة/i,
    "Normal at work, but worth checking if you did not expect it."],
  [10, "Speaks as a boss who cannot talk", /are you (?:at your desk|available|free)\b[^.]{0,60}\?|(?:i am|i'm) in a meeting|(?:cannot|can't|unable to) (?:take|talk|answer)[^.]{0,20}(?:calls?|phone|talk)|keep this (?:confidential|between us)/i,
    "Pretending to be a busy manager stops you from checking by phone."],
  [15, "Offers a prize or gift", /free spins?|you(?:'ve| have) (?:won|been (?:selected|chosen))|claim (?:your|now)|(?:welcome|deposit|casino) bonus|lottery|jackpot|unclaimed|free gift|ربحت|جائز[ةه]|مبروك|هدي[ةه] مجاني[ةه]/i,
    "Prizes you did not enter for are usually bait."],
];
const HIDDEN = /[\u00ad\u200b\u2060\ufeff]|(?<=[A-Za-z])[\u200c\u200d](?=[A-Za-z])/g;
const URL_TEXT = /https?:\/\/[^\s<>"'\])]+/gi;
const DOMAIN_TEXT = /^(?:https?:\/\/)?((?:[\w-]+\.)+[a-z]{2,})(?:[/:?#].*)?$/i;

// ---- Reading the email -------------------------------------------------------------------------

const latin1 = (text) => Uint8Array.from(text, (c) => c.charCodeAt(0) & 255);
const toBinary = (text) => { // so pasted Arabic survives the byte-level decoding below
  let out = "";
  for (const b of new TextEncoder().encode(text)) out += String.fromCharCode(b);
  return out;
};
function decodeBytes(bytes, charset) {
  try { return new TextDecoder(charset || "utf-8").decode(bytes); } catch { return new TextDecoder().decode(bytes); }
}
function unBase64(text) {
  const clean = text.replace(/[^A-Za-z0-9+/]/g, "");
  try { return atob(clean.slice(0, clean.length - (clean.length % 4 === 1 ? 1 : 0))); } catch { return ""; }
}
const unQuoted = (text) => text.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));

function decodeHeader(value) {
  const joined = value.replace(/(=\?[^?]+\?[bq]\?[^?]*\?=)\s+(?==\?)/gi, "$1");
  if (!/=\?[^?]+\?[bq]\?/i.test(joined)) return decodeBytes(latin1(joined));
  return joined.replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (_, charset, kind, data) =>
    decodeBytes(latin1(kind.toLowerCase() === "b" ? unBase64(data) : unQuoted(data.replace(/_/g, " "))), charset));
}

function splitMessage(raw) {
  const text = raw.replace(/\r\n?/g, "\n").replace(/^\n+/, "");
  const end = text.search(/\n\n|$(?![\s\S])/);
  const lines = text.slice(0, end).replace(/\n[ \t]+/g, " ").split("\n");
  const headers = lines.map((l) => /^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$/.exec(l)).filter(Boolean).map((m) => [m[1].toLowerCase(), m[2]]);
  return { headers, body: text.slice(end + 2) };
}
const first = (headers, name) => (headers.find(([k]) => k === name) || ["", ""])[1];
const param = (value, name) => (new RegExp(`\\b${name}\\*?=(?:"([^"]*)"|([^;\\s]*))`, "i").exec(value) || []).slice(1).find(Boolean) || "";

function readParts(headers, body, out, depth = 0) {
  const type = first(headers, "content-type") || "text/plain";
  const boundary = param(type, "boundary");
  if (/^multipart\//i.test(type) && boundary && depth < 10) {
    for (const piece of `\n${body}`.split(`\n--${boundary}`).slice(1)) {
      if (piece.startsWith("--")) break;
      const part = splitMessage(piece.replace(/^[ \t]*\n/, ""));
      const plain = piece.replace(/^[ \t]*/, "").startsWith("\n\n");
      readParts(plain ? [] : part.headers, plain ? piece.trimStart() : part.body, out, depth + 1);
    }
    return;
  }
  const name = decodeHeader(param(first(headers, "content-disposition"), "filename") || param(type, "name"));
  if (name) { out.files.push({ name, attached: true }); return; }
  if (!/^text\/(plain|html)/i.test(type)) return;
  const encoding = first(headers, "content-transfer-encoding").trim().toLowerCase();
  const data = encoding === "base64" ? unBase64(body) : encoding === "quoted-printable" ? unQuoted(body) : body;
  const text = decodeBytes(latin1(data), param(type, "charset"));
  if (/^text\/html/i.test(type) || /<(?:html|body|a\s+href|table)\b/i.test(text)) readHtml(text, out);
  else readPlain(text, out);
}

function entities(text) {
  const named = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", shy: "\u00ad", zwnj: "\u200c", zwj: "\u200d" };
  return text.replace(/&(?:#x([0-9a-f]{1,6})|#(\d{1,7})|(\w{2,5}));/gi, (all, hex, dec, name) => {
    const code = hex ? parseInt(hex, 16) : Number(dec);
    return name ? named[name.toLowerCase()] ?? all : code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "";
  });
}

function readHtml(html, out) {
  html = html.replace(/<!--[\s\S]*?(?:-->|$)/g, "").replace(/<(style|script)\b[\s\S]*?(?:<\/\1\s*>|$)/gi, " ");
  out.forms += (html.match(/<form\b/gi) || []).length;
  let open = null;
  const close = () => { if (open) out.links.push([open.url, open.words.replace(/\s+/g, " ").trim()]); open = null; };
  for (const [, tag, words] of html.matchAll(/(<[^>]*>)|([^<]+|<)/g)) {
    if (words !== undefined) {
      const plain = entities(words);
      out.text += plain;
      if (open) open.words += plain;
    } else if (/^<a\b/i.test(tag)) {
      close();
      const href = /\shref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(tag);
      open = { url: entities((href || []).slice(1).find(Boolean) || "").trim(), words: "" };
    } else if (/^<\/a\b/i.test(tag)) close();
    else if (/^<\/?(?:p|div|br|td|tr|li|h\d)\b/i.test(tag)) out.text += "\n";
  }
  close();
  out.text += "\n";
}

function readPlain(text, out) {
  out.text += `${text}\n`;
  for (const [, words, url] of text.matchAll(/\[([^\]\n]{1,200})\]\((https?:\/\/[^\s)]+)\)/gi)) out.links.push([url, words]);
  for (const url of text.match(URL_TEXT) || []) out.links.push([url.replace(/[.,;:!?]+$/, ""), ""]);
  for (const name of text.match(new RegExp(`(?<![\\w./@-])[\\w-]+(?:[.][\\w-]+)*\\.(?:${RUNNABLE})\\b(?![./\\w])`, "gi")) || []) {
    if (!/\.(?:com|one|html?)$/i.test(name)) out.files.push({ name, attached: false }); // those are usually websites in plain text
  }
}

// ---- Small helpers -----------------------------------------------------------------------------

function hostOf(url) { try { return new URL(url).hostname.toLowerCase().replace(/^\[|\]$/g, ""); } catch { return ""; } }
function baseDomain(host) {
  const parts = host.toLowerCase().replace(/^\.+|\.+$/g, "").split(".");
  return parts.slice(TWO_PART.has(parts.slice(-2).join(".")) ? -3 : -2).join(".");
}
const isIp = (host) => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || (host.includes(":") && /^[\da-f:.]+$/i.test(host));
// https://a.b becomes hxxps://a[.]b, so nobody can click it by accident.
const defang = (text) => text.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
function unwrap(url) { // Outlook hides the real link inside its own address
  if (!hostOf(url).endsWith(".safelinks.protection.outlook.com")) return url;
  return new URL(url).searchParams.get("url") || url;
}
function looksRandom(domain) {
  const label = domain.split(".")[0];
  const switches = (label.match(/[a-z]\d|\d[a-z]/g) || []).length;
  return label.length >= 12 && (switches >= 3 || /[bcdfghjklmnpqrstvwxz]{7}/.test(label));
}
function readAddress(value) {
  const address = (/<([^<>\s]*@[^<>\s]+)>/.exec(value) || /([^\s<>",;]+@[^\s<>",;]+)/.exec(value) || [])[1] || "";
  const name = value.replace(/<[^>]*>/g, "").replace(/^\s*"?|"?\s*$/g, "").trim();
  return { name: name === address ? "" : name, address: address.toLowerCase(), domain: address ? baseDomain(address.split("@").pop()) : "" };
}

// ---- The rules ---------------------------------------------------------------------------------

function analyzeEmail(input, isBytes = false) {
  const raw = isBytes ? input : toBinary(input);
  let { headers, body } = splitMessage(raw);
  const known = ["from", "subject", "to", "received", "reply-to", "return-path", "authentication-results", "mime-version", "content-type"];
  const hasHeaders = headers.some(([k]) => known.includes(k));
  if (!hasHeaders) { headers = []; body = raw; }
  const mail = { text: "", links: [], files: [], forms: 0 };
  readParts(headers, body, mail);
  const links = [...new Map(mail.links.map(([u, w]) => [`${unwrap(u)}\n${w}`, [unwrap(u), w]])).values()];
  const files = [...new Map(mail.files.map((f) => [f.name, f])).values()];
  const subject = decodeHeader(first(headers, "subject"));
  const from = readAddress(decodeHeader(first(headers, "from")));
  const reply = readAddress(first(headers, "reply-to")).domain;
  const bounce = readAddress(first(headers, "return-path")).domain;
  const findings = [];
  const add = (points, name, evidence, why) => findings.push({ points, name, evidence, why });

  // 1. The checks made by the receiving mail server. Only the top header counts: a sender can fake lower ones.
  const results = first(headers, "authentication-results").toLowerCase();
  const auth = {};
  for (const check of ["spf", "dkim", "dmarc"]) auth[check] = (new RegExp(`\\b${check}\\s*=\\s*(\\w+)`).exec(results) || [])[1] || "not given";
  if (auth.dmarc === "fail") add(35, "DMARC failed", "dmarc=fail", "The From address may be forged.");
  if (/^(soft)?fail$/.test(auth.spf)) add(15, "SPF failed", `spf=${auth.spf}`, "That server is not allowed to send for the domain.");
  if (auth.dkim === "fail") add(15, "DKIM failed", "dkim=fail", "The signature does not match, so the email may have been changed or forged.");
  if (results && !Object.values(auth).includes("pass")) add(20, "Nothing proves the sender", "SPF, DKIM and DMARC did not pass", "Most real companies pass at least one.");

  // 2. The sender
  if (first(headers, "from")) {
    if (!from.address) add(20, "No usable sender address", "The From line has no address", "Real mail has one.");
    else if (!/^(?:[\w-]+\.)+[^\W\d][\w-]+$/.test(from.domain)) add(30, "Impossible sender address", defang(from.domain), "This cannot be a real domain name.");
    else if (looksRandom(from.domain)) add(20, "Machine-made sender name", defang(from.domain), "Nobody would choose this name for a business.");
    if (THROWAWAY.some((end) => `.${from.address.split("@").pop()}`.endsWith(end))) add(25, "Throwaway sender", defang(from.address), "Anyone can get this kind of address for free in minutes.");
    const shown = /[\w.+-]+@((?:[\w-]+\.)+[a-z]{2,})/i.exec(from.name);
    if (shown && baseDomain(shown[1]) !== from.domain) add(30, "Name shows a different address", defang(shown[0]), `The email really came from ${defang(from.address)}.`);
    if (reply && from.domain && reply !== from.domain) add(15, "Replies go somewhere else", `Reply-To ${defang(reply)}, From ${defang(from.domain)}`, "Your answer would reach another person.");
    if (bounce && from.domain && bounce !== from.domain) add(5, "Different return address", `Return-Path ${defang(bounce)}`, "Also normal for newsletters.");
  }

  // 3. Borrowed names
  const hosts = [...new Set(links.map(([u]) => hostOf(u)).filter(Boolean))].sort();
  for (const [brand, domains] of Object.entries(BRANDS)) {
    const word = new RegExp(`(?<![\\p{L}\\p{N}_])${brand.replace(".", "\\.")}(?![\\p{L}\\p{N}_])`, "iu");
    if (from.address && !domains.includes(from.domain) && word.test(from.name)) add(35, "Pretends to be a known company", `"${from.name}" writes from ${defang(from.domain)}`, `${brand} does not use that domain.`);
    const squashed = brand.replace(/ /g, "");
    for (const host of hosts) {
      if (squashed.length > 4 && host.replace(/-/g, "").includes(squashed) && !domains.includes(baseDomain(host))) add(30, "Lookalike link", defang(host), `It uses the name "${brand}" but is not its website.`);
    }
  }

  // 4. Links
  const seen = new Map(); // same problem in many links counts once
  const once = (points, name, evidence, why) => seen.set(name + evidence, [points, name, evidence, why]);
  for (const [url, words] of links) {
    const host = hostOf(url), shown = DOMAIN_TEXT.exec(words);
    if (/^(data|javascript):/i.test(url)) once(30, "Link runs code", url.slice(0, 40), "It does not open a page.");
    if (!host) continue;
    if (shown && baseDomain(shown[1]) !== baseDomain(host)) once(40, "Link text lies", `Shows ${defang(shown[1])}, opens ${defang(host)}`, "The words and the real address do not match.");
    if (isIp(host)) once(25, "Link to a bare IP address", defang(host), "Real companies use a name, not numbers.");
    if (SHORTENERS.has(baseDomain(host))) once(10, "Shortened link", defang(url), "You cannot see where it goes.");
    if (FREE_HOSTING.some((end) => `.${host}`.endsWith(end))) once(15, "Page on free hosting", defang(host), "Anyone can make a page there.");
    if (!isIp(host) && looksRandom(baseDomain(host))) once(10, "Machine-made link name", defang(baseDomain(host)), "Often bought in bulk and thrown away.");
    if (host.includes("xn--")) once(25, "Lookalike letters in a link", defang(host), "Special letters can copy a real name.");
  }
  const grouped = new Map();
  for (const [points, name, evidence, why] of seen.values()) {
    if (grouped.has(name)) grouped.get(name).evidence += `; ${evidence}`;
    else grouped.set(name, { points, name, evidence, why });
  }
  for (const f of grouped.values()) add(f.points, f.name, f.evidence.slice(0, 300), f.why);
  if (mail.forms) add(25, "Form inside the email", "The email has boxes to type in", "Real companies send you to their website instead.");

  // 5. Attachments
  for (const file of files) {
    if (!new RegExp(`\\.(?:${RUNNABLE})$`, "i").test(file.name)) continue;
    if (!file.attached) { add(10, "Names a program file", file.name, "The text mentions a file that can run code."); continue; }
    add(35, "Attachment that can run code", file.name, "Do not open it.");
    if (DISGUISE.test(file.name)) add(25, "Disguised attachment", file.name, "Two endings make a program look like a document.");
  }

  // 6. Wording
  const typed = `${subject}\n${mail.text}`;
  if ((typed.match(HIDDEN) || []).length >= 5) add(20, "Hidden characters in the text", "Invisible characters split the words", "A trick to get past spam filters.");
  const words = `${from.name}\n${typed}`.replace(HIDDEN, "").replace(/[ \t]+/g, " ");
  for (const [points, name, pattern, why] of WORDING) {
    const hit = pattern.exec(words);
    if (hit) add(points, name, `"${hit[0].replace(/\s+/g, " ").slice(0, 90)}"`, why);
  }

  findings.sort((a, b) => b.points - a.points);
  const total = findings.reduce((sum, f) => sum + f.points, 0);
  const score = Math.min(100, total);
  return {
    score, total, level: score >= HIGH_AT ? "High risk" : score >= SUSPICIOUS_AT ? "Suspicious" : "Low risk", findings, auth, hasHeaders,
    subject, from, files: files.map((f) => f.name), links: [...new Set(links.map(([u]) => u).filter((u) => /^https?:/i.test(u)))].map(defang),
  };
}

if (typeof module !== "undefined") module.exports = { analyzeEmail, baseDomain, SUSPICIOUS_AT, HIGH_AT };
