"use strict";
const MEANING = {
  "High risk": "Several strong warning signs. Treat it as phishing unless you can prove otherwise.",
  "Suspicious": "Something does not add up. Check it another way before you act.",
  "Low risk": "Few warning signs. That does not prove it is safe.",
};
const TONE = { "High risk": "High", "Suspicious": "Medium", "Low risk": "Low" };

function advice(report) {
  const has = (word) => report.findings.some((f) => f.name.toLowerCase().includes(word));
  const steps = [];
  if (report.score >= SUSPICIOUS_AT) steps.push("Do not click its links, open its files or reply.");
  if (has("bank details") || has("boss") || has("gift cards")) steps.push("Call the person on a number you already have. Do not pay until they confirm.");
  if (has("private details") || has("sign-in code")) steps.push("If you already gave a password or code, change the password now from the real website and sign out other devices.");
  if (has("attachment")) steps.push("If you already opened the file, disconnect the computer and tell IT.");
  if (report.score >= SUSPICIOUS_AT) steps.push("Report it to IT, or with the report button in your email app, then delete it.");
  else steps.push("If it asks for money, a password or a code, check with the sender another way first.");
  if (!report.hasHeaders) steps.push("Paste the headers too. Without them, the sender cannot be checked.");
  return steps;
}

function show(input, isBytes, demo, name) {
  if (!input.trim()) { $("results").hidden = true; return say("Paste an email first.", true); }
  const report = analyzeEmail(input, isBytes);
  $("level").textContent = report.level;
  $("level").style.color = `var(--${TONE[report.level].toLowerCase()})`;
  $("meaning").textContent = MEANING[report.level];
  fill("advice", list("ol", advice(report)));
  fill("receipt", receipt("How the score adds up", report.findings.map((f) => [f.name, f.points]), `${report.score} / 100`,
    report.total > 100 ? `The points add up to ${report.total}. The score stops at 100.` : "Points show how strong the warning signs are. They are not a percentage chance."));
  fill("signs", ...(report.findings.length ? report.findings.map((f) => el("article", { class: `finding ${f.points >= 25 ? "High" : f.points >= 15 ? "Medium" : "Low"}` },
    el("header", {}, el("h3", { text: f.name }), el("span", { class: "level", text: `+${f.points} points` })),
    el("dl", {}, el("dt", { text: "Found" }), el("dd", { text: f.evidence })), el("p", { text: f.why })))
    : [el("p", { text: "None of the rules matched. Read it again yourself: were you expecting it, and does it ask for anything?" })]));
  fill("facts", cards([
    ["Sender", report.from.address.replace(/\./g, "[.]") || "not given"], ["Subject", report.subject || "not given"],
    ["SPF", report.auth.spf], ["DKIM", report.auth.dkim], ["DMARC", report.auth.dmarc],
    ["Links", report.links.length], ["Files named", report.files.length]]),
  ...(report.links.length ? [el("h3", { text: "Links, made safe to copy" }), list("ul", report.links.slice(0, 50))] : []));
  $("results").hidden = false;
  say(demo ? `${name}. Everything in it is made up.` : "Done. Nothing left this browser.", false, demo);
  $("results").scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
}

$("analyse").addEventListener("click", () => show($("email").value, false, false));
$("clear").addEventListener("click", () => { $("email").value = ""; $("file").value = ""; $("results").hidden = true; say(""); $("email").focus(); });
$("file").addEventListener("change", async (e) => {
  const file = e.target.files[0];
  if (!file) return;
  if (file.size > 25 * 1024 * 1024) return say("This file is over 25 MB.", true);
  const bytes = new Uint8Array(await file.arrayBuffer());
  $("email").value = new TextDecoder().decode(bytes).slice(0, 200000);
  let raw = "";
  for (let i = 0; i < bytes.length; i += 32768) raw += String.fromCharCode(...bytes.subarray(i, i + 32768));
  show(raw, true, false);
});
fill("samples", ...Object.entries(EMAILS).map(([name, text]) => {
  const button = el("button", { type: "button", text: name });
  button.addEventListener("click", () => { $("email").value = text; show(text, false, true, name); });
  return button;
}));
