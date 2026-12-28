"use strict";
// Measures the phishing rules on folders of real emails, one email per file.
//   git clone --depth 1 https://github.com/rf-peixoto/phishing_pot            (3 GB of real phishing)
//   git clone --depth 1 https://github.com/stdlib-js/datasets-spam-assassin
//   node tests/evaluate.js phishing_pot/email datasets-spam-assassin/data/easy-ham-1
// These are real attacks. Do not open the emails or their links. Your antivirus may react.
const fs = require("fs"), path = require("path");
const { analyzeEmail, SUSPICIOUS_AT } = require("../engine.js");

const [bad, ...good] = process.argv.slice(2);
if (!good.length) { console.error("Usage: node tests/evaluate.js <phishing folder> <normal folder> [more normal folders]"); process.exit(2); }
for (const [label, folders] of [["Phishing flagged", [bad]], ["Normal wrongly flagged", good]]) {
  const files = folders.flatMap((d) => fs.readdirSync(d, { recursive: true }).map((f) => path.join(d, f))).filter((f) => /\.(eml|txt)$/.test(f));
  // phishing_pot replaced real addresses with "@pot". Without this, that edit alone would earn points.
  const hits = files.filter((f) => analyzeEmail(fs.readFileSync(f, "latin1").replaceAll("@pot", "@pot.example"), true).score >= SUSPICIOUS_AT).length;
  console.log(`${label}: ${hits} of ${files.length} (${((hits / files.length) * 100).toFixed(1)}%)`);
}
