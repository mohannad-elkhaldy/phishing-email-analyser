"use strict";
// Reads CSV files. Everything stays text: nothing from the file is ever run or treated as HTML.

const CSV_LIMIT = 50 * 1024 * 1024;

function decodeText(buffer) {
  const b = new Uint8Array(buffer);
  const type = b[0] === 0xff && b[1] === 0xfe ? "utf-16le" : b[0] === 0xfe && b[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(type).decode(b);
}

function splitCsv(text, delimiter) {
  const rows = [];
  let row = [], cell = "", quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c !== '"') cell += c;
      else if (text[i + 1] === '"') { cell += '"'; i++; }
      else quoted = false;
    } else if (c === '"' && cell === "") quoted = true;
    else if (c === delimiter) { row.push(cell); cell = ""; }
    else if (c === "\n") { row.push(cell); rows.push(row); row = []; cell = ""; }
    else if (c !== "\r") cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  if (quoted) throw new Error("This CSV ends in the middle of a quoted value. The file may be cut off, so export it again.");
  return rows.filter((r) => r.some((v) => v.trim() !== ""));
}

const plainName = (name) => name.toLowerCase().replace(/[^a-z0-9]/g, "");

// fields: { source: ["Source", "ip.src"], ... }   required: { source: "a Source address" }
// Returns { rows: [{source, ...}], missing: [names of optional fields that were not found] }.
function readTable(text, fields, required) {
  text = text.replace(/^\uFEFF/, "");
  if (!text.trim()) throw new Error("This file is empty.");
  if (text.includes("\0")) throw new Error("This is not a text file. Export the data as CSV and try again.");
  const top = text.slice(0, text.search(/\r?\n|$/));
  const delimiter = [",", ";", "\t"].reduce((a, b) => (top.split(b).length > top.split(a).length ? b : a));
  const [header, ...body] = splitCsv(text, delimiter);
  const names = header.map(plainName);
  const at = {};
  for (const [field, options] of Object.entries(fields)) {
    at[field] = options.map(plainName).map((o) => names.indexOf(o)).find((i) => i >= 0) ?? -1;
  }
  // Event Viewer leaves the last column, the message, without a name.
  if ("message" in fields && at.message < 0 && body.some((r) => r.length > header.length)) at.message = header.length;
  for (const [field, label] of Object.entries(required)) {
    if (at[field] < 0) throw new Error(`This CSV does not appear to have ${label} column. Columns found: ${header.join(", ").slice(0, 200)}`);
  }
  if (!body.length) throw new Error("This CSV has column names but no rows.");
  return {
    rows: body.map((r) => Object.fromEntries(Object.keys(fields).map((f) => [f, (r[at[f]] ?? "").trim()]))),
    missing: Object.keys(fields).filter((f) => at[f] < 0),
  };
}

function countBy(items, key) {
  const counts = new Map();
  for (const item of items) {
    const k = key(item);
    if (k) counts.set(k, (counts.get(k) || 0) + 1);
  }
  return [...counts].sort((a, b) => b[1] - a[1]);
}

if (typeof module !== "undefined") module.exports = { CSV_LIMIT, decodeText, splitCsv, readTable, countBy };
