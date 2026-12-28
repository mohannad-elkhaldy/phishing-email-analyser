"use strict";
// Draws the results. Text from files only ever goes in through textContent, so it cannot become code.

const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "text") node.textContent = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}
const fill = (id, ...children) => $(id).replaceChildren(...children);
const list = (tag, items) => el(tag, {}, ...items.map((text) => el("li", { text })));

function say(message, bad = false, demo = false) {
  $("status").className = bad ? "status bad" : "status";
  fill("status", demo ? el("span", { class: "demo", text: "Demo Data" }) : "", demo ? ` ${message}` : message);
}

function receipt(title, items, total, note) {
  return el("div", { class: "receipt" },
    el("h3", { text: title }),
    items.length ? el("ol", {}, ...items.map(([name, points]) => el("li", {}, el("span", { text: name }), el("span", { text: `+${points}` })))) : el("p", { text: "Nothing added points." }),
    el("p", { class: "sum" }, el("span", { text: "Total" }), el("span", { text: total })),
    el("small", { text: note }));
}

const cards = (pairs) => el("dl", { class: "cards" }, ...pairs.map(([label, value]) => el("div", {}, el("dt", { text: label }), el("dd", { text: value }))));

function bars(title, pairs, unit = "") {
  const top = Math.max(1, ...pairs.map(([, n]) => n));
  const body = pairs.length ? el("ol", { class: "bars" }, ...pairs.map(([name, n]) => {
    const fillBar = el("b");
    fillBar.style.width = `${(n / top) * 100}%`;
    return el("li", {}, el("span", {}, el("span", { text: name }), el("span", { text: `${n.toLocaleString("en")}${unit}` })), el("i", { "aria-hidden": "true" }, fillBar));
  })) : el("p", { text: "None in this file." });
  return el("div", {}, el("h3", { text: title }), body);
}

function findingCard(f) {
  return el("article", { class: `finding ${f.severity}` },
    el("header", {}, el("h3", { text: f.name }), el("span", { class: "level", text: `${f.severity} priority` })),
    el("dl", {}, ...f.facts.filter(([, v]) => v !== "" && v !== undefined).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])),
    el("h4", { text: "Why this matters" }), el("p", { text: f.why }),
    el("h4", { text: "It could be harmless" }), el("p", { text: f.benign }),
    el("h4", { text: "What to check next" }), list("ol", f.next));
}

function table(caption, columns, rows, limit = 300) {
  const shown = rows.slice(0, limit);
  return el("div", { class: "scroll", tabindex: "0", role: "region", "aria-label": caption },
    el("table", {},
      el("caption", { text: rows.length > limit ? `${caption}. Showing the first ${limit} of ${rows.length.toLocaleString("en")}.` : `${caption}: ${rows.length.toLocaleString("en")}` }),
      el("thead", {}, el("tr", {}, ...columns.map(([name]) => el("th", { scope: "col", text: name })))),
      el("tbody", {}, ...shown.map((r) => el("tr", {}, ...columns.map(([, get, wide]) => el("td", wide ? { class: "wide", text: get(r) } : { text: get(r) })))))));
}

function options(id, values) {
  const kept = $(id).value;
  fill(id, el("option", { value: "", text: "All" }), ...values.map((v) => el("option", { value: v, text: v })));
  if (values.includes(kept)) $(id).value = kept;
}

// Connects the file box, drag and drop, the demo buttons and the settings to one function.
function connectFiles(samples, settings, run) {
  let current = null;
  const go = () => {
    if (!current) return;
    try {
      const values = {};
      for (const key of Object.keys(settings)) {
        const box = $(key);
        if (box.type !== "number") { values[key] = box.value; continue; }
        const n = Number(box.value);
        if (!Number.isInteger(n) || n < Number(box.min) || n > 100000) throw new Error(`"${box.closest("label").firstChild.textContent.trim()}" must be a whole number, ${box.min} or more.`);
        values[key] = n;
      }
      say(run(current.text, values, current.name), false, current.demo);
      $("results").hidden = false;
    } catch (error) {
      $("results").hidden = true;
      say(error.message, true);
    }
  };
  const open = async (file) => {
    if (!file) return;
    current = null;
    $("results").hidden = true;
    if (/\.(evtx|pcapng?|xlsx?|zip)$/i.test(file.name)) return say(`${file.name} is not a CSV. The help section below shows how to export one.`, true);
    if (file.size > CSV_LIMIT) return say("This file is over 50 MB. Export fewer rows.", true);
    try {
      current = { text: decodeText(await file.arrayBuffer()), name: file.name, demo: false };
      go();
    } catch { say("The browser could not read this file.", true); }
  };
  $("file").addEventListener("change", (e) => open(e.target.files[0]));
  const drop = $("drop");
  for (const type of ["dragover", "dragleave", "drop"]) {
    drop.addEventListener(type, (e) => { e.preventDefault(); drop.classList.toggle("over", type === "dragover"); if (type === "drop") open(e.dataTransfer.files[0]); });
  }
  fill("samples", ...Object.keys(samples).map((name) => {
    const button = el("button", { type: "button", text: `Load ${name}` });
    button.addEventListener("click", () => { $("file").value = ""; current = { text: samples[name], name, demo: true }; go(); });
    return button;
  }));
  for (const key of Object.keys(settings)) $(key).addEventListener("change", go);
  $("reset").addEventListener("click", () => { for (const [key, value] of Object.entries(settings)) $(key).value = value; go(); });
}
