"use strict";
const $ = (id) => document.getElementById(id),
  drafts = new Map();
let batch, selected, key;
function tune() {
  const groups = new Map(),
    hits = [];
  for (const e of batch.rows) {
    if (!e.account || e.kind === "process") continue;
    const id = JSON.stringify([e.source, e.host, e.account]),
      time = Date.parse(e.time);
    const q = (groups.get(id) || []).filter(
      (f) => time - Date.parse(f.time) <= 60000 * Number($("minutes").value),
    );
    if (e.kind === "auth_failure") q.push(e);
    else {
      const prior = q.filter((f) => Date.parse(f.time) < time);
      if (prior.length >= Number($("min").value))
        hits.push(e.host + " / " + e.account + " · " + [...prior, e].map((f) => f.id).join(" → "));
      q.length = 0;
    }
    groups.set(id, q);
  }
  $("replay").textContent =
    "Default sign-in alerts " +
    batch.alerts.filter((x) => x.rule === "SOC-AUTH-001").length +
    "   /   Trial " +
    hits.length +
    "\n" +
    (hits.join("\n") || "No matching sign-ins. Review missing evidence before closing.");
}
function draw() {
  $("rows").replaceChildren();
  for (const e of batch.rows.filter((e) =>
    $("host").checked ? e.host === selected.host : selected.evidence.includes(e.id),
  )) {
    const row = $("rows").insertRow();
    for (const v of [
      e.time.slice(11, 19),
      e.id,
      e.source,
      e.account || "Unknown",
      e.image ? e.image + " / " + e.argument_kind : e.kind.replace("_", " "),
    ])
      row.insertCell().textContent = v;
  }
}
function openFinding(i) {
  selected = batch.alerts[i];
  key = $("scenario").value + "-" + i;
  [...$("findings").children].forEach((el, j) => el.setAttribute("aria-pressed", String(i === j)));
  $("why").textContent = selected.host + " · " + selected.reason;
  $("host").checked = false;
  const draft = drafts.get(key);
  for (const f of ["decision", "facts", "action"])
    $(f).value = draft?.[f] ?? (f === "decision" ? "Needs context" : "");
  $("msg").textContent = "Reference " + selected.evidence.join(" or ") + " and assign a next step.";
  draw();
}
function start() {
  batch = SOC.analyze($("scenario").value);
  $("quality").textContent =
    batch.rows.length +
    " events · " +
    batch.duplicates +
    " duplicates · " +
    batch.quality.length +
    " collection gaps";
  $("findings").replaceChildren(
    ...batch.alerts.map((a, i) => {
      let b = document.createElement("button");
      b.textContent = a.rule + " · " + a.host + " / " + a.time.slice(11, 19);
      b.onclick = () => openFinding(i);
      return b;
    }),
  );
  openFinding(0);
  tune();
}
for (const f of ["decision", "facts", "action"])
  $(f).oninput = () =>
    drafts.set(key, {
      decision: $("decision").value,
      facts: $("facts").value,
      action: $("action").value,
    });
$("host").onchange = draw;
$("scenario").onchange = start;
$("minutes").onchange = $("min").onchange = tune;
$("save").onclick = () => {
  const d = drafts.get(key);
  if (
    !d?.action.trim() ||
    !selected.evidence.some((id) => d.facts.toUpperCase().split(/\W+/).includes(id))
  ) {
    $("msg").textContent = "Add a linked ID in facts and a next action.";
    return;
  }
  const a = document.createElement("a");
  a.download = "incident-" + key + ".txt";
  a.href = URL.createObjectURL(
    new Blob(
      [
        [
          "SOC / Training only",
          key,
          selected.rule,
          selected.host,
          selected.time,
          selected.evidence.join(", "),
          d.decision,
          d.facts,
          d.action,
          "Rule experiment",
          $("replay").textContent,
          $("min").value + " failures / " + $("minutes").value + " minutes",
        ].join("\n"),
      ],
      { type: "text/plain" },
    ),
  );
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  $("msg").textContent = "Brief prepared for handoff.";
};
start();
