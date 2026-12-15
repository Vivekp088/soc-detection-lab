"use strict";
const $ = id => document.getElementById(id);
let report = null, notes = new Map(), selected = null;
const tell = text => { $("status").textContent = text; };
function render() {
  const {cases, counts, validation:v} = report;
  $("total").textContent = cases.length;
  $("review").textContent = counts.review;
  $("unknown").textContent = counts.unknown;
  $("accuracy").textContent = v.labeled ? v.matches + "/" + v.labeled : "N/A";
  $("comparison").textContent = v.labeled ? "Baseline: " + v.baseline_matches + "/" + v.labeled + " matched. Revised rule: " + v.matches + "/" + v.labeled + " matched." : "No expected labels supplied; validation agreement unavailable.";
  const filter = $("filter").value;
  $("rows").replaceChildren();
  for (const row of cases.filter(x => filter === "all" || filter === x.actual)) {
    const tr = document.createElement("tr"), first = document.createElement("td");
    const b = document.createElement("button"); b.textContent = row.id;
    b.addEventListener("click", () => openCase(row.id)); first.append(b); tr.append(first);
    for (const value of [row.image ?? "Missing", row.actual, row.reason, notes.get(row.id)?.disposition ?? "Open"]) {
      const td = document.createElement("td"); td.textContent = value; tr.append(td);
    }
    $("rows").append(tr);
  }
}
function openCase(id) {
  selected = id;
  const row = report.cases.find(x => x.id === id), note = notes.get(id);
  $("selected").textContent = row.id + " / " + row.actual + " / " + row.reason;
  $("editor").disabled = false;
  $("disposition").value = note?.disposition ?? "Open";
  $("note").value = note?.note ?? "";
  $("case").scrollIntoView({block:"nearest"});
}
async function load(url, options) {
  $("sample").disabled = $("file").disabled = true;
  try {
    const response = await fetch(url, options), body = await response.json();
    if (!response.ok) throw new Error(body.error ?? "Request failed");
    report = body; notes = new Map(); selected = null;
    $("editor").disabled = true; $("selected").textContent = "Select an event in the queue.";
    $("note").value = ""; $("filter").value = "all"; $("export").disabled = false;
    render(); tell("Loaded " + body.cases.length + " normalized events.");
  } catch (err) { tell("Import failed: " + err.message); }
  finally { $("sample").disabled = $("file").disabled = false; }
}
function mayReplace() { return !notes.size || window.confirm("Replace evidence and discard saved case notes? Export first if needed."); }
$("sample").addEventListener("click", () => { if (mayReplace()) load("/api/sample"); });
$("file").addEventListener("change", async () => {
  const file = $("file").files[0]; $("file").value = "";
  if (!file || !mayReplace()) return;
  if (file.size > 256*1024) return tell("File exceeds 256 KiB.");
  try {
    await load("/api/analyze", {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({jsonl:await file.text()})});
  } catch (err) { tell("Unable to read file: " + err.message); }
});
$("filter").addEventListener("change", () => { if (report) render(); });
$("save").addEventListener("click", () => {
  if (!selected) return;
  const disposition = $("disposition").value, note = $("note").value.trim();
  if (["Closed","Escalated"].includes(disposition) && !note) { tell("Record a rationale before closing or escalating."); $("note").focus(); return; }
  notes.set(selected,{disposition,note,reviewed_at:new Date().toISOString()});
  render(); tell("Saved review for " + selected + ".");
});
$("export").addEventListener("click", () => {
  if (!report) return;
  const output = {...report, exported_at:new Date().toISOString(), reviews:Array.from(notes,([id, value]) => ({id,...value}))};
  const url = URL.createObjectURL(new Blob([JSON.stringify(output,null,2)],{type:"application/json"}));
  const a = document.createElement("a"); a.href=url; a.download="soc-review.json"; a.click(); setTimeout(()=>URL.revokeObjectURL(url),1000);
});
load("/api/sample");
