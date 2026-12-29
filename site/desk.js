"use strict";
const el = id => document.getElementById(id);
function add(parent, tag, text, cls="") {
  const node = document.createElement(tag);
  node.textContent = text;
  node.className = cls;
  parent.append(node);
  return node;
}
let kind = "link", item, selected, events, revision = 0, logVersion = 0;
const reports = new Map();
function resetNotes() {
  el("decision").selectedIndex = 0;
  el("notes").value = el("notice").textContent = "";
}
function summary() {
  el("summary").textContent = (selected ? selected.rule+" · "+selected.evidence.length+" events" : "No alert attached") +
    (item ? " / "+kind+" · "+reports.size+" reputation reports" : " / No indicator attached");
}
function choose(index) {
  if (selected && selected===events.alerts[index]) return;
  selected = events.alerts[index];
  resetNotes();
  Array.from(el("queue").children).forEach((node,i)=>node.setAttribute("aria-pressed",String(i===index)));
  const panel = el("details");
  panel.replaceChildren();
  if (selected) {
    add(panel,"h3",selected.reason);
    add(panel,"p",selected.rule==="SOC-AUTH-001" ?
      "Verify the sign-in with the account owner through a known channel. Check the host and time against normal activity." :
      "Check the process origin and parent, then compare with approved administrative activity before escalation.");
    const ids = new Set(selected.evidence);
    for (const row of events.rows.filter(r=>ids.has(r.id))) {
      add(panel,"p",[row.time,row.id,row.host,row.kind].join(" · "));
    }
  } else add(panel,"p",events.alerts.length ? "Choose an alert to attach its timeline. Changing alerts clears the disposition and notes." : "No matching rule. Review collection gaps before closing.");
  summary();
}
function overview(rows) {
  const times = rows.map(r=>Date.parse(r.time)).filter(Number.isFinite);
  const start = Math.floor(Math.min(...times)/60000)*60000;
  const end = Math.floor(Math.max(...times)/60000)*60000;
  const step = Math.max(1,Math.ceil(((end-start)/60000+1)/12));
  const bins = Array(Math.floor((end-start)/(60000*step))+1).fill(0);
  for (const time of times) bins[Math.floor((time-start)/(60000*step))]++;
  el("period").textContent=step+" min / bar · UTC";
  const chart=el("trend"), range=el("range"), mix=el("mix");
  chart.replaceChildren();
  range.replaceChildren();
  mix.replaceChildren();
  const stamp = n=>new Date(n).toISOString().slice(0,16).replace("T"," ");
  const peak = Math.max(...bins);
  bins.forEach((count,i)=>{
    const col=add(chart,"div","");
    col.title=stamp(start+i*step*60000)+" UTC · "+count+" events";
    add(col,"span",String(count));
    const svg=document.createElementNS("http://www.w3.org/2000/svg","svg");
    svg.setAttribute("viewBox","0 0 10 50");
    svg.setAttribute("preserveAspectRatio","none");
    svg.setAttribute("aria-hidden","true");
    const rect=document.createElementNS(svg.namespaceURI,"rect");
    const height=50*count/peak;
    for(const [key,value] of Object.entries({width:10,height,y:50-height,rx:1}))
      rect.setAttribute(key,String(value));
    svg.append(rect);
    col.append(svg);
  });
  add(range,"small",stamp(start));
  add(range,"small",stamp(end));
  for (const [kind,label] of [["auth_failure","Failed sign-ins"],["auth_success","Successful sign-ins"],["process","Processes"]]) {
    const count=rows.filter(r=>r.kind===kind).length;
    const line=add(mix,"div","","bar");
    add(line,"span",label);
    add(line,"b",String(count));
    const meter=add(mix,"progress","");
    meter.max=rows.length;
    meter.value=count;
    meter.setAttribute("aria-label",label);
  }
}
function filterQueue() {
  const term=el("filter").value.trim().toLowerCase();
  let matches=0;
  const buttons=el("queue").children;
  events.alerts.forEach((a,i)=>{
    const show=(a.rule+" "+a.host).toLowerCase().includes(term);
    buttons[i].hidden=!show;
    if(show) matches++;
  });
  el("matches").textContent=matches+" of "+events.alerts.length+" alerts shown";
}
el("filter").oninput=filterQueue;
function display(data, demo) {
  events = data;
  overview(data.rows);
  el("mode").textContent = demo ? "Synthetic events · local only" : "Imported events · local only";
  el("metrics").replaceChildren();
  for (const [label,rows] of [["Events",data.rows],["Alerts",data.alerts],["Gaps",data.quality]]) {
    const cell = add(el("metrics"),"div","");
    add(cell,"b",String(rows.length));
    cell.append(label);
  }
  el("queue").replaceChildren();
  data.alerts.forEach((a,i)=>{
    const button = add(el("queue"),"button",a.rule+" · "+a.host+" · "+a.time.slice(11,19)+" UTC");
    button.onclick = ()=>choose(i);
  });
  el("gaps").replaceChildren();
  for (const gap of data.quality) add(el("gaps"),"p",gap.id+" · "+gap.reason);
  if (!data.quality.length) add(el("gaps"),"p","No gaps identified by these checks.");
  // Never attach a synthetic alert to user evidence by default.
  choose(-1);
  if (data.alerts.length) {
    const detach = add(el("queue"),"button","No linked alert");
    detach.onclick=()=>choose(-1);
  }
  el("filter").value="";
  filterQueue();
}
el("logs").onchange = async () => {
  const file = el("logs").files[0], id = ++logVersion;
  if (!file) return;
  try {
    if (file.size > 2097152) throw Error();
    const data = SOC.importJSONL(await file.text());
    if (id!==logVersion) return;
    display(data,false);
    el("logStatus").textContent = "Loaded locally. Select a related alert to attach it.";
  } catch {
    if (id===logVersion) el("logStatus").textContent = "Invalid or oversized lab JSONL. Previous events retained.";
  }
};
function invalidate() {
  revision++;
  item = null;
  reports.clear();
  el("results").replaceChildren();
  el("status").textContent = el("report").value = "";
  el("report").disabled = true;
  el("notice").textContent = "";
  summary();
}
function clearInput() {
  el("file").value = el("input").value = "";
  invalidate();
}
el("reset").onclick = ()=>{
  logVersion++;
  el("logStatus").textContent = el("logs").value = "";
  display(SOC.analyze("reference"),true);
  clearInput();
};
el("clear").onclick = clearInput;
el("file").onchange = el("input").oninput = invalidate;
for (const button of document.querySelectorAll("[data-kind]")) button.onclick = ()=>{
  if (kind===button.dataset.kind) return;
  kind = button.dataset.kind;
  clearInput();
  for (const tab of document.querySelectorAll("[data-kind]")) tab.setAttribute("aria-pressed",String(tab===button));
  el("prompt").textContent = {link:"Website address or URL",email:"Plain email or raw message headers",file:"SHA-256 digest"}[kind];
  el("input").rows = kind==="email" ? 7 : 3;
  el("upload").hidden = kind!=="file";
};
el("example").onclick = ()=>{
  clearInput();
  el("input").value = {link:"http://accounts.example.org@review.example.net/inbox",
    email:"From: Service <help@example.org>\nReply-To: other@example.net\nAuthentication-Results: demo; dmarc=fail\n\nReview https://review.example.net",
    file:"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"}[kind];
};
function findings() {
  const flags = [...item.flags], facts = [...item.facts];
  for (const report of reports.values()) {
    flags.push(...report.flags);
    facts.push(...report.facts);
  }
  const action = flags.length ? "Review before proceeding. Verify the source independently." :
    "Inconclusive. No warning found by these checks. Safety is unverified.";
  return {flags,facts,action,indicators:item.indicators};
}
function draw() {
  const out = el("results"), result = findings();
  out.replaceChildren();
  add(out,"h3",result.action);
  for (const text of result.flags) add(out,"p",text,"flag");
  for (const text of result.facts) add(out,"p",text);
  for (const value of item.indicators) add(out,"code",value).after(document.createElement("br"));
  if (!reports.size) add(out,"p","No external results. Reputation unknown.");
  el("report").disabled = !item.indicators.length;
  summary();
}
el("inspect").onclick = async ()=>{
  invalidate();
  const id = revision, raw = el("input").value;
  try {
    const result = kind==="file" ? await Triage.file(el("file").files[0],raw) : Triage[kind](raw);
    if (id!==revision) return;
    item = result;
    draw();
    el("status").textContent = "Local review complete.";
  } catch (e) {
    if (id===revision) el("status").textContent = e.name==="Error" ? e.message : "Unable to analyze. Use HTTPS or localhost.";
  }
};
el("report").onchange = async ()=>{
  const file = el("report").files[0], id = revision;
  if (!file || !item) return;
  try {
    if (file.size>32768) throw Error();
    const report = JSON.parse(await file.text());
    if (id!==revision) return;
    reports.set(report.indicator,Triage.combine(item,report));
    draw();
    el("status").textContent = "Imported a matching snapshot. Verify its origin.";
  } catch {
    if (id===revision) el("status").textContent = "Report rejected. Check indicator, format, size and age.";
  }
};
el("export").onclick = ()=>{
  const notes = el("notes").value.trim();
  if ((!selected && !item) || !notes) {
    el("notice").textContent = "Attach evidence or select an alert, then add your reasoning.";
    return;
  }
  const data = {created:new Date().toISOString(),disposition:el("decision").value,notes,
    alert:selected ? {source:el("mode").textContent,rule:selected.rule,ids:selected.evidence,time:selected.time} : null,
    analysis:item ? {kind,...findings()} : null};
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([JSON.stringify(data,null,2)],{type:"application/json"}));
  a.download = "soc-handoff.json";
  a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),30000);
  el("notice").textContent = "Case export requested.";
};
display(SOC.analyze("reference"),true);
