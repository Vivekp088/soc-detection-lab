"use strict";
const $=id=>document.getElementById(id);
let linked=null,report=null,current=-1,notes=new Map(),drafts=new Map(),epoch=0,page=0;
const PAGE_SIZE=100;
function el(tag,value,cls){const n=document.createElement(tag);n.textContent=value??"";if(cls)n.className=cls;return n;}
function guidance(data) {
 const panel = document.querySelector(".first-case");
 const reference = data?.scenario === "reference";
 document.querySelector(".casefile").hidden = !reference;
 panel.querySelector("ol").hidden = !data?.alerts.length;
 const option = $("scenario").querySelector('[value="local"]');
 option.textContent = data?.sample ? "Practice · " + data.sample : "Imported evidence";
 $("first-case-title").textContent = data
   ? (data.scenario === "local" ? option.textContent : $("scenario").selectedOptions[0].textContent)
   : "Choose evidence";
 panel.querySelector("p").textContent = data
   ? data.rows.length + " events · " + data.alerts.length + " review signals · " +
     data.quality.length + " data issues. " + (data.alerts.length
       ? "Start with a signal and check its linked events."
       : "Check the event explorer for gaps before drawing conclusions.")
   : "Load a valid scenario to begin.";
 panel.querySelector("li a").textContent = reference ? "Select SOC-AUTH-001" : "Choose a review signal";
}
function clear(){$("focus-filter").value="all";$("source").value="all";guidance(null);linked=null;if($("brief-download"))$("brief-download").disabled=true;page=0;$("search").value="";$("page-status").textContent="";$("previous").disabled=$("next").disabled=true;$("provenance").textContent="No evidence loaded";report=null;current=-1;notes.clear();syncFocus();drafts.clear();$("queue").replaceChildren();$("rows").replaceChildren();$("issues").replaceChildren();$("timeline").replaceChildren();$("selected").textContent="Select a review signal.";for(const id of ["events","alerts","quality","duplicates"])$(id).textContent="—";for(const id of ["disposition","note","save","export"])$(id).disabled=true;$("note").value="";$("disposition").value="Open";}
function showRows(){
 if(!report)return;
 const query=$("search").value.trim().toLowerCase();
 const focus = $("focus-filter").value;
 const signalIds = new Set(report.alerts.flatMap(a => a.evidence));
 const issueIds = new Set(report.quality.map(q => q.id));
 function matchesFocus(id) {
   if (focus === "signal") return signalIds.has(id);
   if (focus === "gap") return issueIds.has(id);
   if (focus === "unflagged") return !signalIds.has(id) && !issueIds.has(id);
   return true;
 }
 const rows=report.rows.filter(r=>matchesFocus(r.id)&&(!linked||linked.has(r.id))&&($("source").value==="all"||r.source===$("source").value)&&(!query||[r.id,r.host,r.account,r.kind,r.image,r.argument_kind,r.source,r.time].some(v=>String(v??"").toLowerCase().includes(query))));
 page=Math.max(0,Math.min(page,Math.ceil(rows.length/PAGE_SIZE)-1));
 const start=page*PAGE_SIZE,end=Math.min(start+PAGE_SIZE,rows.length);
 $("page-status").textContent=rows.length?(start+1)+"–"+end+" of "+rows.length+" events":"No matching events";
 $("previous").disabled=page===0;$("next").disabled=end>=rows.length;
 const fragment=document.createDocumentFragment();
 for(const r of rows.slice(start,end)){const tr=el("tr");tr.setAttribute("role","row");const values=[r.id,r.time,r.source,r.host,r.kind,r.account??"—",r.image??"—",r.argument_kind??"—"],labels=["Event","UTC time","Source","Host","Observation","Account","Executable","Category"];for(const [i,v] of values.entries()){const td=el("td",v);td.dataset.label=labels[i];td.setAttribute("role","cell");tr.append(td);}fragment.append(tr);}
 $("rows").replaceChildren(fragment);
}
function choose(i){current=i;if(linked){linked=null;page=0;showRows()}syncFocus();const a=report.alerts[i];$("selected").textContent=a.rule+" · "+a.host+" — "+a.reason;$("timeline").replaceChildren();const ids=new Set(a.evidence);for(const r of report.rows.filter(r=>ids.has(r.id)))$("timeline").append(el("li",r.time+" · "+r.id+" · "+r.kind));$("disposition").disabled=$("note").disabled=$("save").disabled=false;const n=drafts.get(i)||notes.get(i)||{disposition:"Open",note:""};$("disposition").value=n.disposition;$("note").value=n.note;for(const [j,b] of Array.from($("queue").children).entries())b.setAttribute("aria-pressed",String(j===i));}
function render(result){report=result;$("scenario").value=report.scenario;guidance(report);$("provenance").textContent=report.provenance==="synthetic"?"Synthetic training":"Local import / unverified provenance";$("status").textContent="Scenario processed. Review the evidence before drawing conclusions.";$("status").className="";$("events").textContent=report.rows.length;$("alerts").textContent=report.alerts.length;$("quality").textContent=report.quality.length;$("duplicates").textContent=report.duplicates;for(const [i,a] of report.alerts.entries()){const b=el("button",a.rule+" · "+a.host,"queue-item");b.setAttribute("aria-pressed","false");b.addEventListener("click",()=>choose(i));$("queue").append(b);}if(!report.alerts.length)$("queue").append(el("p","No review signals in this scenario."));for(const q of report.quality)$("issues").append(el("li",q.id+" — "+q.reason));$("export").disabled=false;if($("brief-download"))$("brief-download").disabled=false;showRows();syncFocus();if(report.alerts.length)choose(0);}
$("focus-filter").addEventListener("change",()=>{page=0;showRows()});
function run(){epoch++;clear();try{render(SOC.analyze($("scenario").value));}catch(e){$("status").textContent=e.message+" — import rejected.";$("status").className="error";}}
$("scenario").addEventListener("change",()=>{if((notes.size||drafts.size)&&!confirm("Replace evidence and discard current drafts and reviews?")){$("scenario").value=report.scenario;return;}run();});$("source").addEventListener("change",()=>{page=0;showRows();});$("search").addEventListener("input",()=>{page=0;showRows();});$("previous").addEventListener("click",()=>{page--;showRows();});$("next").addEventListener("click",()=>{page++;showRows();});
$("save").addEventListener("click",()=>{if(current<0)return;const disposition=$("disposition").value,note=$("note").value.trim();if(["Closed","Escalated"].includes(disposition)&&!note){$("status").textContent="A rationale is required for this disposition.";return;}notes.set(current,{disposition,note});drafts.delete(current);syncFocus();$("status").textContent="Review saved in this browser tab.";});
$("export").addEventListener("click",()=>{if(!report)return;const url=URL.createObjectURL(new Blob([JSON.stringify({...report,drafts:[...drafts].map(([index,n])=>({alert_index:index,...n})),reviews:[...notes].map(([index,n])=>({alert_index:index,...n}))},null,2)],{type:"application/json"}));const a=el("a");a.href=url;a.download="soc-investigation.json";a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);});
function keepDraft(){if(current>=0)drafts.set(current,{disposition:$("disposition").value,note:$("note").value});}
$("note").addEventListener("input",keepDraft);$("disposition").addEventListener("change",keepDraft);
$("import").addEventListener("change",async()=>{const file=$("import").files[0];if(!file)return;if((notes.size||drafts.size)&&!confirm("Replace evidence and discard current reviews?")){$("import").value="";return;}const token=++epoch;try{if(file.size>2097152)throw Error("Evidence exceeds 2 MiB");const result=SOC.importJSONL(await file.text());if(token!==epoch)return;clear();render(result);}catch(e){if(token===epoch){$("status").textContent="Import rejected: "+e.message+"; previous evidence retained.";$("status").className="error";}}finally{if(token===epoch)$("import").value="";}});
run();

// Export a point-in-time brief from the same values currently displayed.
(() => {
 const trigger = document.createElement('button');
 trigger.type='button';
 trigger.id='brief-download';
 trigger.textContent='Investigation brief · TXT';
 trigger.className='secondary';
 trigger.disabled=!report;
 document.getElementById('export').after(trigger);
 const sections=[["provenance", "Evidence source"], ["events", "Unique events"], ["alerts", "Review signals"], ["quality", "Quality findings"], ["duplicates", "Duplicates"], ["selected", "Selected investigation"], ["timeline", "Timeline"], ["disposition", "Current disposition"], ["note", "Analyst draft"], ["issues", "Collection gaps"]];
 function read(id) {
  const node=document.getElementById(id);
  if(node instanceof HTMLSelectElement)return node.selectedOptions[0]?.textContent;
  if(node.matches('textarea,input'))return node.value;
  if(node.matches('ol,ul'))return Array.from(node.children,li=>'- '+li.textContent).join('\n');
  if(node.matches('tbody'))return Array.from(node.rows,row=>Array.from(row.cells,c=>c.textContent).join(' / ')).join('\n');
  return node.textContent;
 }
 trigger.addEventListener('click',()=>{
  const now=new Date().toISOString();
  const lines=['Investigation brief',now,'Review the evidence before escalating. The disposition and rationale include unsaved edits.'];
  for(const [id,label] of sections)lines.push('',label.toUpperCase(),read(id)?.trim()||'—');
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([lines.join('\n')+'\n'],{type:'text/plain;charset=utf-8'}));
  link.download='soc-'+now.slice(0,10)+'.txt';
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),5000);
 });
})();


function syncFocus(){
 $("focus-events").disabled=current<0;
 $("all-events").hidden=!linked;
 $("case-count").textContent=report?notes.size+" of "+report.alerts.length+" reviews saved":"";
}
$("focus-events").onclick=()=>{
 if(current<0)return;
 linked=new Set(report.alerts[current].evidence);
 $("focus-filter").value="all";$("search").value="";$("source").value="all";page=0;showRows();syncFocus();
 $("evidence").focus();
};
$("all-events").onclick=()=>{linked=null;page=0;showRows();syncFocus();$("search").focus()};


// Deep-link only to explicitly named synthetic teaching datasets.
{const name=new URLSearchParams(location.search).get("sample");if(name&&Object.hasOwn(SampleEvidence.sizes,name)){clear();const r=SOC.importJSONL(SampleEvidence.get(name));r.provenance="synthetic";r.sample=name;render(r);$("scenario").value="local";$("status").textContent="Loaded synthetic dataset: "+name+". Review evidence before drawing conclusions.";}}
