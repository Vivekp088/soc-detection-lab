"use strict";
const $=id=>document.getElementById(id);
let report=null,current=-1,notes=new Map(),drafts=new Map(),epoch=0;
function el(tag,value,cls){const n=document.createElement(tag);n.textContent=value??"";if(cls)n.className=cls;return n;}
function clear(){$("provenance").textContent="No evidence loaded";report=null;current=-1;notes.clear();drafts.clear();$("queue").replaceChildren();$("rows").replaceChildren();$("issues").replaceChildren();$("timeline").replaceChildren();$("selected").textContent="Select a review signal.";for(const id of ["events","alerts","quality","duplicates"])$(id).textContent="—";for(const id of ["disposition","note","save","export"])$(id).disabled=true;$("note").value="";$("disposition").value="Open";}
function showRows(){if(!report)return;$("rows").replaceChildren();for(const r of report.rows.filter(r=>$("source").value==="all"||r.source===$("source").value)){const tr=el("tr");for(const v of [r.id,r.time,r.source,r.host,r.kind,r.account??"—",r.image??"—",r.argument_kind??"—"])tr.append(el("td",v));$("rows").append(tr);}}
function choose(i){current=i;const a=report.alerts[i];$("selected").textContent=a.rule+" · "+a.host+" — "+a.reason;$("timeline").replaceChildren();for(const r of report.rows.filter(r=>a.evidence.includes(r.id)))$("timeline").append(el("li",r.time+" · "+r.id+" · "+r.kind));$("disposition").disabled=$("note").disabled=$("save").disabled=false;const n=drafts.get(i)||notes.get(i)||{disposition:"Open",note:""};$("disposition").value=n.disposition;$("note").value=n.note;for(const [j,b] of Array.from($("queue").children).entries())b.setAttribute("aria-pressed",String(j===i));}
function render(result){report=result;$("scenario").value=report.scenario;$("provenance").textContent=report.provenance==="synthetic"?"Synthetic training":"Local import / unverified provenance";$("status").textContent="Scenario processed. Review the evidence before drawing conclusions.";$("status").className="";$("events").textContent=report.rows.length;$("alerts").textContent=report.alerts.length;$("quality").textContent=report.quality.length;$("duplicates").textContent=report.duplicates;for(const [i,a] of report.alerts.entries()){const b=el("button",a.rule+" · "+a.host,"queue-item");b.setAttribute("aria-pressed","false");b.addEventListener("click",()=>choose(i));$("queue").append(b);}if(!report.alerts.length)$("queue").append(el("p","No review signals in this scenario."));for(const q of report.quality)$("issues").append(el("li",q.id+" — "+q.reason));$("export").disabled=false;showRows();if(report.alerts.length)choose(0);}
function run(){epoch++;clear();try{render(SOC.analyze($("scenario").value));}catch(e){$("status").textContent=e.message+" — import rejected.";$("status").className="error";}}
$("scenario").addEventListener("change",()=>{if((notes.size||drafts.size)&&!confirm("Replace evidence and discard current drafts and reviews?")){$("scenario").value=report.scenario;return;}run();});$("source").addEventListener("change",showRows);
$("save").addEventListener("click",()=>{if(current<0)return;const disposition=$("disposition").value,note=$("note").value.trim();if(["Closed","Escalated"].includes(disposition)&&!note){$("status").textContent="A rationale is required for this disposition.";return;}notes.set(current,{disposition,note});drafts.delete(current);$("status").textContent="Review saved in this browser tab.";});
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
