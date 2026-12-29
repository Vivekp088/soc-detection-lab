"use strict";
window.Workbench=(()=>{
  const panes=[...document.querySelectorAll("[data-pane]")];
  const kinds=["IP address","Domain","URL","Email","File & hash","Image & QR","Document","Bulk logs"];
  const hints=["IPv4 or IPv6 · IPv6 stays local.","Enter a hostname. Compare the suffix boundary with a known organization.","Paths and query values are withheld from providers.","Gmail on desktop → More → Download message. Drop .eml or .txt up to 8 MiB. The preview is inert text.","Choose a file up to 25 MiB or enter a SHA-256 digest. Static inspection only.","PNG, JPEG or WebP. Local QR and English text readers may take a minute.","PDF, ZIP and Office. Compressed or encrypted content may be inaccessible.","CSV or text up to 2 MiB. Up to 10,000 rows and 5,000 unique values, with per-row limits."];
  let target=null;
  const defang=s=>String(s).replaceAll(".","[.]").replaceAll(":","[:]");
  const panel=(title,body)=>{
    const el=node("details","");el.append(node("summary",title),body);return el;
  };
  function values(obj){
    const el=node("dl","","fieldList");
    for(const [k,v] of Object.entries(obj))el.append(node("dt",k),node("dd",String(v??"—")));
    return el;
  }
  function select(options){
    const el=node("select","");
    for(const x of options)el.append(new Option(x,x));
    return el;
  }
  function field(name,el){
    const label=node("label",name);label.append(el);return label;
  }
  function tab(name){
    for(const p of panes)p.hidden=p.dataset.pane!==name;
    for(const b of $("sections").children)b.setAttribute("aria-pressed",String(b.textContent===name));
    if(name==="Report"&&item)reportPreview();
  }
  for(const p of panes)$("sections").append(action(p.dataset.pane,()=>tab(p.dataset.pane)));
  kinds.forEach((title,i)=>{
    const b=action(title,()=>{$("kind").selectedIndex=i;resetInput();$("raw").focus();});
    $("typeGrid").append(b);
  });
  function help(){
    const k=$("kind").selectedIndex;
    [...$("typeGrid").children].forEach((b,i)=>b.setAttribute("aria-pressed",String(i===k)));
    $("contextHelp").textContent=hints[k];
    $("trustedDomain").parentElement.hidden=![1,2,3,5,6].includes(k);
    $("fileHint").textContent=k===3?"Drop email · .eml or .txt":k===7?"Drop a log or CSV":"Drop a file or browse";
  }
  function privacy(){
    const events=item?.audit||[];
    $("privacyLine").textContent="0 files sent   ·   "+new Set(events.map(e=>e.indicator)).size+" indicators submitted   ·   "+new Set(events.map(e=>e.provider)).size+" providers requested   ·   "+saved.filter(x=>!x.temporary).length+" saved cases";
  }
  function clear(){
    caseList.replaceChildren();title.value="";mask.checked=true;audience.selectedIndex=0;retention.selectedIndex=0;
    for(const id of ["technical","decisionCard","responsePlan","inventory","graph","overviewFacts","exports","audit","stage"])$(id).replaceChildren();
    $("standby").hidden=false;$("results").hidden=true;
    $("combined").classList.remove("guided");$("mode").textContent="Guided view";$("mode").setAttribute("aria-pressed","false");
    $("privacyLine").textContent="Local review   ·   No current evidence";
  }
  function family(c){
    const id=Number(c.id);
    return id>=17&&id<=22?"Email policy":[0,1,14,15].includes(id)?"DNS filtering":[2,3,4,11,12,16].includes(id)?"Network & registration":[13,23,24].includes(id)?"Historical observations":[5,10].includes(id)?"File intelligence":"Reputation";
  }
  function assessment(positive,blocked,waiting,rows,imports){
    const r=item.outcome;
    const status=positive?"Hold for review":r.risk;
    const header=node("div","","verdict");
    header.dataset.risk=status;
    header.append(node("small",$("kind").value+"  /  "+(positive?"Provider concern":"Local assessment")),
      node("h2",status),node("p",r.category),node("strong",positive?"Review source scope and time before acting.":r.steps[0]));
    const stats=node("div","","tiles");
    for(const [key,value] of [["Confidence",r.confidence],["Coverage",blocked||waiting?"Partial":r.coverage],["Indicators",item.indicators.length]]){
      const cell=node("div","");cell.append(node("small",key),node("strong",value));stats.append(cell);
    }
    $("decisionCard").replaceChildren(header,stats);
    $("stage").textContent=waiting?"Provider requests pending · "+waiting:blocked?"Local review complete · "+blocked+" unavailable checks":rows.length?"Local review and public checks finished.":"Local review complete. No active requests.";
    $("overviewFacts").replaceChildren();
    if(r.gaps.length)$("overviewFacts").append(node("h3","What remains unknown"),...r.gaps.slice(0,6).map(g=>node("p",g)));
    if(imports.length)$("overviewFacts").append(node("p","Unsigned imports included. Confirm their origin before acting.","warning"));
    if(item.flags.length)$("overviewFacts").append(action("Review "+item.flags.length+" warnings",()=>tab("Findings")));
    $("audit").replaceChildren(node("h3","Lookup history · current evidence"));
    for(const e of item.audit)$("audit").append(node("p",e.at+" · "+e.provider+" · "+defang(e.indicator)+" · "+e.status));
    if(!item.audit.length)$("audit").append(node("p","No public requests made."));
    else if(!item.picks.size)$("sharing").textContent="No values selected. Earlier requests are listed below.";
    for(const id of ["addEvidence","newIncident","exportCheck"])$(id).disabled=!!activeRequest;
    $("attach").disabled=!!activeRequest||!item.training;
    privacy();
  }
  function inventory(){
    const data=item.records||item.indicators.map(value=>({value}));
    const search=node("input","");search.type="search";search.setAttribute("aria-label","Filter indicators");search.placeholder="Filter indicators";
    const list=node("div",""),stamp=node("span","");
    let offset=0;
    const back=action("Previous",()=>{offset-=20;paint();}),next=action("Next",()=>{offset+=20;paint();});
    function paint(){
      const rows=data.filter(x=>x.value.includes(search.value.toLowerCase().trim()));
      list.replaceChildren();back.disabled=offset<=0;next.disabled=offset+20>=rows.length;
      stamp.textContent=rows.length?(offset+1)+"–"+Math.min(offset+20,rows.length)+" of "+rows.length:"No matches";
      for(const x of rows.slice(offset,offset+20)){
        const box=node("div","","indicatorRow");
        box.append(node("code",defang(x.value)),node("small",publicKind(x.value)||"Local only"));
        if(x.count)box.append(node("p",x.count+" rows · first "+x.first+" · last "+x.last+(x.start?" · "+x.start+" to "+x.end:"")));
        if(item.bulk&&publicKind(x.value)){
          const pick=node("input","");pick.type="checkbox";pick.checked=item.picks.has(x.value);
          pick.onchange=()=>{
            if(activeRequest||pick.checked&&item.picks.size>=5){pick.checked=!pick.checked;$("checkNote").textContent="Select up to five indicators when checks are idle.";return;}
            if(pick.checked)item.picks.add(x.value);else item.picks.delete(x.value);
            liveData.clear();showChecks();
          };
          box.append(field("Include in public checks",pick));
        }
        list.append(box);
      }
    }
    search.oninput=()=>{offset=0;paint();};
    const target=$("inventory");
    if(item.bulk)target.append(values(item.bulk));
    target.append(field("Search extracted values",search),stamp,list,back,next,action("Intelligence",()=>tab("Intelligence")));paint();
  }
  function graph(){
    const el=$("graph"),edges=item.edges?.length?item.edges:item.indicators.slice(0,80).map(x=>[$("kind").value,x]);
    const search=node("input","");search.type="search";
    const table=node("table",""),flow=node("div","","flowTree"),selected=node("p","Select a value to trace its sources.");
    selected.setAttribute("role","status");
    function draw(){
      const shown=edges.filter(pair=>pair.join(" ").toLowerCase().includes(search.value.toLowerCase()));
      table.replaceChildren();flow.replaceChildren();
      const tr=node("tr","");tr.append(node("th","Source"),node("th","Indicator"));table.append(tr);
      const focus=x=>{
        const related=saved.filter(s=>!!s.practice===!!item.training&&s.data?.indicators.includes(x)).map(s=>s.id);
        selected.textContent=defang(x)+" · "+edges.filter(e=>e[1]===x).map(e=>e[0]).join(", ")+" · Related cases: "+(related.join(", ")||"None");
      };
      for(const [source,x] of shown){
        const row=node("tr",""),cell=node("td","");cell.append(action(defang(x),()=>focus(x)));
        row.append(node("td",source),cell);table.append(row);
      }
      for(const source of [...new Set(shown.map(e=>e[0]))].slice(0,12)){
        const group=node("div","");group.append(node("strong",source));
        for(const [,x] of shown.filter(e=>e[0]===source).slice(0,8))group.append(action(defang(x),()=>focus(x)));
        flow.append(group);
      }
    }
    search.oninput=draw;
    el.append(field("Filter evidence links",search),selected,node("small","First 12 sources · up to 8 values each"),flow,panel("Relationship table",table));draw();
  }
  function technical(k){
    const el=$("technical");
    const local=item.local;
    if(local){
      const details={...local.details,to:local.details.to?"Masked":"Unavailable"};
      el.append(node("h3","Original message · inert preview"),values(details));
      if(local.details.to)el.append(panel("Reveal recipient locally",node("code",local.details.to)));
      const preview=node("pre","","inert");
      for(const [i,part] of local.body.split(/(\b(?:password|passcode|otp|verification code|direct deposit|wire|payment|urgent|gift cards?|immediately|credentials|bank account)\b)/ig).entries())
        preview.append(node(i%2?"mark":"span",part));
      el.append(preview,node("small","First 8,000 characters · excluded from reports"));
      item.attachments.forEach((a,i)=>{
        const open=action("Inspect attachment locally",()=>{
          const file=local.files[i];
          if(!confirm("Replace the current evidence view? Save the email to a case first if you need both."))return;
          $("kind").selectedIndex=fileMode(file,4)===3?4:fileMode(file,4);resetInput();analyze(file,false);
        });
        el.append(values(a),open);
      });
    }
    if(item.destination)el.append(values(item.destination));
    if(item.identity)el.append(values(item.identity));
    if(item.imageView)el.append(item.imageView,node("p","Original pixels scaled locally. Outlines mark recognized text where available."));
    if(item.preview)el.append(node("pre",item.preview,"inert"));
    if(item.entries)el.append(panel("Archive inventory · first 300 entries",node("pre",item.entries.map(x=>x.name+" · "+x.compressed+" bytes"+(x.encrypted?" · encrypted":"")).join("\n"),"inert")));
    el.append(node("h3","Observations"),...item.facts.map(f=>node("p",f)));
  }
  function render(k){
    $("standby").hidden=true;$("results").hidden=false;
    $("attach").hidden=!item.training;
    $("caseFields").hidden=Boolean(target);
    $("newIncident").textContent=target?"Add evidence to "+target.id:"Create incident";
    $("addEvidence").hidden=!!target||!saved.length;
    if(item.training&&!target)$("newIncident").textContent="Save practice case";
    inventory();graph();technical(k);
    const steps=item.outcome.steps;
    $("responsePlan").append(node("h3","Response checklist"));
    for(const step of steps){
      const cb=node("input","");cb.type="checkbox";
      cb.onchange=()=>{if(cb.checked)item.done.push(step);else item.done=item.done.filter(s=>s!==step);};
      $("responsePlan").append(field(step,cb));
    }
    $("responsePlan").append(node("p","Check off actions you performed. No account or device changes are made."));
    tab("Overview");
  }

  const retention=select(["This tab only","1 day","7 days","30 days"]);
  const audience=select(["Executive","Technical"]);
  const mask=node("input","");mask.type="checkbox";mask.checked=true;
  const title=node("input","");title.maxLength=120;title.placeholder="Name this investigation";
  const caseSelect=select([]);
  const caseList=node("div","");
  function persist(records){
    const durable=records.filter(r=>!r.temporary);
    if(!durable.length){try{localStorage.removeItem("soc.v4.incidents");return true;}catch{$("notice").textContent="Storage unavailable. Saved records may remain on this device.";return false;}}
    return write("incidents",durable);
  }
  function describe(record){
    return [record.id,record.title,record.status,record.temporary?"Temporary":record.expires?"Expires "+new Date(record.expires).toLocaleDateString():"Previously saved"].filter(Boolean).join(" · ");
  }
  function setTarget(record){
    target=record;
    $("caseContext").replaceChildren();
    if(record)$("caseContext").append(node("strong","Adding to "+describe(record)),action("Start separate case",()=>{setTarget(null);resetInput();}));
  }
  function save(existing=target){
    if(!checkedSummary())return;
    if(existing&&(!saved.includes(existing)||existing.status==="Closed"||Boolean(existing.practice)!==Boolean(item.training))){
      $("checkNote").textContent="Select an open case of the same type, or start a separate case.";return;
    }
    const data=structuredReport(),at=new Date().toISOString();
    const rec=existing?structuredClone(existing):{
      id:"INV-"+crypto.randomUUID().slice(0,8).toUpperCase(),date:at,practice:!!item.training,
      title:title.value.trim()||data.outcome.category,status:"Open",type:data.type,
      temporary:!retention.selectedIndex,expires:retention.selectedIndex?Date.now()+parseInt(retention.value)*86400000:null,
      history:[],evidence:[],disposition:"Pending",conclusion:""
    };
    rec.history??=[];rec.evidence??=[rec.data];
    if(rec.evidence.length>=20){$("checkNote").textContent="This case already contains 20 items.";return;}
    if(rec.evidence.some(x=>x.uid===data.uid)){$("checkNote").textContent="This evidence is already in the case.";return;}
    rec.evidence.push(data);rec.history.push(at+" · Added "+data.type);
    rec.data={indicators:[...new Set(rec.evidence.flatMap(e=>e.indicators))]};
    rec.type=[...new Set(rec.evidence.map(x=>x.type))].join(" + ");
    rec.summary=rec.evidence.map(x=>format(x,false,false)).join("\n\n");
    const next=[rec,...saved.filter(x=>x!==existing)];
    if(!persist(next))return;
    saved.splice(0,saved.length,...next);setTarget(null);title.value="";
    $("historySearch").value="";$("favorites").checked=false;
    drawSaved();privacy();resetInput();location.hash="reportsView";
    $("savedCases").firstElementChild.open=true;
  }
  function caseTools(card,record){
    const log=node("div","");
    const evidence=record.evidence||[record.data];
    const reports=evidence.filter(Boolean);
    const dates=record.history||[];
    const byValue=new Map();
    for(const [i,e] of reports.entries())for(const value of e.indicators||[]){
      if(!byValue.has(value))byValue.set(value,[]);
      byValue.get(value).push(i+1);
    }
    card.firstChild.textContent=(record.practice?"Practice · ":"")+describe(record);
    card.append(node("h3","Evidence inventory · "+reports.length));
    for(const [i,x] of reports.entries())card.append(node("p",(i+1)+" · "+x.type+" · "+x.time+" · "+(x.outcome?.risk||"Legacy")+" · "+(x.outcome?.confidence||"Unrated")));
    for(const x of reports)if(x.checks?.length)card.append(node("p",x.checks.map(c=>c.name+" · "+c.status).join(" / ")));
    for(const [key,ids] of byValue)if(ids.length>1)log.append(node("p",defang(key)+" · evidence "+ids.join(", ")));
    if(log.childElementCount)card.append(panel("Common indicators",log));
    const state=select(["Open","In review","Awaiting evidence","Escalated","Closed"]);
    state.value=record.status==="Reviewed"?"Closed":record.status;
    const disposition=select(["Pending","Expected activity","Suspected incident","Confirmed by analyst","Inconclusive"]);
    disposition.value=record.disposition||"Pending";
    const note=node("textarea","");note.maxLength=2000;note.value=record.conclusion||"";
    const msg=node("p","");msg.setAttribute("role","status");
    card.append(field("Status",state),field("Disposition",disposition),field("Analyst conclusion",note),msg,
      action("Save decision",()=>{
        if(state.value==="Closed"&&(!note.value.trim()||disposition.value==="Pending")){msg.textContent="Enter a conclusion and disposition before closing.";return;}
        const updated={...record,status:state.value,disposition:disposition.value,conclusion:note.value,
          history:[...dates,new Date().toISOString()+" · "+record.status+" → "+state.value+" · "+disposition.value]};
        const next=saved.map(x=>x===record?updated:x);
        if(persist(next)){Object.assign(record,updated);drawSaved();}
      }),panel("Case history",node("pre",dates.join("\n"),"inert")));
    if(record.status!=="Closed"&&record.evidence)card.append(action("Add evidence",()=>{
      setTarget(record);resetInput();location.hash="investigate";
    }));
    const redact=node("input","");redact.type="checkbox";redact.checked=true;
    const scope=select(["Executive","Technical"]);
    const preview=node("pre","","inert");
    function caseReport(){
      const details=redact.checked?"":record.title+"\n"+(record.conclusion||"");
      return [record.id,record.date,record.status,record.disposition,details,...reports.map(x=>format(x,scope.selectedIndex===0,redact.checked)),...dates].join("\n\n");
    }
    const refresh=()=>{preview.textContent=caseReport();};
    scope.onchange=redact.onchange=refresh;
    const group=node("div","");
    group.append(field("Report type",scope),field("Remove identifiers and notes",redact),preview,
      action("Download case",()=>download(record.id+".txt",caseReport())),action("Print case / PDF",()=>printReport(caseReport())),
      action("Case JSON",()=>download(record.id+".json",JSON.stringify(redact.checked||scope.selectedIndex===0?{report:caseReport()}:record,null,2))));
    const reportPanel=panel("Preview case report",group);
    reportPanel.ontoggle=()=>{if(reportPanel.open)refresh();};card.append(reportPanel);
  }
  function format(r,executive,redacted){
    const o=r.outcome;
    if(!o)return redacted?"Legacy record · identifiers omitted":JSON.stringify(r);
    const sections=[];
    const hold=r.checks.some(c=>["Flagged","Zero address","Filter signal"].includes(c.status))||r.imports.some(i=>i.sources.some(s=>s.status==="flagged"));
    function section(label,content){sections.push([label,...content].join("\n"));}
    section("INVESTIGATION   /   "+r.type,[r.time,(hold?"Hold for review · local risk "+o.risk:o.risk)+" · "+o.confidence+" confidence · "+o.coverage+" coverage",
      redacted?"Local warnings: "+r.flags.length:o.category,
      "Public checks: "+r.checks.length+" · flagged: "+r.checks.filter(c=>["Flagged","Zero address","Filter signal"].includes(c.status)).length+" · unsigned imports: "+r.imports.length]);
    if(r.mail)section("EMAIL TRIAGE",["Local rule points: "+r.mail.score+"/100 · "+r.mail.verdict,...r.mail.reasons.map(x=>"+"+x.points+" "+x.label)]);
    section("RESPONSE",o.steps.map(s=>(r.done.includes(s)?"[x] ":"[ ] ")+s));
    section("LIMITATIONS",redacted?[o.gaps.length+" limitations recorded. Check original evidence before acting."]:o.gaps);
    if(!executive){
      section("INVENTORY",[r.indicators.length+" indicators",(r.mail?.attachments.length||0)+" attachments",...(redacted?[]:r.indicators.map(defang))]);
      if(r.bulk)section("BULK COVERAGE",[JSON.stringify(r.bulk)]);
      if(!redacted){
        section("FINDINGS",[...r.flags,...r.facts]);
        section("RELATIONSHIPS",(r.edges||[]).map(x=>x.join(" → ")));
        section("TIMELINE",[...(r.events||[]),...r.audit.map(a=>a.at+" · "+a.provider+" · "+a.status+" · "+defang(a.indicator))].sort());
        section("INTELLIGENCE",[...r.checks.map(x=>[x.checked,x.name,x.status,x.detail].join(" · ")),...r.imports.map(x=>"Unsigned import · "+JSON.stringify(x))]);
      }
    }
    if(!redacted)section("ANALYST NOTES",[r.note||"No notes"]);
    return sections.join("\n\n");
  }
  function printReport(content){
    const sheet=node("article","","printSheet");
    sheet.append(node("h1","Investigation report"),node("pre",content));document.body.append(sheet);
    window.print();sheet.remove();
  }
  function reportPreview(){
    const el=$("exports"),preview=node("pre","","inert");
    function content(){return format(structuredReport(),audience.selectedIndex===0,mask.checked);}
    function refresh(){preview.textContent=content();}
    audience.onchange=mask.onchange=refresh;
    const note=$("handoff").querySelector("textarea");
    if(note)note.oninput=()=>{item.note=note.value;refresh();};
    el.replaceChildren(field("Report scope",audience),field("Remove identifiers and free-text notes",mask),
      node("p","Preview before sharing. Full technical exports can contain sensitive metadata."),preview);
    for(const ext of ["txt","md","json","csv","ioc","pdf"]){
      el.append(action(ext==="pdf"?"Print / PDF":ext==="ioc"?"Defanged IOCs":ext.toUpperCase(),()=>{
        if(!checkedSummary())return;
        const r=structuredReport(),full=!mask.checked&&audience.selectedIndex===1;
        const text=content();
        if(ext==="pdf")return printReport(text);
        if(ext==="ioc"&&!full){$("checkNote").textContent="Choose Technical and turn off masking to export indicators.";return;}
        const payload=ext==="json"?JSON.stringify(full?r:{report:text},null,2):
          ext==="csv"?full?csvReport():'"Report"\r\n"'+text.replaceAll('"','""')+'"':
          ext==="md"?"# Investigation report\n\n"+text.split("\n").map(l=>"    "+l).join("\n"):
          ext==="ioc"?r.indicators.map(defang).join("\n"):text;
        download(ext==="ioc"?"indicators.txt":"investigation."+ext,payload);
      }));
    }
    refresh();
  }
  return {tab,render,help,clear,assessment,family,save,persist,caseTools,privacy,retention,title,setTarget,caseSelect,caseList};
})();

(()=>{
  const w=Workbench;
  const context=node("div","");context.id="caseContext";$("intake").prepend(context);
  const fields=node("div","");fields.id="caseFields";
  for(const [name,el] of [["Case title · optional",w.title],["Save findings for",w.retention]]){
    const label=node("label",name);label.append(el);fields.append(label);
  }
  fields.append(node("p","Case saves include identifiers and analyst notes. Raw previews are excluded. Masking applies to exports only."));
  $("caseActions").before(fields);
  $("caseActions").after(w.caseList);
  $("addEvidence").onclick=()=>{
    const list=saved.filter(r=>r.status!=="Closed"&&r.evidence&&Boolean(r.practice)===Boolean(item.training));
    w.caseSelect.replaceChildren(...list.map(x=>new Option(x.id+" · "+x.title,x.id)));
    w.caseSelect.setAttribute("aria-label","Select open case");
    w.caseList.replaceChildren();
    if(!list.length){$("checkNote").textContent="No compatible open case. Create one first.";return;}
    w.caseList.append(w.caseSelect,action("Confirm case",()=>w.save(list.find(x=>x.id===w.caseSelect.value))));
  };
  $("mailSample").onclick=()=>{
    $("kind").selectedIndex=3;resetInput();
    $("raw").value="From: Payroll <payroll@northline.example>\nSubject: Urgent\nReply-To: agent@other.example\nAuthentication-Results: gateway; spf=fail; dmarc=fail\n\nPlease change my direct deposit today. Skip the callback.";
    analyze(null,false,true);
  };
  $("clear").onclick=()=>{w.setTarget(null);resetInput();w.title.value="";$("raw").focus();};
  $("retentionTools").append(action("Clear personal investigation records",()=>{
    if(!confirm("Remove investigation cases from this tab and browser storage? Training logs, KB entries and downloaded reports are separate."))return;
    if(!w.persist([]))return;
    saved.length=0;baseline=null;$("comparison").replaceChildren();w.setTarget(null);resetInput();drawSaved();w.privacy();
  }));
  function expire(){
    const keep=saved.filter(x=>!x.expires||x.expires>Date.now());
    if(keep.length!==saved.length){
      saved.splice(0,saved.length,...keep);w.persist(saved);baseline=null;$("comparison").replaceChildren();w.setTarget(null);w.caseList.replaceChildren();drawSaved();w.privacy();
    }
  }
  setInterval(expire,60000);
  document.addEventListener("visibilitychange",expire);
  if(read("incidents",[]).length!==saved.length)w.persist(saved);
  drawSaved();updateFileHint();w.privacy();
})();

(()=>{
  const output=node("div","");output.setAttribute("role","status");
  $("mailBench").append(node("h2","Message language tests"),node("p","64 synthetic phrases × 4 formatting variants. Tests wording only. These results do not estimate real-world accuracy."),
    action("Run 256 language checks",()=>{
      const r=Insight.benchmark();
      output.replaceChildren(node("p",r.hits+" detected · "+r.misses+" misses · "+r.falseAlarms+" false alarms · "+r.quiet+" quiet controls"));
      for(const line of r.errors)output.append(node("p",line));
    }),output);
})();
