"use strict";
const panels = [...document.querySelectorAll(".page")];
let timer;
function route(){
  clearInterval(timer);
  $("play").textContent="Play timeline";
  if(location.hash==="#email"){
    if($("kind").selectedIndex!==3){$("kind").selectedIndex=3;resetInput();}
    window.history.replaceState(null,"","#investigate");
  }
  const page=panels.find(p=>"#"+p.id===location.hash)||(location.hash==="#inbox"?$("queue"):$("overview"));
  document.title=page.querySelector("h1").textContent+" · SOC Detection & Response Lab";
  for(const p of panels) p.hidden=p!==page;
  for(const a of document.querySelectorAll("nav a")){
    if(a.getAttribute("href")==="#"+page.id)a.setAttribute("aria-current","page");
    else a.removeAttribute("aria-current");
  }
  if(page.id==="overview")overview();
  if(page.id==="reportsView")report();
  if(page.id==="investigate")$("attach").textContent="Attach to training #"+cases[selected].id;
  if(location.hash==="#inbox")$("inbox").scrollIntoView();
  else if(location.hash==="#devices")$("devices").scrollIntoView();
  else if(location.hash==="#replayPanel")$("replayPanel").scrollIntoView();
  else if(page.id==="queue"&&focusCase){
    focusCase=false;
    $("case").scrollIntoView({block:"start"});
    $("title").focus({preventScroll:true});
  }
  else window.scrollTo(0,0);
}
window.addEventListener("hashchange",route);
let focusCase=false;
function openCase(i,term=""){
  focusCase=!term;
  $("find").value=term;
  $("filter").selectedIndex=0;
  select(i,false);
  location.hash="queue";
}
const timeline=cases.flatMap((c,i)=>c.events.map(([time,source,text])=>({time,source,text,i}))).sort((a,b)=>a.time.localeCompare(b.time));
$("clock").max=timeline.length;
function replay(){
  const n=Number($("clock").value);
  $("when").textContent=n+" of "+timeline.length+" · "+timeline[n-1].time;
  $("replay").replaceChildren(...timeline.slice(0,n).reverse().map(e=>{
    const row=node("li",e.text);
    row.prepend(action(e.time+" · "+e.source+" · #"+cases[e.i].id,()=>openCase(e.i)),document.createElement("br"));
    return row;
  }));
}
$("clock").oninput=replay;
$("play").onclick=()=>{
  if($("play").textContent==="Pause"){clearInterval(timer);$("play").textContent="Play timeline";return;}
  if($("clock").value===$("clock").max)$("clock").value=1;
  $("play").textContent="Pause";
  timer=setInterval(()=>{
    $("clock").stepUp();replay();
    if($("clock").value===$("clock").max){clearInterval(timer);$("play").textContent="Play timeline";}
  },1200);
};
function overview(){
  renderDashboard();
  $("priority").replaceChildren();
  $("assets").replaceChildren();
  const seen=new Set();
  for(const severity of ["High","Medium"])cases.forEach((c,i)=>{
    if(c.severity===severity&&!work[i].resolved){
      const row=action(c.name,()=>openCase(i));
      row.prepend(node("span",severity,severity));
      row.append(node("small",c.host+" · "+work[i].owner+"  ›"));
      $("priority").append(row);
    }
    if(seen.has(c.host))return;
    seen.add(c.host);
    $("assets").append(action(c.host+" / "+c.user+" · "+cases.filter(x=>x.host===c.host).length,()=>openCase(i,c.host)));
  });
  if(!$("priority").childElementCount)$("priority").textContent="All cases reviewed. See Reports for the shift summary.";
  replay();
}
const sources=["VirusTotal","AbuseIPDB","URLhaus","Talos","OTX","GreyNoise","RDAP","ThreatFox","MalwareBazaar","urlscan"];
let item=null,version=0,activeRequest=null,checkTimer;
const eicar="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const snapshots=new Map();
function coverage(){
  $("coverage").replaceChildren();
  for(const name of sources){
    const row=node("div","");
    row.append(node("strong",name),node("small"," · Imported"));
    const matches=[...snapshots.values()].filter(r=>r.sources.some(s=>s.name===name));
    if(!matches.length)continue;
    for(const report of matches){
      const s=report.sources.find(x=>x.name===name);
      row.append(node("p",report.indicator+" · "+s.status),node("code",new Date(report.checked).toISOString()));
      for(const [k,v] of Object.entries(s.context||{}))row.append(node("div",k+" · "+v));
    }
    $("coverage").append(row);
  }
}
function clearResults(){
  window.Workbench?.clear();
  for(const key of ["mailReview","guide","relations","chronology","handoff","picks","samplePreview"])$(key).replaceChildren();
  clearTimeout(checkTimer);activeRequest?.abort();activeRequest=null;
  $("lookup").disabled=true;
  liveData.clear();settings();$("checkNote").textContent="";
  $("live").replaceChildren();$("assessment").replaceChildren();
  $("exportCheck").disabled=$("newIncident").disabled=true;
  $("sharing").textContent=$("expected").textContent="";
  version++;item=null;snapshots.clear();coverage();
  $("imports").disabled=$("attach").disabled=true;
  $("imports").value=$("importMsg").textContent="";
  $("output").textContent="Choose a sample or enter an indicator.";
}
function resetInput(){
  clearResults();
  $("trustedDomain").value=$("blob").value=$("raw").value="";
  updateFileHint();
}
function updateFileHint(){
  $("fileHint").textContent=$("kind").selectedIndex===3?"Drop or choose an email · .eml or .txt · 8 MiB max":"Drop or choose a local file · 25 MiB max";
  $("upload").hidden=false;
  window.Workbench?.help();
  $("hint").textContent=["IPv4 or IPv6 address","Domain name","Full URL","Plain email including headers","Or SHA-256 digest","Or SHA-256 digest","Choose a document above or paste a hash","Paste a list, CSV or log lines"][$("kind").selectedIndex];
}
$("trustedDomain").oninput=clearResults;
$("raw").oninput=e=>{
  clearResults();
  $("blob").value="";if(e.inputType==="insertFromPaste")checkTimer=setTimeout(()=>[3,7].includes($("kind").selectedIndex)||$("trustedDomain").value?analyze(null):acceptText($("raw").value),30);
};
$("blob").onchange=()=>{
  $("raw").value="";
  if($("blob").files[0]){const f=$("blob").files[0];$("kind").selectedIndex=fileMode(f,$("kind").selectedIndex<3?4:$("kind").selectedIndex);updateFileHint();analyze(null,true);}
  else clearResults();
};
$("kind").onchange=$("clear").onclick=resetInput;
function renderMail(m){
  const panel=$("mailReview");
  panel.replaceChildren();
  if(!m)return;
  const meter=node("meter","");
  meter.max=100;meter.value=m.score;meter.low=20;meter.high=50;meter.optimum=0;
  meter.setAttribute("aria-label","Local risk score");
  panel.append(node("small","Email triage · local rules"),node("h3",m.score+" / 100 · "+m.verdict),meter,
    node("p","Points reflect warning signs, capped at 100. Even zero points cannot establish safety."));
  if(m.limited)panel.append(node("strong","Incomplete inspection","warning"));
  for(const x of m.reasons)panel.append(node("div","+"+x.points+"　"+x.label,"reason"));
  const auth=node("div","","authRow");
  for(const line of m.auth)auth.append(node("span",line.replace(" (reported)","")));
  panel.append(auth,node("p","Reported by message headers. Confirm with your receiving mail service."));
  for(const a of m.attachments)panel.append(node("strong",a.risk+" · "+a.name),node("code","SHA-256 · "+a.sha256));
  panel.append(node("h3","Next steps"));
  for(const step of m.steps)panel.append(node("p",step));
}
function summarize(){
  renderMail(item.mail);
  const rows=item.indicators.slice(0,100).map(indicator=>({indicator,sources:[...snapshots.values()].filter(r=>r.indicator===indicator).flatMap(r=>r.sources)}));
  const flags=rows.flatMap(r=>r.sources.filter(s=>s.status==="flagged").map(s=>s.name));
  const conflict=rows.some(r=>r.sources.some(s=>s.status==="flagged")&&r.sources.some(s=>s.status==="no flags"));
  const out=$("output");
  out.replaceChildren(node("h3",item.indicators.includes(eicar)?"EICAR test digest recognized":conflict?"Sources disagree · investigate":flags.length?"Provider flags · review":item.flags.length?"Local warning · verify":"Local review · safety unverified"));
  for(const x of item.indicators.slice(0,40))out.append(node("code",x));
  if($("kind").selectedIndex===0){
    const matches=logs.filter(row=>row[2]===item.indicators[0]);
    if(matches.length)out.append(node("p","Historical CSV · "+matches.length+" matching rows · "+[...new Set(matches.map(r=>r[5]))].slice(0,5).join(", ")+" · "+new Set(matches.map(r=>r[1])).size+" sensors"));
  }
  for(const x of item.flags)out.append(node("p","! "+x,"warning"));
  for(const x of item.facts)out.append(node("p",x));
  for(const x of item.indicators.slice(0,100)){
    const r=rows.find(r=>r.indicator===x && r.sources.length);
    const countries=[...new Set((r?.sources||[]).map(s=>s.context?.country).filter(Boolean))];
    if(countries.length)out.append(node("p",(countries.length>1?"Location disagreement":"Network country")+" · "+countries.join(" / ")));
    if(r)out.append(node("p",x+" · "+r.sources.map(s=>s.name+" "+s.status).join(" / ")));
  }
  $("imports").disabled=!item.indicators.length;
  coverage();showChecks();
}
async function analyze(sample,auto=false,training=false){
  clearResults();
  const id=version,k=$("kind").selectedIndex,raw=Triage.cleanInput($("raw").value),file=sample||$("blob").files[0];
  try{
    $("stage").textContent="Validating input and extracting local evidence…";
    if(k===1&&!/^[a-z0-9.-]+$/i.test(raw))throw Error("Use URL mode for paths or credentials.");
    if(sample?.name==="reader-example.png")$("samplePreview").append(exampleCanvas());
    $("output").textContent=k===5?"Reading image locally · QR and English OCR may take a minute…":"Extracting evidence…";
    const result=await Evidence.inspect(k,raw,file,$("trustedDomain").value.trim());
    if(id!==version)return;
    if(result.indicators.includes(eicar))result.facts.unshift("EICAR test signature · exact SHA-256 match for the standard antivirus test file. No malware payload was loaded.");
    item=result;
    item.audit=[];item.done=[];item.uid=crypto.randomUUID();item.fromFile=Boolean(file);item.training=training;
    prepareStudio(k);summarize();Workbench.render(k);
    const eligible=result.indicators.filter(publicKind);

    if(auto&&!file&&$("automatic").checked&&(k<3||k===4)&&eligible.length===1&&result.indicators.length===1&&!result.edges?.length)lookupPublic();
    else revealFindings();
  }catch(e){if(id===version){clearResults();$("stage").textContent=e.name==="Error"?e.message:"Analysis unavailable.";}}
}
$("run").onclick=()=>analyze(null,true);
$("example").onclick=()=>{
  const k=$("kind").selectedIndex;
  resetInput();
  $("raw").value=["192.0.2.14","portal.example","https://northline.example@benefits-check.example/pay","From: HR <hr@northline.example>\nReply-To: forms@benefits-check.example\nAuthentication-Results: gateway; dmarc=fail\n\nPlease reply today."][k]||"";
  if(k===7)$("raw").value="2026-01-01T12:00:00Z,192.0.2.1,portal.example\n2026-01-01T12:01:00Z,portal.example";
  if(k===6)return analyze(new File(["%PDF-1.4 /URI (https://portal.example/)"],"example.pdf"),false,true);
  analyze(k>=4&&k!==7?new File(["Inert training text"],k===4?"Invoice.pdf.exe":"poster.png"):null,false,true);
};
$("pivot").onclick=()=>{
  $("kind").selectedIndex=1;resetInput();$("raw").value=cases[selected].key;analyze(null,false,true);
};
$("imports").onchange=async()=>{
  const id=version;
  let ok=0,bad=0;
  for(const file of [...$("imports").files].slice(0,20)){
    try{
      if(file.size>32768)throw Error();
      const r=JSON.parse(await file.text());
      if(id!==version)return;
      Triage.combine(item,r);
      for(const s of r.sources){
        const key=r.indicator+"|"+s.name;
        if(!snapshots.has(key)||Date.parse(snapshots.get(key).checked)<Date.parse(r.checked))
          snapshots.set(key,{indicator:r.indicator,checked:r.checked,sources:[s]});
      }
      ok++;
    }catch{bad++;}
  }
  if(id!==version)return;
  $("importMsg").textContent=ok+" accepted · "+bad+" rejected · newest per provider retained. First 20 files only.";
  summarize();
};
$("attach").onclick=()=>{
  if(!item||!item.training||!confirm("Copy these findings into the synthetic training log? This stores them separately in this browser."))return;
  if([...snapshots.values()].some(r=>Date.now()-Date.parse(r.checked)>86400000)){
    clearResults();$("output").textContent="Snapshot expired. Recheck before attaching.";return;
  }
  logEntry(recordSummary());
  $("attach").disabled=true;
  $("checkNote").textContent="Added to #"+cases[selected].id+" under Reports.";
};

function download(name,text){
  const a=node("a","");
  a.href=URL.createObjectURL(new Blob([text],{type:"text/plain;charset=utf-8"}));
  a.download=name;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),10000);
}
cases.forEach((c,i)=>$("record").append(new Option("#"+c.id+" · "+c.name,i)));
function report(){
  const c=cases[selected],w=work[selected];
  if($("actionText").dataset.case!==c.id)$("actionText").value="";
  $("actionText").dataset.case=c.id;
  $("record").value=selected;
  $("recordText").replaceChildren(node("h3","#"+c.id+" · "+c.name),
    node("p",[c.user,c.host,c.severity,w.owner,w.resolved?"Reviewed":"Open"].join(" / ")),
    node("code",c.events.map(e=>e.join(" · ")).join("\n")),
    node("h3","Evidence reviewed"),node("p",w.examined.map(x=>x+" — "+c.clues[x]).join("\n")||"No clues reviewed"),
    node("h3","Assessment"),node("p",(w.classification||"Pending")+" · "+w.confidence+" confidence"),
    node("p",w.notes),node("h3","Activity · UTC"),node("code",w.log.join("\n")||"No actions logged"));
  $("score").textContent=work.filter(w=>w.resolved).length+" of 5 reviewed · "+work.filter(w=>w.resolved&&w.attempts.length===1).length+" correct on first response · "+work.reduce((n,w)=>n+w.examined.length,0)+" of 15 clues inspected. Review any gaps before handoff.";
}
$("record").onchange=()=>{
  $("find").value="";$("filter").selectedIndex=0;
  select(Number($("record").value),false);report();
};
$("logAction").onclick=()=>{
  const text=$("actionText").value.trim();
  if(!text)return;
  logEntry(text);$("actionText").value="";report();
};
$("download").onclick=()=>download("INC-"+cases[selected].id+".txt",$("recordText").innerText);
$("reset").onclick=()=>{
  if(!confirm("Clear this shift including notes and logs? Saved KB articles stay."))return;
  work.splice(0,5,...fresh());openCase(0);
};
const fields=["Title","Owner","Symptoms and scope","Checks and evidence","Response steps","Escalation and validation","References"];
const books=read("books",[{data:["Suspicious sign-in after a link","Identity lead","Employee entered a password on an external page.","Preserve gateway timestamps and check successful as well as denied sign-ins.","Use the approved recovery path. Request session revocation and confirm with IT.","Escalate unfamiliar sessions. Confirm access recovery and review related reports.","INC-244"],rev:1,date:"Starter procedure"}]);
let current=-1;
const inputs=fields.map((label,i)=>{
  const wrapper=node("label",label),input=node(i<2?"input":"textarea","");
  input.maxLength=3000;input.id="field"+i;
  wrapper.append(input);$("fields").append(wrapper);return input;
});
function bookList(){
  $("articles").replaceChildren();
  books.forEach((book,i)=>{
    const id="KB-"+String(i+1).padStart(3,"0");
    if((id+" "+book.data.join(" ")).toLowerCase().includes($("kbFind").value.trim().toLowerCase()))
      $("articles").append(action(id+" · "+book.data[0],()=>edit(i)));
  });
}
function edit(i,values=[]){
  current=i;
  const book=books[i];
  $("kbTitle").textContent=book?"KB-"+String(i+1).padStart(3,"0")+" · v"+book.rev:"New article";
  $("kbMsg").textContent=book?.date||"";
  inputs.forEach((x,j)=>x.value=book?book.data[j]:values[j]||"");
}
$("kbFind").oninput=bookList;
$("newKB").onclick=()=>edit(-1);
$("toKB").onclick=()=>{
  const c=cases[selected],w=work[selected];
  edit(-1,[c.name,w.owner,c.brief,w.examined.map(k=>c.clues[k]).join("\n"),w.notes,"","INC-"+c.id]);
  location.hash="kb";
};
$("saveKB").onclick=()=>{
  const data=inputs.map(x=>x.value.trim());
  if(!data[0]||!data[4]){$("kbMsg").textContent="Add a title and response steps.";return;}
  const next=current<0?books.length:current;
  const copy=books.slice();
  copy[next]={data,rev:(books[next]?.rev||0)+1,date:new Date().toISOString()};
  if(!write("books",copy))return;
  books[next]=copy[next];$("kbFind").value="";bookList();edit(next);
  $("kbMsg").textContent="Saved locally · "+books[next].date;
};
$("exportKB").onclick=()=>download("procedure.txt",fields.map((f,i)=>f+"\n"+inputs[i].value).join("\n\n"));
let logs=[];
function parseRow(line){
  const values=[];let val="",quoted=false;
  for(let i=0;i<line.length;i++){
    const c=line[i];
    if(c==='"'){
      if(quoted&&line[i+1]==='"'){val+='"';i++;}else quoted=!quoted;
    }else if(c===","&&!quoted){values.push(val.trim());val="";}
    else val+=c;
  }
  if(quoted)return [];
  return values.concat(val.trim());
}
function displayLogs(){
  const q=$("logQuery").value.trim().toLowerCase();
  const rows=logs.filter(row=>row.join(" ").toLowerCase().includes(q));
  $("logRows").replaceChildren(node("p",rows.length+" matches · "+new Set(rows.map(r=>r[2])).size+" sources · first 30 shown"));
  for(const row of rows.slice(0,30)){
    const line=node("div","");
    line.append(node("code",row.join(" · ")),action("Inspect IP",()=>{
      $("kind").selectedIndex=0;resetInput();$("raw").value=row[2];analyze(null,false,true);
      if(item){item.facts.push("CSV observation · "+row.join(" · "));summarize();}
      location.hash="investigate";
    }));
    $("logRows").append(line);
  }
}
$("logQuery").oninput=displayLogs;
$("csv").onchange=async()=>{
  const file=$("csv").files[0];
  logs=[];clearResults();$("logRows").replaceChildren();$("logQuery").value="";
  if(!file)return;
  try{
    const cap=2097152;
    const lines=(await file.slice(0,cap).text()).split(/\r?\n/);
    if(file.size>cap)lines.pop();
    const head=parseRow(lines.shift().toLowerCase().replace(/^\uFEFF/,""));
    const index=[["datetime"],["host"],["srcstr","src_ip","source_ip","src"],["proto"],["dpt"],["country","cc"]].map(group=>group.map(k=>head.indexOf(k)).find(v=>v>=0));
    if(index.slice(0,4).includes(undefined))throw Error();
    for(const line of lines.slice(0,5000)){
      if(!line||line.length>4096)continue;
      const values=parseRow(line);
      if(values.length!==head.length)continue;
      const row=index.map(j=>(values[j]||"—").slice(0,90));
      if(/^\d{1,10}$/.test(row[2])&&Number(row[2])<=4294967295)row[2]=[24,16,8,0].map(n=>(Number(row[2])>>>n)&255).join(".");
      if(!/^\d{1,3}(\.\d{1,3}){3}$/.test(row[2])||row[2].split(".").some(x=>Number(x)>255))continue;
      logs.push(row);
    }
    $("csvStatus").textContent=logs.length+" usable rows · Time / Host / Source / Protocol / Port / Country. Location comes from the CSV.";
    displayLogs();
  }catch{$("csvStatus").textContent="Check the CSV for datetime, host, srcstr or src, and proto.";}
};
function renderDashboard(){
  const open=cases.map((c,i)=>i).filter(i=>!work[i].resolved);
  const urgent=open.filter(i=>cases[i].severity==="High");
  const free=open.filter(i=>work[i].owner==="Unassigned");
  const done=cases.length-open.length;
  const next=urgent[0]??open[0];
  $("briefing").textContent=urgent.length?urgent.length+" high-priority "+(urgent.length===1?"case":"cases"):open.length?"Priority cases reviewed":"Shift complete";
  $("summaryLine").textContent=next===undefined?"All reports reviewed. Check your decisions and prepare a handoff.":"Up next · "+cases[next].name+" on "+cases[next].host;
  $("resume").textContent=next===undefined?"Review shift →":"Open #"+cases[next].id+" →";
  $("resume").onclick=()=>{if(next===undefined)location.hash="reportsView";else openCase(next);};
  $("totals").replaceChildren();
  for(const [label,count,filter] of [["Open",open.length,1],["High priority",urgent.length,2],["Unassigned",free.length,4],["Reviewed",done,5]]){
    const button=action("",()=>{
      $("find").value="";$("filter").selectedIndex=filter;queue(true);location.hash="queue";
    });
    button.append(node("span",label+"  ↗"),node("b",count));
    $("totals").append(button);
  }
  $("plot").replaceChildren();
  $("eventCount").textContent=timeline.length+" events";
  for(let i=0;i<8;i++){
    const start=520+5*i;
    const group=timeline.filter(e=>{
      const [h,m]=e.time.split(":").map(Number);
      return h*60+m>=start && h*60+m<start+5;
    });
    const label=(start<540?"08:":"09:")+String(start%60).padStart(2,"0");
    const bar=action("",()=>{
      for(const b of $("plot").children)b.setAttribute("aria-pressed",String(b===bar));
      $("interval").replaceChildren(node("span",label+" · "+group.length+" events"));
      for(const j of new Set(group.map(e=>e.i)))$("interval").append(action("#"+cases[j].id,()=>openCase(j)));
    });
    bar.setAttribute("aria-label",label+" · "+group.length+" events in five minutes");
    bar.append(node("span",group.length));
    const meter=document.createElementNS("http://www.w3.org/2000/svg","svg");
    meter.setAttribute("viewBox","0 0 32 90");
    meter.setAttribute("preserveAspectRatio","none");
    meter.setAttribute("aria-hidden","true");
    const rect=document.createElementNS(meter.namespaceURI,"rect");
    const height=Math.max(2,group.length*18);
    for(const [key,value] of Object.entries({width:32,height,y:90-height,rx:5}))rect.setAttribute(key,value);
    meter.append(rect);bar.append(meter);$("plot").append(bar);
  }
  $("interval").textContent="Select a five-minute interval to see cases.";
}
for(const b of document.querySelectorAll("#quick button"))b.onclick=()=>{
  $("kind").selectedIndex=Number(b.dataset.kind);
  resetInput();location.hash="investigate";
};
function revealFindings(){
  if(matchMedia("(max-width:850px)").matches)requestAnimationFrame(()=>requestAnimationFrame(()=>{
    if(item&&location.hash==="#investigate")$("combined").scrollIntoView({block:"start"});
  }));
}
let available=new Set(),settingsLoaded=false;
const choices=read("providers",{}),liveData=new Map();
function enabled(c){return available.has(c.id)&&(choices[c.name]??!c.key);}
function targets(){
  return (item?.indicators||[]).filter(value=>publicKind(value)&&item.picks.has(value)).flatMap(value=>
    connectors.filter(c=>{
      if(c.name==="Verisign RDAP"&&!/\.(net|com)$/.test(value))return false;
      if(c.kinds.includes("mail"))return publicKind(value)==="host"&&item.mailDomains?.includes(value);
      return c.kinds.includes(publicKind(value));
    }).map(c=>({c,value,key:value+"|"+c.id})));
}
function sourceGroup(c){
  if(c.name.startsWith("Google "))return "Google";
  if(c.name.startsWith("Cloudflare "))return "Cloudflare";
  return c.name.split(" · ")[0];
}
function groupCount(list){return new Set(list.map(sourceGroup)).size;}
$("category").onchange=settings;
function availability(c){
  if(!settingsLoaded)return "Status unknown";
  if(!available.has(c.id))return c.key?"API key required":"Unavailable";
  return enabled(c)?"Enabled":"Off";
}
function settings(){
  $("connectors").replaceChildren();
  for(const c of connectors){
    const mode=$("category").value;
    if(mode&&(mode==="locked"?(!c.key||available.has(c.id)):!c.kinds.includes(mode)))continue;
    const card=node("div","","provider");
    const label=node("label",c.name),box=document.createElement("input");
    box.type="checkbox";box.checked=enabled(c);box.disabled=!available.has(c.id)||!!activeRequest;
    box.onchange=()=>{
      choices[c.name]=box.checked;write("providers",choices);
      liveData.clear();settings();showChecks();
    };
    label.prepend(box);
    card.append(label,node("span",availability(c),enabled(c)?"badge ready":"badge"),
      node("p",c.description+" · "+c.kinds.join(" / ")));
    if(c.key)card.append(node("code",c.key));
    $("connectors").append(card);
  }
  const on=connectors.filter(enabled);
  $("integrationStatus").textContent=settingsLoaded?on.length+" checks enabled across "+groupCount(on)+" source groups · "+connectors.filter(c=>c.key&&!available.has(c.id)).length+" need keys. Several checks may share the same underlying data.":"Connection status unavailable. Local analysis still works.";
}
async function refreshSources(){
  $("reloadProviders").disabled=true;
  try{
    const response=await fetch("/api/integrations",{cache:"no-store",redirect:"error",signal:AbortSignal.timeout(8000)});
    if(!response.ok)throw Error();
    const data=await response.json();
    if(!Array.isArray(data.enabled))throw Error();
    available=new Set(data.enabled);settingsLoaded=true;
  }catch{available=new Set();settingsLoaded=false;}
  $("reloadProviders").disabled=false;
  settings();showChecks();
}
let ready=refreshSources();
$("reloadProviders").onclick=()=>{if(!activeRequest)ready=refreshSources();};
function showChecks(){
  const all=targets(),active=all.filter(t=>enabled(t.c));
  $("live").replaceChildren();
  const values=[...new Set(all.map(t=>t.value))];
  $("sharing").textContent=!item?"Applicable sources appear after local analysis.":!values.length?item.indicators.some(publicKind)?"Select public indicators above for a lookup. Nothing shared yet.":"No public indicator eligible. Kept local.":!active.length?"No sources enabled for this indicator. Review Integrations.":"Shares only "+values.join(", ")+" · "+(active.length+" checks")+" with the enabled sources below.";
  $("lookup").disabled=!!activeRequest||!active.length;
  $("lookup").textContent=activeRequest?"Checking…":liveData.size?"Recheck sources":"Check public sources";
  for(const id of ["exportCheck","newIncident","attach"])$(id).disabled=!item||!!activeRequest;
  const rows=active.map(t=>liveData.get(t.key)).filter(Boolean);
  const waiting=rows.filter(r=>r.status==="Checking").length;
  const unavailable=["Unavailable","Access denied","Rate limited","API key required"];
  const blocked=rows.filter(r=>unavailable.includes(r.status)).length;
  const risk=["Flagged","Filter signal","Zero address"];
  const missingDNS=["No IPv4 answer","No such domain"];
  const review=["Conflicting records","Disposable domain","Null MX","Resolver disagreement",...missingDNS,"No record","No MX","Unknown","No known-file match"];
  const context=rows.some(r=>review.includes(r.status));
  const imported=[...snapshots.values()].flatMap(r=>r.sources);
  const positive=rows.some(r=>risk.includes(r.status))||imported.some(s=>s.status==="flagged");
  const dnsWarning=rows.some(r=>["Filter signal","Zero address"].includes(r.status));
  const assessment=$("assessment");
  assessment.replaceChildren();
  if(!item)return;
  let title=positive?(dnsWarning?"Hold for review · DNS warning":"Hold for review · provider flag"):
    item.flags.length?"Review local warnings":waiting?"Checking public sources":context?"Review contextual findings":blocked?"Incomplete coverage":rows.length?"No affirmative threat signal · safety unverified":"Local analysis only";
  if(!positive){
    if(item.flags.some(x=>x.startsWith("Possible impersonation")))title="Possible impersonation · verify independently";
    else if(!item.flags.length&&rows.some(r=>missingDNS.includes(r.status)))title="Inconclusive · missing DNS evidence";
    else if(!item.flags.length&&!waiting&&!context&&!blocked&&rows.length)title="Inconclusive · safety unverified";
  }
  if(item.indicators.includes(eicar))title="EICAR · antivirus test signature";
  assessment.append(node("h3",title,positive||item.flags.length?"warning":""));
  const note=rows.length?(rows.length-waiting-blocked)+" results · "+waiting+" pending · "+blocked+" unavailable":
    active.length+" eligible checks · "+(active.length?"select Check public sources":"no external checks run");
  assessment.append(node("p",note));
  if(rows.length){
    const complete=active.filter(t=>{
      const r=liveData.get(t.key);
      return r&&r.status!=="Checking"&&!unavailable.includes(r.status);
    });
    assessment.append(node("p",groupCount(complete.map(t=>t.c))+" source groups responded. Related DNS checks are not separate votes."));
    for(const value of values){
      const results=complete.filter(t=>t.value===value).map(t=>liveData.get(t.key));
      const empty=results.filter(r=>missingDNS.includes(r.status)).length;
      if(empty)assessment.append(node("p",value+" · "+empty+" DNS "+(empty===1?"check returned":"checks returned")+" no IPv4 address. That does not clear a link or authenticate the email. Do not open it to test.","warning"));
      const countries=[...new Set(results.map(r=>r.country).filter(Boolean))];
      if(countries.length>1)assessment.append(node("p",value+" · IP location sources disagree ("+countries.join(", ")+"). Verify network ownership.","warning"));
      if(results.some(r=>r.status==="Resolver disagreement"))assessment.append(node("p",value+" · DNS responses differ. Filtering and regional differences are both possible.","warning"));
    }
    if(item.mailDomains?.length)assessment.append(node("p","Mail settings apply to the queried domain only. No mailbox was contacted. Published policies cannot authenticate the sender of this message."));
    if(rows.some(r=>r.status==="Historical reports"))assessment.append(node("p","Past sensor reports are context, not proof of current abuse."));
  }
  if(imported.length)assessment.append(node("p",imported.length+" imported results · verify timestamps in Advanced."));
  if(positive||item.flags.length)assessment.append(node("p","Avoid opening the item. Confirm the source independently and preserve evidence."));
  if(rows.length)assessment.append(node("p","DNS and registration are context only. URL paths are excluded. Network location cannot identify a person."));
  const cards=node("div","","sourceGroups");
  for(const t of active){
    const r=liveData.get(t.key);
    const card=node("div","","provider");
    const status=r?.status||"Ready";
    card.append(node("strong",t.c.name),node("span",status,"badge "+(risk.includes(status)?"risk":unavailable.includes(status)||review.includes(status)?"missing":status==="Checking"?"pending":"context")));
    if(values.length>1)card.append(node("code",t.value));
    card.append(node("p",r?.detail||t.c.description));
    if(r?.checked)card.append(node("small",r.checked));
    const family=Workbench.family(t.c);
    let group=Array.from(cards.children).find(g=>g.dataset.family===family);
    if(!group){group=node("details","");group.dataset.family=family;group.append(node("summary",family),node("div","","checks"));cards.append(group);}
    group.lastChild.append(card);
    if(risk.includes(status)||review.includes(status)||unavailable.includes(status))group.open=true;
  }
  $("live").append(cards);studioReport(rows,title);
  Workbench.assessment(positive,blocked,waiting,rows,imported);
  const skipped=all.filter(t=>!enabled(t.c));
  if(skipped.length){
    const link=node("a",[...new Set(skipped.map(t=>t.c.name+" · "+availability(t.c)))].join(" / ")+" →","manageLink");
    link.href="#integrations";$("live").append(link);
  }
}
async function lookupPublic(){
  if(!item||activeRequest)return;
  const id=version;
  await ready;
  if(id!==version||activeRequest)return;
  const jobs=targets().filter(t=>enabled(t.c));
  if(!jobs.length)return;
  const controller=new AbortController();
  activeRequest=controller;
  liveData.clear();
  for(const t of jobs)liveData.set(t.key,{status:"Checking"});
  settings();showChecks();revealFindings();
  const timeout=setTimeout(()=>controller.abort(),60000);
  async function query(t){
    if(id!==version||controller.signal.aborted)return;
    const entry={at:new Date().toISOString(),indicator:t.value,provider:t.c.name,status:"Request started"};
    item.audit.push(entry);
    let row;
    try{
      const r=await fetch("/api/check",{method:"POST",body:t.value,redirect:"error",cache:"no-store",
        signal:controller.signal,headers:{"X-Lab-Check":"1","X-Lab-Provider":t.c.id,"Content-Type":"text/plain"}});
      if(!r.ok)throw Error();
      const data=await r.json();
      const source=data.results.find(s=>s.name===t.c.name);
      if(data.indicator!==t.value||!source||!Number.isFinite(Date.parse(data.checked)))throw Error();
      row={...source,checked:new Date(data.checked).toISOString()};
    }catch{row={name:t.c.name,status:"Unavailable",detail:"No usable response. Retry later."};}
    if(id!==version)return;
    entry.status=row.status;liveData.set(t.key,row);
    const cf=liveData.get(t.value+"|0"),google=liveData.get(t.value+"|1");
    if(cf?.status==="Zero address"&&google?.status==="Resolves"){
      cf.status="Filter signal";cf.detail="Cloudflare returned a zero address while the comparison resolver returned a record.";
    }
    if(google?.status==="Resolves")for(const n of [0,14,15]){
      const filter=liveData.get(t.value+"|"+n);
      if(filter?.status==="No such domain"){
        filter.status="Resolver disagreement";
        filter.detail="NXDOMAIN while the comparison resolver returned a record. Investigate before opening.";
      }
    }
    showChecks();
  }
  const queue=jobs.slice();
  await Promise.all(Array.from({length:Math.min(6,jobs.length)},async()=>{while(queue.length&&id===version)await query(queue.shift());}));
  clearTimeout(timeout);
  if(id!==version)return;
  for(const t of jobs)if(liveData.get(t.key)?.status==="Checking")liveData.set(t.key,{name:t.c.name,status:"Unavailable",detail:"Time limit reached."});
  activeRequest=null;settings();showChecks();
}
function recordSummary(){
  return [item.outcome.risk,item.outcome.category,...item.outcome.steps,...item.outcome.gaps,$("assessment").textContent,...item.flags,...item.facts,...item.indicators,...(item.events||[]),...Array.from(liveData,([key,r])=>[key.split("|")[0],r.name,r.status,r.detail,r.checked].join(" · ")),item.note||"",
    ...[...snapshots.values()].map(r=>Triage.combine(item,r).facts.join(" · "))].join("\n");
}
function checkedSummary(){
  if(!item||activeRequest)return "";
  try{return recordSummary();}
  catch{$("checkNote").textContent="An import has expired. Analyze again before saving.";return "";}
}
$("exportCheck").onclick=()=>{
  Workbench.tab("Report");
};
const saved=read("incidents",[]).filter(r=>!r.expires||r.expires>Date.now());
function drawSaved(){
  $("personalQueue").textContent="Personal investigations · "+saved.filter(r=>!r.practice).length;
  $("savedCases").replaceChildren();
  if(!saved.length)$("savedCases").append(node("p","Create an incident from Investigate to save the displayed findings here."));
  for(const record of saved){
    if($("favorites").checked&&!record.star||!([record.id,record.title,record.status,record.disposition,record.summary].join(" ")).toLowerCase().includes($("historySearch").value.toLowerCase()))continue;
    const card=node("details","");
    card.append(node("summary",record.id));
    Workbench.caseTools(card,record);historyTools(card,record);$("savedCases").append(card);
  }
}
$("newIncident").onclick=()=>Workbench.save();
$("lookup").onclick=lookupPublic;
$("automatic").onchange=()=>{
  $("fastMode").textContent=$("automatic").checked?"Automatic checks for single public hosts, IPv4 and pasted hashes only.":"Local checks only. Enable public checks in Investigate.";
};
function acceptText(value,auto=true,training=false){
  const text=Triage.cleanInput(value);
  if(!text)return;
  let k=1;
  if(/^[a-f0-9]{64}$/i.test(text))k=4;
  else if(/^\d+(\.\d+){3}$/.test(text)||/^[a-f\d:.]*::?[a-f\d:.]*:/i.test(text)&&/^[a-f\d:.]+$/i.test(text)||text==="::1")k=0;
  else if(/^(from|subject|to|received|reply-to):/im.test(text)||/^[^\s@/:]+@[^\s@/]+$/.test(text))k=3;
  else if(text.includes("\n"))k=7;
  else if(/\s/.test(text))k=3;
  else if(/[/:?@#]/.test(text))k=2;
  $("kind").selectedIndex=k;resetInput();
  $("raw").value=k===3&&!text.includes(":")&&!text.includes("\n")?"From: "+text:text;
  $("paste").value="";
  location.hash="investigate";
  analyze(null,auto,training);
}
$("paste").oninput=e=>{
  clearTimeout(checkTimer);
  if(e.inputType==="insertFromPaste")checkTimer=setTimeout(()=>acceptText($("paste").value),30);
};
$("paste").onkeydown=e=>{
  if(e.key==="Enter"&&!e.shiftKey){e.preventDefault();acceptText($("paste").value);}
};
$("go").onclick=()=>{if($("paste").value.trim())acceptText($("paste").value);else $("paste").focus();};
for(const zone of [$("fast"),$("investigate")]){
  zone.addEventListener("dragover",e=>{
    if(!e.dataTransfer.types.includes("Files"))return;
    e.preventDefault();zone.classList.add("dragActive");
  });
  zone.addEventListener("dragleave",e=>{
    if(!zone.contains(e.relatedTarget))zone.classList.remove("dragActive");
  });
  zone.addEventListener("drop",e=>{
    zone.classList.remove("dragActive");
    if(!e.dataTransfer.files.length)return;
    e.preventDefault();
    if(e.dataTransfer.files.length!==1){
      $("notice").textContent="Choose one file at a time.";return;
    }
    const input=zone.id==="fast"?$("quickFile"):$("blob");
    input.files=e.dataTransfer.files;
    input.onchange();
  });
}
$("choose").onclick=()=>$("quickFile").click();
$("quickFile").onchange=()=>{
  const file=$("quickFile").files[0];
  if(!file)return;
  $("kind").selectedIndex=fileMode(file,4);resetInput();
  $("blob").files=$("quickFile").files;
  $("quickFile").value="";
  location.hash="investigate";analyze(file,true);
};
for(const [key,value,hint] of [
  ["demoFilter","malware.testcategory.com","Cloudflare’s test hostname. Expect a filter signal when both providers respond."],
  ["demoIP","8.8.8.8","Google Public DNS. Look for network registration and approximate country when available."],
  ["demoMailDomain","sample@gmail.com","Select Check public sources. Only gmail.com is shared. Compare mail routing, sender policies and disposable-domain evidence."],
  ["demoHash",eicar,"Expect an exact EICAR test signature match locally. No download required."],
  ["demoLink","https://northline.example@benefits-check.example/pay","The actual host is benefits-check.example. Look for the embedded credentials warning."],
  ["demoImpersonation","notice.northlinecom.billing.invalid","Read the hostname from the right. This example ends in billing.invalid. The company-like label is a warning sign, not a confirmed verdict."],
  ["demoEmail","From: HR <hr@northline.example>\nReply-To: forms@outside.example\nAuthentication-Results: gateway; dmarc=fail\n\nPlease reply today.","Look for a different reply domain and a reported DMARC failure."]
])$(key).onclick=()=>{acceptText(value,true,true);$("expected").textContent=hint;};
$("qrExample").onclick=()=>{
  $("kind").selectedIndex=5;resetInput();
  const id=version;
  exampleCanvas().toBlob(blob=>{
    if(id!==version||!blob)return;
    analyze(new File([blob],"reader-example.png",{type:"image/png"}),false,true);
    $("expected").textContent="Look for qr.example from the QR code and portal.example from the printed text. No external reputation requests.";
  });
};
$("nestedExample").onclick=()=>{
  acceptText("https://portal.example/?return=https%3A%2F%2Foutside.example%2Flogin",false,true);
  $("expected").textContent="Two different hosts should appear. No redirect was followed.";
};
bookList();edit(0);coverage();route();
