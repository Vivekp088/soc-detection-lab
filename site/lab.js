"use strict";
const panels = [...document.querySelectorAll(".page")];
let timer;
function route(){
  clearInterval(timer);
  $("play").textContent="Play timeline";
  const page=panels.find(p=>"#"+p.id===location.hash)||(location.hash==="#inbox"?$("queue"):$("overview"));
  document.title=page.querySelector("h1").textContent+" · SOC Detection & Response Lab";
  for(const p of panels) p.hidden=p!==page;
  for(const a of document.querySelectorAll("nav a")){
    if(a.getAttribute("href")==="#"+page.id)a.setAttribute("aria-current","page");
    else a.removeAttribute("aria-current");
  }
  if(page.id==="overview")overview();
  if(page.id==="reportsView")report();
  if(page.id==="investigate")$("attach").textContent="Attach summary to #"+cases[selected].id;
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
let item=null,version=0;
const snapshots=new Map();
function coverage(){
  $("coverage").replaceChildren();
  for(const [i,name] of sources.entries()){
    const row=node("div","");
    row.append(node("strong",name),node("small",i<3?"Collector":"Import only"));
    const matches=[...snapshots.values()].filter(r=>r.sources.some(s=>s.name===name));
    if(!matches.length)row.append(node("p","No result imported"));
    for(const report of matches){
      const s=report.sources.find(x=>x.name===name);
      row.append(node("p",report.indicator+" · "+s.status),node("code",new Date(report.checked).toISOString()));
      for(const [k,v] of Object.entries(s.context||{}))row.append(node("div",k+" · "+v));
    }
    $("coverage").append(row);
  }
}
function clearResults(){
  version++;item=null;snapshots.clear();coverage();
  $("imports").disabled=$("attach").disabled=true;
  $("imports").value=$("importMsg").textContent="";
  $("output").textContent="Choose a sample or enter an indicator.";
}
function resetInput(){
  clearResults();
  $("blob").value=$("raw").value="";
  $("upload").hidden=$("kind").selectedIndex<4;
  $("hint").textContent=["IPv4 address","Domain name","Full URL","Plain email including headers","Or SHA-256 digest","Or SHA-256 digest"][$("kind").selectedIndex];
}
$("raw").oninput=$("blob").onchange=clearResults;
$("kind").onchange=$("clear").onclick=resetInput;
function summarize(){
  const rows=item.indicators.map(indicator=>({indicator,sources:[...snapshots.values()].filter(r=>r.indicator===indicator).flatMap(r=>r.sources)}));
  const flags=rows.flatMap(r=>r.sources.filter(s=>s.status==="flagged").map(s=>s.name));
  const conflict=rows.some(r=>r.sources.some(s=>s.status==="flagged")&&r.sources.some(s=>s.status==="no flags"));
  const out=$("output");
  out.replaceChildren(node("h3",conflict?"Sources disagree · investigate":flags.length?"Provider flags · review":item.flags.length?"Local warning · verify":"Inconclusive · verify independently"));
  for(const x of item.indicators)out.append(node("code",x));
  if($("kind").selectedIndex===0){
    const matches=logs.filter(row=>row[2]===item.indicators[0]);
    if(matches.length)out.append(node("p","Historical CSV · "+matches.length+" matching rows · "+[...new Set(matches.map(r=>r[5]))].slice(0,5).join(", ")+" · "+new Set(matches.map(r=>r[1])).size+" sensors"));
  }
  for(const x of item.flags)out.append(node("p","! "+x,"warning"));
  for(const x of item.facts)out.append(node("p",x));
  for(const x of item.indicators){
    const r=rows.find(r=>r.indicator===x && r.sources.length);
    const countries=[...new Set((r?.sources||[]).map(s=>s.context?.country).filter(Boolean))];
    if(countries.length)out.append(node("p",(countries.length>1?"Location disagreement":"Network country")+" · "+countries.join(" / ")));
    out.append(node("p",x+" · "+(r?r.sources.map(s=>s.name+" "+s.status).join(" / "):"No provider results")));
  }
  $("imports").disabled=!item.indicators.length;
  $("attach").disabled=false;
  coverage();
}
async function analyze(sample){
  clearResults();
  const id=version,k=$("kind").selectedIndex,raw=$("raw").value.trim(),file=sample||$("blob").files[0];
  try{
    if(k===0&&!(raw.split(".").length===4&&raw.split(".").every(x=>/^(0|[1-9]\d{0,2})$/.test(x)&&Number(x)<256)))throw Error("Enter a dotted IPv4 address.");
    if(k===1&&!/^[a-z0-9.-]+$/i.test(raw))throw Error("Use URL mode for paths or credentials.");
    const result=k<3?Triage.link(raw):k===3?Triage.email(raw):await Triage.file(file,raw);
    if(k===5&&file){
      const b=new Uint8Array(await file.slice(0,12).arrayBuffer());
      const hex=Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
      const type=hex.startsWith("89504e470d0a1a0a")?"png":hex.startsWith("ffd8ff")?"jpeg":/^47494638(37|39)61/.test(hex)?"gif":/^52494646.{8}57454250/.test(hex)?"webp":"unknown";
      result.facts.push("Signature · "+type+". No pixel decoding, QR extraction or malware verdict.");
      if(type==="unknown"||!file.name.toLowerCase().replace(/\.jpg$/,".jpeg").endsWith("."+type))result.flags.push("Unknown or mismatched image signature.");
    }
    if(id!==version)return;
    item=result;summarize();
  }catch(e){if(id===version)$("output").textContent=e.name==="Error"?e.message:"Analysis unavailable.";}
}
$("run").onclick=()=>analyze();
$("example").onclick=()=>{
  const k=$("kind").selectedIndex;
  resetInput();
  $("raw").value=["192.0.2.14","portal.example","https://northline.example@benefits-check.example/pay","From: HR <hr@northline.example>\nReply-To: forms@benefits-check.example\nAuthentication-Results: gateway; dmarc=fail\n\nPlease reply today."][k]||"";
  analyze(k>=4?new File(["Inert training text"],k===4?"Invoice.pdf.exe":"poster.png"):null);
};
$("pivot").onclick=()=>{
  $("kind").selectedIndex=1;resetInput();$("raw").value=cases[selected].key;analyze();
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
  if(!item)return;
  if([...snapshots.values()].some(r=>Date.now()-Date.parse(r.checked)>86400000)){
    clearResults();$("output").textContent="Snapshot expired. Recheck before attaching.";return;
  }
  logEntry($("output").innerText+"\n"+[...snapshots.values()].map(r=>Triage.combine(item,r).facts.join(" · ")).join("\n"));
  $("attach").disabled=true;
  $("importMsg").textContent="Added to #"+cases[selected].id+" under Reports.";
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
      $("kind").selectedIndex=0;resetInput();$("raw").value=row[2];analyze();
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
bookList();edit(0);coverage();route();
