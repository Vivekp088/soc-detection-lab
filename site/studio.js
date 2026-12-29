"use strict";
// A QR fixture encoding https://qr.example/ with a four-module quiet zone.
function exampleCanvas(){
  const rows=["1111111010011110001111111","1000001011101010001000001","1011101000111101001011101","1011101000100101001011101","1011101011110010001011101","1000001010010110001000001","1111111010101010101111111","0000000010111010000000000","1110011011100111011110011","1111000101100101111101011","0111101010010001011011101","0000100101000100101001000","1000001001011100111000001","0111110000001001101100011","1101111000101111000001101","0001000110011010001111000","1101111001000111111110010","0000000010100110100010001","1111111000110000101010001","1000001010100101100010011","1011101001111101111110011","1011101000101000010010110","1011101011001111010111011","1000001011011011110110000","1111111010100110101001001"];
  const canvas=node("canvas","Sample QR code and portal.example");
  canvas.width=640;canvas.height=520;
  const ctx=canvas.getContext("2d");
  ctx.fillStyle="white";ctx.fillRect(0,0,640,520);ctx.fillStyle="black";
  rows.forEach((row,y)=>Array.from(row).forEach((bit,x)=>{
    if(bit==="1")ctx.fillRect(170+12*x,48+12*y,12,12);
  }));
  ctx.font="52px sans-serif";ctx.textAlign="center";ctx.fillText("portal.example",320,465);
  return canvas;
}
function fileMode(file,fallback){
  if(/\.eml$/i.test(file.name)||file.type==="message/rfc822")return 3;
  if(fallback!==7&&/\.txt$/i.test(file.name))return 3;
  if(/\.(csv|log)$/i.test(file.name))return 7;
  if(/\.(docx?|xlsx?|pptx?|pdf|docm|xlsm|pptm)$/i.test(file.name))return 6;
  return /^image\//.test(file.type)?5:fallback;
}
function prepareStudio(k){
  const r=item,values=r.indicators.filter(publicKind);
  const optIn=k===7||(k===3&&$("blob").files.length)||$("samplePreview").firstChild;
  r.picks=new Set(values.slice(0,optIn?0:3));
  r.note="";
  const box=$("picks");
  if(values.length>1||!r.picks.size&&values.length){
    box.append(node("strong","Select up to five public indicators"));
    for(const x of values){
      const label=node("label",x),input=node("input","");
      input.type="checkbox";input.checked=r.picks.has(x);
      input.onchange=()=>{
        if(activeRequest||input.checked&&r.picks.size===5){input.checked=r.picks.has(x);return;}
        if(input.checked)r.picks.add(x);else r.picks.delete(x);
        liveData.clear();showChecks();
      };
      label.prepend(input);box.append(label);
    }
  }
  const relations=$("relations");
  if(r.preview){
    const preview=node("details","");
    preview.append(node("summary","Review OCR transcript · local only"),node("code",r.preview));
    relations.append(preview);
  }
  if(r.edges?.length){
    const panel=node("details","");panel.open=true;
    panel.append(node("summary","Evidence relationships · "+r.edges.length));
    for(const x of new Set(r.edges.map(e=>e[1]))){
      const row=node("div","","edgeRow");
      row.append(node("small",r.edges.filter(e=>e[1]===x).map(e=>e[0]).join(" / ")),node("code","→ "+x));
      panel.append(row);
    }
    relations.append(panel);
  }
  const related=saved.filter(s=>s.data?.indicators.some(x=>r.indicators.includes(x)));
  if(related.length)relations.append(action(related.length+" related cases →",()=>{
    $("historySearch").value=related[0].data.indicators.find(x=>r.indicators.includes(x));
    $("favorites").checked=false;drawSaved();location.hash="reportsView";
  }));
  const tools=$("handoff"),note=node("textarea",""),label=node("label","Analyst handoff · omit sensitive details");
  note.rows=2;note.maxLength=1800;note.oninput=()=>{r.note=note.value;};label.append(note);
  tools.append(label,action("Copy defanged",async()=>{
    try{await navigator.clipboard.writeText(r.indicators.map(x=>x.replaceAll(".","[.]")).join("\n"));$("checkNote").textContent="Indicators copied.";}
    catch{$("checkNote").textContent="Clipboard unavailable. Use the export options.";}
  }),action("JSON",()=>{if(checkedSummary())download("evidence.json",JSON.stringify(structuredReport(),null,2));}),
  action("CSV",()=>{if(checkedSummary())download("evidence.csv",csvReport());}),
  action("Print / PDF",()=>{
    const summary=checkedSummary();if(!summary)return;
    const sheet=node("article","","printSheet");
    sheet.append(node("h1","Investigation · "+$("kind").value),node("p",item.time),node("pre",summary));
    document.body.append(sheet);window.print();sheet.remove();
  }),action("Draft KB",()=>{
    const summary=checkedSummary();if(!summary)return;
    edit(-1,[$("kind").value+" review","",r.indicators.join(", "),summary.slice(0,3000),r.note||$("guide").innerText,"Verify against approved records before taking action.",r.time]);location.hash="kb";
  }));
}
function structuredReport(){
  const {time,indicators,facts,flags,edges,events,note}=item;
  return {time,mail:item.mail,type:$("kind").value,assessment:$("assessment").textContent,indicators,facts,flags,edges,events,note,
    checks:targets().filter(t=>liveData.has(t.key)).map(t=>({indicator:t.value,...liveData.get(t.key)})),imports:[...snapshots.values()]};
}
function csvReport(){
  const r=structuredReport(),rows=[["indicator","source","status","checked","detail"]];
  for(const x of r.indicators)rows.push([x,"Local","Extracted",r.time,""]);
  for(const s of r.checks)rows.push([s.indicator,s.name||"Provider",s.status,s.checked,s.detail]);
  for(const record of r.imports)for(const s of record.sources)rows.push([record.indicator,s.name+" (import)",s.status,record.checked,JSON.stringify(s.context||{})]);
  for(const flag of r.flags)rows.push(["","Local","Warning",r.time,flag]);
  return rows.map(row=>row.map(v=>{
    const s=String(v??"");return '"'+(/^\s*[=+@-]|^[\t\r\n]/.test(s)?"'":"")+s.replaceAll('"','""')+'"';
  }).join(",")).join("\r\n");
}
function drawRegion(rows,box){
  const countries=rows.filter(x=>x.country);
  if(!countries.length)return;
  const panel=node("details","");panel.open=true;
  panel.append(node("summary","IP geography · approximate network location"));
  const detail=node("p","Choose a location to see source attribution.");
  const map=node("canvas","");map.width=540;map.height=270;
  const ctx=map.getContext("2d");
  function plot(country){
    ctx.fillStyle="#0d2442";ctx.fillRect(0,0,540,270);ctx.strokeStyle="#284766";
    for(let i=0;i<=540;i+=45){ctx.beginPath();ctx.moveTo(i,0);ctx.lineTo(i,270);ctx.moveTo(0,i);ctx.lineTo(540,i);ctx.stroke();}
    ctx.fillStyle="#476786";
    for(const shape of [[10,35,100,12,207,45,152,79,140,110,112,120,86,83,52,61],[135,113,208,144,160,221,148,162],[242,91,302,82,342,138,304,189,284,146,233,126],[257,79,277,43,422,23,529,43,471,81,426,123,391,97,361,123,326,81],[438,163,478,148,505,188,459,199]]){
      ctx.beginPath();for(let j=0;j<shape.length;j+=2)ctx.lineTo(shape[j],shape[j+1]);ctx.fill();
    }
    for(const row of countries.filter(c=>Number.isFinite(c.lat)&&Number.isFinite(c.lon))){
      ctx.fillStyle=row.country===country?"#ffe28d":"#76efff";ctx.beginPath();ctx.arc((row.lon+180)*1.5,(90-row.lat)*1.5,6,0,Math.PI*2);ctx.fill();
    }
  }
  if(countries.some(c=>Number.isFinite(c.lat))){plot("");panel.append(map,node("small","Schematic map · rounded provider coordinates only"));}
  for(const code of new Set(countries.map(r=>r.country)))panel.append(action(code,()=>{
    plot(code);detail.textContent=countries.filter(c=>c.country===code).map(c=>c.name+" · "+c.detail).join(" / ");
  }));
  panel.append(detail);box.append(panel);
}
function studioReport(rows,title){
  const k=$("kind").selectedIndex;
  $("guide").textContent=k===3?"Verify requests through a known number. Compare From, Reply-To and the receiving gateway’s authentication results.":k>=4&&k<=6?"Keep the original closed. Confirm the sender and compare the digest against an approved copy.":k===7?"Compare repeated indicators with the event times and affected devices.":"Read the destination from the right. Use a trusted bookmark to verify a request. IP ownership alone cannot identify a sender.";
  const box=$("chronology");box.replaceChildren();
  drawRegion(rows,box);
  const times=[...(item.events||[]),item.time+" · Local review",
    ...rows.filter(s=>s.checked).map(s=>s.checked+" · "+s.name+" · "+s.status),
    ...[...snapshots.values()].map(s=>s.checked+" · Imported "+s.sources[0].name)];
  const panel=node("details","");
  panel.append(node("summary","Timeline · "+times.length+" observations"),node("code",times.sort().join("\n")));
  box.append(panel);
  for(const b of $("handoff").querySelectorAll("button"))b.disabled=!!activeRequest;
  for(const b of $("picks").querySelectorAll("input"))b.disabled=!!activeRequest||!b.checked&&item.picks.size>=5;
}
let baseline;
function historyTools(card,record){
  card.append(action(record.star?"Remove bookmark":"Bookmark",()=>{
    record.star=!record.star;write("incidents",saved);drawSaved();
  }),action("Compare",()=>{
    if(!baseline){baseline=record;$("comparison").textContent="Selected "+record.id+". Choose Compare on another investigation.";return;}
    const first=baseline;baseline=null;
    const previous=new Set(first.summary.split("\n")),next=new Set(record.summary.split("\n"));
    const changes=[...Array.from(next).filter(x=>!previous.has(x)).map(x=>"+ "+x),...Array.from(previous).filter(x=>!next.has(x)).map(x=>"− "+x)];
    $("comparison").replaceChildren(node("strong",first.id+" → "+record.id),node("code",changes.join("\n")||"No change"),action("Dismiss",()=>$("comparison").replaceChildren()));
  }));
  card.append(action("Delete saved case",()=>{
    if(!confirm("Delete this investigation from this browser?"))return;
    const rest=saved.filter(s=>s!==record);
    if(!write("incidents",rest))return;
    saved.splice(0,saved.length,...rest);baseline=null;$("comparison").replaceChildren();drawSaved();
  }));
  if(record.data?.indicators.length)card.append(action("Review indicators again",()=>{
    $("kind").selectedIndex=7;resetInput();$("trustedDomain").value="";
    $("raw").value=record.data.indicators.join("\n");location.hash="investigate";analyze(null,false);
  }));
}
async function measureRules(){
  const box=$("metrics"),file=$("validation").files[0];
  let tests=[["ordinary","https://pay.example"],["ordinary","https://news.example.org"],["ordinary","https://help.example.org/page"],["ordinary","https://a.example/search?q=hello"],
    ["review","https://company.example@other.example"],["review","http://plain.example"],["review","https://mail.companycom.other.invalid"],["review","https://a.example/?url=https%3A%2F%2Fb.example"]];
  if(file){
    if(file.size>200000){box.textContent="Use a validation CSV under 200 KB.";return;}
    tests=(await file.text()).split(/\r?\n/).map(parseRow).filter(r=>["review","ordinary"].includes(r[0])&&r.length===2).slice(0,200);
  }
  const start=performance.now(),misses=[];
  let tp=0,fp=0,tn=0,fn=0,invalid=0;
  for(const [label,url] of tests){
    try{
      const result=await Evidence.inspect(2,Triage.cleanInput(url),null,"");
      const yes=result.flags.length>0;
      if(yes!==(label==="review"))misses.push(label+" · "+result.indicators[0]);
      if(yes)label==="review"?tp++:fp++;else label==="review"?fn++:tn++;
    }catch{invalid++;}
  }
  const pct=(a,b)=>b?(100*a/b).toFixed(1)+"%":"—";
  box.replaceChildren(node("strong",(tp+tn+fp+fn)+" evaluated · "+invalid+" invalid · "+Math.round(performance.now()-start)+" ms"),
    node("p","Precision "+pct(tp,tp+fp)+" · Recall "+pct(tp,tp+fn)+" · False positives "+fp+" · Misses "+fn),
    node("p","Local warning rules on these examples only. No estimate of real-world phishing accuracy."));
  if(misses.length)box.append(node("code",misses.join("\n")));
}
$("measure").onclick=measureRules;
$("mode").onclick=()=>{
  const guided=$("combined").classList.toggle("guided");
  $("mode").textContent=guided?"Analyst view":"Guided view";$("mode").setAttribute("aria-pressed",String(guided));
};
$("historySearch").oninput=$("favorites").onchange=()=>drawSaved();
$("trustedDomain").oninput=()=>clearResults();
