(function(root,factory){const api=factory();if(typeof module==="object"&&module.exports)module.exports=api;else root.SOC=api;})(globalThis,function(){
"use strict";
const fixture=[{"id":"W01","time":"2026-01-12T10:00:00Z","source":"windows","host":"host-a","account":"user-a","kind":"auth_failure","image":null,"argument_kind":null},{"id":"W02","time":"2026-01-12T10:01:00Z","source":"windows","host":"host-a","account":"user-a","kind":"auth_failure","image":null,"argument_kind":null},{"id":"W03","time":"2026-01-12T10:02:00Z","source":"windows","host":"host-a","account":"user-a","kind":"auth_failure","image":null,"argument_kind":null},{"id":"W04","time":"2026-01-12T10:03:00Z","source":"windows","host":"host-a","account":"user-a","kind":"auth_success","image":null,"argument_kind":null},{"id":"W05","time":"2026-01-12T10:01:00Z","source":"windows","host":"host-b","account":"user-a","kind":"auth_failure","image":null,"argument_kind":null},{"id":"W06","time":"2026-01-12T10:05:00Z","source":"windows","host":"host-b","account":null,"kind":"auth_failure","image":null,"argument_kind":null},{"id":"S01","time":"2026-01-12T10:04:00Z","source":"sysmon","host":"host-a","account":null,"kind":"process","image":"powershell.exe","argument_kind":"encoded"},{"id":"S02","time":"2026-01-12T10:05:00Z","source":"sysmon","host":"host-a","account":null,"kind":"process","image":"powershell.exe","argument_kind":null},{"id":"S03","time":"2026-01-12T10:06:00Z","source":"sysmon","host":"host-b","account":null,"kind":"process","image":"editor.exe","argument_kind":"plain"},{"id":"L01","time":"2026-01-12T10:00:00Z","source":"linux","host":"host-c","account":"user-b","kind":"auth_failure","image":null,"argument_kind":null},{"id":"L02","time":"2026-01-12T10:03:00Z","source":"linux","host":"host-c","account":"user-b","kind":"auth_failure","image":null,"argument_kind":null},{"id":"L03","time":"2026-01-12T10:06:00Z","source":"linux","host":"host-c","account":"user-b","kind":"auth_failure","image":null,"argument_kind":null},{"id":"L04","time":"2026-01-12T10:07:00Z","source":"linux","host":"host-c","account":"user-b","kind":"auth_success","image":null,"argument_kind":null}];
const scenarios=["reference","duplicate","missing-account","different-host","reverse","conflict"];
function input(name){const rows=JSON.parse(JSON.stringify(fixture));switch(name){
case "reference":return rows;case "duplicate":return [...rows,rows[0]];
case "missing-account":rows.find(r=>r.id==="W02").account=null;return rows;
case "different-host":rows.find(r=>r.id==="W02").host="host-z";return rows;
case "reverse":return rows.reverse();
case "conflict":return [...rows,{...rows[0],host:"host-z"}];
default:throw Error("Unknown scenario");}}
function analyze(name){const unique=new Map();let duplicates=0;
for(const r of input(name)){if(unique.has(r.id)){if(JSON.stringify(unique.get(r.id))!==JSON.stringify(r))throw Error("Conflicting event ID: "+r.id);duplicates++;}else unique.set(r.id,r);}
const rows=[...unique.values()].sort((a,b)=>a.time.localeCompare(b.time)||a.id.localeCompare(b.id));
const alerts=[],quality=[],history=new Map();
for(const r of rows){if(r.kind==="process"){const image=(r.image||"").trim().toLowerCase();if(!image||(["powershell.exe","pwsh.exe"].includes(image)&&!["encoded","plain"].includes(r.argument_kind)))quality.push({id:r.id,reason:"Incomplete process metadata"});else if(["powershell.exe","pwsh.exe"].includes(image)&&r.argument_kind==="encoded")alerts.push({rule:"SOC-PROC-001",host:r.host,time:r.time,evidence:[r.id],reason:"Process category requires review"});continue;}
if(r.account===null){quality.push({id:r.id,reason:"Missing account correlation key"});continue;}
const key=JSON.stringify([r.source,r.host,r.account]);let q=(history.get(key)||[]).filter(x=>Date.parse(r.time)-Date.parse(x.time)<=300000);
if(r.kind==="auth_failure")q.push(r);else{if(q.length>=3)alerts.push({rule:"SOC-AUTH-001",host:r.host,time:r.time,evidence:[...q.map(x=>x.id),r.id],reason:"Repeated failures followed by success; verify context"});q=[];}history.set(key,q);}
return {scenario:name,provenance:"synthetic",rows,duplicates,alerts,quality};}
return {analyze,input,scenarios};});
