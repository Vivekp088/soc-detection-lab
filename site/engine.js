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
function analyze(name){return evaluate(input(name),name,"synthetic");}
const fields=["id","time","source","host","account","kind","image","argument_kind"];
function normalize(r){
if(!r||Array.isArray(r)||typeof r!=="object"||Object.keys(r).length!==fields.length||!fields.every(k=>Object.hasOwn(r,k)))throw Error("Invalid event fields");
for(const k of ["id","host","account"])if(!(k==="account"&&r[k]===null)&&(typeof r[k]!=="string"||!/^[A-Za-z0-9_-]{1,80}$/.test(r[k])))throw Error("Invalid pseudonymous token");
if(!["windows","linux","sysmon"].includes(r.source)||!["auth_failure","auth_success","process"].includes(r.kind)||(r.source==="sysmon")!==(r.kind==="process"))throw Error("Invalid source or kind");
if(r.image!==null&&(typeof r.image!=="string"||!/^[A-Za-z0-9_.-]{1,100}$/.test(r.image)))throw Error("Executable basename required");
if(![null,"encoded","plain","other"].includes(r.argument_kind)||r.kind!=="process"&&(r.image!==null||r.argument_kind!==null)||r.kind==="process"&&r.account!==null)throw Error("Invalid metadata");
const m=typeof r.time==="string"&&/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,6}))?Z$/.exec(r.time);
if(!m||m[1].startsWith("0000")||!Number.isFinite(Date.parse(m[1]+"Z"))||new Date(m[1]+"Z").toISOString().slice(0,19)!==m[1])throw Error("Use a valid UTC timestamp ending Z");
return Object.fromEntries(fields.map(k=>[k,k==="time"?m[1]+"."+(m[2]||"").padEnd(6,"0")+"Z":r[k]]));}
function importJSONL(text){if(typeof text!=="string"||new TextEncoder().encode(text).length>2097152)throw Error("Evidence exceeds 2 MiB");const rows=[];for(const [i,line] of text.replace(/^\uFEFF/,"").split(/\r?\n/).entries()){if(!line.trim())continue;try{rows.push(normalize(JSON.parse(line)));}catch(e){throw Error("Line "+(i+1)+": "+e.message);}}if(!rows.length)throw Error("No evidence");return evaluate(rows,"local","unverified-local");}
function micros(s){const m=/\.(\d{6})Z$/.exec(s);return BigInt(Date.parse(s))*1000n+BigInt(m?Number(m[1].slice(3)):0);}
function evaluate(records,name,provenance){const unique=new Map();let duplicates=0;
for(const r of records){if(unique.has(r.id)){if(JSON.stringify(unique.get(r.id))!==JSON.stringify(r))throw Error("Conflicting event ID: "+r.id);duplicates++;}else unique.set(r.id,r);}
if(unique.size>10000)throw Error("Too many unique events");const rows=[...unique.values()].sort((a,b)=>a.time.localeCompare(b.time)||a.id.localeCompare(b.id));
const alerts=[],quality=[],history=new Map();
for(const r of rows){if(r.kind==="process"){const image=(r.image||"").trim().toLowerCase();if(!image||(["powershell.exe","pwsh.exe"].includes(image)&&!["encoded","plain"].includes(r.argument_kind)))quality.push({id:r.id,reason:"Incomplete process metadata"});else if(["powershell.exe","pwsh.exe"].includes(image)&&r.argument_kind==="encoded")alerts.push({rule:"SOC-PROC-001",host:r.host,time:r.time,evidence:[r.id],reason:"Process category requires review"});continue;}
if(r.account===null){quality.push({id:r.id,reason:"Missing account correlation key"});continue;}
const key = JSON.stringify([r.source,r.host,r.account]);
if (r.kind === "auth_failure") {
  if (!history.has(key)) history.set(key, []);
  history.get(key).push(r);
  continue;
}
// Success consumes this key's entire history, so each failure is visited at most once.
// Keep the inclusive five-minute boundary and exclude simultaneous events.
const now = micros(r.time);
const failures = (history.get(key) || []).filter(event => {
  const age = now - micros(event.time);
  return age > 0n && age <= 300000000n;
});
history.delete(key);
if (failures.length >= 3) alerts.push({
  rule:"SOC-AUTH-001", host:r.host, time:r.time,
  evidence:[...failures.map(event => event.id), r.id],
  reason:"Repeated failures followed by success; verify context"
});
}
return {scenario:name,provenance,rows,duplicates,alerts,quality};}
return {analyze,input,scenarios,importJSONL};});
