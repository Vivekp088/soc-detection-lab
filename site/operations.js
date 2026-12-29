"use strict";
const $ = id => document.getElementById(id);
const node = (tag, text, type) => {
  const item = document.createElement(tag);
  item.textContent = text;
  if (type) item.className = type;
  return item;
};
function action(text, click) {
  const button = node("button", text);
  button.onclick = click;
  return button;
}
const cases = [
  {
    id:"241", severity:"High", name:"Payroll change request", user:"Maya · Finance", host:"FIN-02",
    brief:"Maya paused a bank account change. Is this really from the director?",
    sample:["Email · Inbox","Change my deposit before noon","From   Alex Chen <alex@northline.example>\nTo     Maya · Payroll","I’m in a meeting. Reply with the change form now and skip the callback this once."],
    clues:{
      "Reply address":"Replies go to pay@benefits-check.example. The visible sender uses northline.example. An unrelated reply domain needs verification.",
      "Mail gateway":"SPF failed and DKIM was absent. DMARC failed. Forwarding can affect authentication, so correlate this with the request.",
      "Company policy":"Payroll requires a callback using the directory number. The sender asks Maya to bypass that control."
    },
    events:[["08:41","Gateway","Message delivered under a monitoring policy."],["08:44","Finance","Maya reported the request without replying."],["08:48","Directory callback","Alex denies requesting a change. No payment edits recorded."]],
    key:"benefits-check.example", choices:["Reply directly to the sender and ask for signed bank documents","Hold the change, report impersonation and search related mail","Delete only Maya’s copy"], best:1,
    lesson:"The director denied the request through a trusted channel. Replying would reach the outside address. Review other recipients before closing the case."
  },
  {
    id:"242", severity:"High", name:"Invoice on a workstation", user:"Ben · Operations", host:"OPS-04",
    brief:"A vendor invoice was saved locally. Determine whether it ran before deciding how far to escalate.",
    sample:["Download · 184 KB","Invoice_731.pdf…","Downloads / Invoice_731.pdf.exe","The mail preview showed a document icon. No actual file is attached."],
    clues:{
      "File type":"The last extension is .exe. A document icon and .pdf in the middle do not make this a PDF.",
      "Header bytes":"4D 5A (MZ) is consistent with a Windows executable. That identifies a format, not malicious intent.",
      "Process history":"The endpoint recorded a process start for the downloaded file and a connection to benefits-check.example. No later telemetry is available."
    },
    events:[["08:47","Mail","External invoice delivered to Ben."],["08:51","Endpoint","Invoice_731.pdf.exe started on OPS-04."],["08:52","Proxy","Outbound connection to benefits-check.example."],["08:54","Sensor","Heartbeat lost. Cause unknown."]],
    key:"benefits-check.example", choices:["Isolate through IT, preserve evidence and scope the connection","Remove the local download, then wait for another sensor heartbeat","Assume the missing heartbeat means containment"],best:0,
    lesson:"Execution plus a related connection warrants escalation. Deleting a file cannot undo a process start. Confirm isolation with IT and check sensor health."
  },
  {
    id:"243",severity:"Medium",name:"Benefits poster in chat",user:"Iris · Design",host:"DES-01",
    brief:"Iris received a picture with a QR code. Inspect the destination without using a phone.",
    sample:["Image · Synthetic pattern, cannot be scanned","Open enrollment ends today","Scan to keep your coverage","Shared by a guest account in the staff channel."],
    clues:{
      "Reveal QR destination":"Simulated decode → northline.example.benefits-check.example/enroll. The ending points to benefits-check.example, outside the company.",
      "Image details":"The PNG is a lure. Nothing here shows that viewing the pixels ran code. The risk is following the embedded invitation.",
      "HR calendar":"Enrollment ended last week. HR directs staff to the bookmarked portal and confirms no extension."
    },
    events:[["08:50","Chat","Guest shared poster with 12 staff."],["08:55","Staff report","Iris did not scan it."],["08:58","IT","Personal phone activity is outside company logs."]],
    key:"benefits-check.example",choices:["Ask the guest to verify the poster through the same chat thread","Close because the image is a PNG","Report the post and check who followed it"],best:2,
    lesson:"Verify through the known HR portal. Ask about scans and submitted credentials privately. A clean desktop history cannot rule out phone activity."
  },
  {
    id:"244",severity:"High",name:"Sign-in after a shared link",user:"Iris · Design",host:"DES-01",
    brief:"Iris opened a separate benefits link in an email. Check the destination and identity records.",
    sample:["Browser history · Text only","Northline employee sign-in","https://northline.example@benefits-check.example/login","Iris remembers entering a password. She closed the page at the next prompt."],
    clues:{
      "Actual host":"The browser treats northline.example before @ as user information. The host is benefits-check.example.",
      "HTTPS":"Encryption protects the connection to the destination. It does not establish that the destination belongs to HR.",
      "Identity log":"A new browser attempted to sign in. MFA was denied. No successful session appears in the supplied time range."
    },
    events:[["09:02","Proxy","DES-01 visited benefits-check.example."],["09:04","Employee","Password entered on the external form."],["09:06","Identity","Unrecognized MFA request denied."]],
    key:"benefits-check.example",choices:["Close because MFA blocked one attempt","Escalate exposure, reset via IT and review active sessions","Block the destination and wait for further sign-in alerts before recovery"],best:1,
    lesson:"Treat the password as exposed. Use the approved recovery channel, revoke suspect sessions and review sign-ins. A denied prompt alone cannot establish account takeover."
  },
  {
    id:"245",severity:"Medium",name:"Unexpected document share",user:"Leo · Sales",host:"SAL-03",
    brief:"Leo flagged an unfamiliar supplier name. Decide whether the same campaign explains this report.",
    sample:["Email · Shared document","Q4 supplier schedule","From   Docs <share@northline.example>","A new schedule is available in your existing workspace."],
    clues:{
      "Destination":"docs.northline.example is the company document service in the training directory.",
      "Authentication":"Aligned DKIM and DMARC pass. A compromised account could still pass these checks.",
      "Independent check":"Leo opened his saved workspace shortcut. The same document was present and procurement confirmed the share on a known number."
    },
    events:[["09:10","Workspace","Procurement shared schedule with Sales."],["09:11","Gateway","Notification delivered."],["09:17","Callback","Procurement confirmed the recipient and document."]],
    key:"docs.northline.example",choices:["Document independent confirmation and close as expected","Quarantine all shares from Procurement until the supplier is verified","Trust every future email from this sender"],best:0,
    lesson:"The service record and independent callback support this specific share. Avoid blanket allowlists or blocks."
  }
];
function read(key,fallback) {
  try {return JSON.parse(localStorage.getItem("soc.v4."+key)) ?? fallback;}
  catch {return fallback;}
}
function write(key,value) {
  try {localStorage.setItem("soc.v4."+key,JSON.stringify(value));return true;}
  catch {$("notice").textContent="Storage unavailable. Export before leaving.";return false;}
}
function fresh(){return cases.map(()=>({owner:"Unassigned",notes:"",examined:[],attempts:[],resolved:false,classification:"",confidence:"Low",log:[],traced:false}));}
const work = read("shift",fresh());
let selected = read("selected",0);
function persist(){write("shift",work);write("selected",selected);}
function logEntry(text,i=selected) {
  work[i].log.push(new Date().toISOString()+" · "+text);
  persist();
}
function queue(sync=false) {
  persist();
  const matches=[];
  const open = work.filter(w=>!w.resolved).length;
  const high = cases.filter((c,i)=>c.severity==="High" && !work[i].resolved).length;
  $("stats").replaceChildren();
  for (const [value,label] of [[open,"Open"],[high,"High open"],[work.filter(w=>!w.resolved&&w.owner==="Unassigned").length,"Unassigned"],[cases.length-open,"Reviewed"]]) {
    const metric = node("div",label);
    metric.prepend(node("b",value));
    $("stats").append(metric);
  }
  $("reports").replaceChildren();
  const term = $("find").value.toLowerCase().trim();
  cases.forEach((c,i)=>{
    const w = work[i];
    if (![true,!w.resolved,c.severity==="High"&&!w.resolved,w.owner==="Me",!w.resolved&&w.owner==="Unassigned",w.resolved][$("filter").selectedIndex]) return;
    if (![c.name,c.user,c.host,c.key,c.id].join(" ").toLowerCase().includes(term)) return;
    matches.push(i);
    const row = action(c.name,()=>select(i,true));
    row.setAttribute("aria-pressed",String(i===selected));
    row.prepend(node("small",c.severity+" · #"+c.id+" · "+c.events[0][0],c.severity),document.createElement("br"));
    row.append(node("span",c.user+" · "+c.host),node("span",(w.resolved?"Reviewed":"Open")+" · "+w.owner));
    $("reports").append(row);
  });
  const n = $("reports").childElementCount;
  $("count").textContent = n+" of "+cases.length;
  $("case").hidden=!n;
  if(sync && n && !matches.includes(selected)) return select(matches[0],false);
  if (!n) $("reports").append(node("p","No matches. Clear search or change the filter."));
}
function view(index) {
  if(index===1 && !work[selected].traced){work[selected].traced=true;logEntry("Timeline opened");decide();}
  ["inspect","activity","decision"].forEach((id,j)=>{
    $(id).hidden = j!==index;
    const tab = $("views").children[j];
    tab.setAttribute("aria-pressed",String(j===index));
    tab.onclick = ()=>view(j);
  });
  if(index>0) $("views").children[index].focus();
}
function decide() {
  const c = cases[selected], w = work[selected];
  $("actions").replaceChildren();
  $("progress").textContent=w.examined.length+"/3 clues · "+(w.traced?"Timeline checked":"Open Trace")+" · Inspect two clues, review the timeline and record your reasoning before deciding.";
  c.choices.forEach((choice,i)=>{
    const button = action(choice,()=>{
      if(w.examined.length<2 || !w.traced || !w.classification || w.notes.trim().length<15){
        $("result").textContent="Inspect two clues, open Trace, choose a classification and add at least 15 characters of reasoning.";
        return;
      }
      w.attempts.push(choice);
      w.resolved = i===c.best && w.classification===(c.id==="245"?"Expected activity":"Suspected incident");
      logEntry(w.classification+" · "+w.confidence+" confidence · "+choice+" · "+(w.resolved?"Reviewed":"Reconsider"));
      decide();
      queue();
    });
    button.disabled = w.resolved;
    if(w.attempts.at(-1)===choice) button.setAttribute("aria-pressed","true");
    $("actions").append(button);
  });
  $("result").textContent = w.attempts.length ? (w.resolved?"Recommended response. ":"Reconsider this action. ")+c.lesson : "";
}
function select(i,focus) {
  selected = i;
  const c = cases[i], w = work[i];
  $("meta").textContent = "#"+c.id+" / "+c.user+" / "+c.host;
  $("title").textContent = c.name;
  $("brief").textContent = c.brief;
  $("owner").value = w.owner;
  $("note").value = w.notes;
  $("classification").value=w.classification;
  $("confidence").value=w.confidence;
  $("attach").textContent="Attach summary to #"+c.id;
  $("artifact").replaceChildren(...c.sample.map((text,j)=>node(["small","strong","code","div"][j],text,c.id==="243"&&j===1?"poster":"")));
  $("clues").replaceChildren();
  $("finding").textContent = "";
  for (const [label,detail] of Object.entries(c.clues)) {
    const clue = action(label,()=>{
      if (!w.examined.includes(label)) {w.examined.push(label);logEntry("Examined "+label);decide();}
      clue.textContent = "✓ "+label;
      $("finding").textContent = detail;
    });
    if(w.examined.includes(label)) clue.textContent = "✓ "+label;
    $("clues").append(clue);
  }
  $("events").replaceChildren(...c.events.map(([time,source,detail])=>{
    const item = node("li",detail);
    item.prepend(node("small",time+" · "+source));
    return item;
  }));
  $("links").replaceChildren(node("code",c.key));
  const related = cases.map((other,j)=>({other,j})).filter(({other,j})=>i!==j && other.key===c.key);
  for(const {other,j} of related) $("links").append(action("#"+other.id+" · "+other.name+" →",()=>{$("find").value="";$("filter").selectedIndex=0;select(j,true);}));
  $("links").append(node("p",related.length?"A shared domain suggests a connection. Check each event before assuming a shared cause.":"No matching domain in the other reports."));
  view(0);
  decide();
  queue();
  if(focus) {
    $("title").focus({preventScroll:true});
    $("case").scrollIntoView({block:"nearest"});
    if(matchMedia("(max-width:760px)").matches) $("case").scrollIntoView();
  }
}
$("owner").onchange = ()=>{work[selected].owner = $("owner").value; logEntry("Assigned to "+work[selected].owner); queue(true);};
$("note").oninput = ()=>{work[selected].notes = $("note").value;persist();};
for(const field of ["classification","confidence"]) $(field).onchange=()=>{work[selected][field]=$(field).value;work[selected].resolved=false;decide();queue(true);};
$("find").oninput = ()=>queue(true);
$("filter").onchange = ()=>queue(true);
$("trace").onclick = ()=>view(1);
$("respond").onclick = ()=>view(2);
$("retry").onclick = ()=>{
  Object.assign(work[selected],{examined:[],attempts:[],resolved:false,traced:false,classification:"",notes:""});
  logEntry("Report reopened");
  select(selected,true);
};
$("save").onclick = ()=>{
  const shift = cases.map((c,i)=>({report:c.id,name:c.name,device:c.host,domain:c.key,...work[i]}));
  const link = document.createElement("a");
  link.href = URL.createObjectURL(new Blob([JSON.stringify({simulation:true,shift},null,2)],{type:"application/json"}));
  link.download = "northline-training-shift.json";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),5000);
};
select(selected,false);
