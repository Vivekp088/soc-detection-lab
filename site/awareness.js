"use strict";
const cases = [
  {
    type:"Email", title:"Your payroll change is pending",
    fields:{"From":"Payroll Team <help@payroll.example>","Reply-To":"changes@outside.example","Authentication-Results":"DMARC fail (reported)"},
    body:"We need your banking details before 5 PM or your next payment may be delayed.",
    artifact:"Reply with your account details", context:"You did not request a change.",
    options:["Reply and ask whether this is legitimate","Contact payroll through the staff directory and report the message","Send just the last four digits"],correct:1,
    lesson:"Follow the reply address", clue:"changes@outside.example",
    why:"The reply goes outside the claimed payroll domain. The unexpected request, sensitive data and deadline increase concern. A reported authentication failure is a clue. Only the receiving system can verify it."
  },
  {
    type:"Web link",title:"Your shared document is ready",
    fields:{"Visible text":"Open files.example","Actual destination":"https://files.example.review.invalid/folder"},
    body:"Someone has shared the quarterly plan with you.",artifact:"Open shared document",
    context:"The file service you use is files.example.",
    options:["Use your bookmarked file service to look for the document","Open the link because it uses HTTPS","Trust the first two words in the address"],correct:0,
    lesson:"Read the complete hostname",clue:"files.example.review.invalid",
    why:"The familiar name is a prefix. The destination ends in review.invalid, a different domain. HTTPS protects the connection, but says nothing about the sender’s intent. On mobile, use the app’s link details or go directly to the service."
  },
  {
    type:"Attachment",title:"Revised invoice for approval",
    fields:{"From":"Billing <accounts@supplier.example>","Type shown":"Application","Size":"244 KB"},
    body:"Here is the PDF you requested. Open it today to avoid a late fee.",artifact:"Invoice_March.pdf.exe",
    context:"You were expecting a PDF. There is no actual file here.",
    options:["Rename the file to remove the last extension","Open it to see whether it looks like an invoice","Leave it closed and verify through the known supplier contact"],correct:2,
    lesson:"Look at the last extension",clue:".pdf.exe",
    why:"Windows may run an .exe as a program. A PDF label earlier in the name does not change its type. This could deliver malware. Report it without executing or forwarding the file."
  },
  {
    type:"Text message",title:"Delivery failed",
    fields:{"Sender":"Unknown number","Link preview":"https://parcel.example@billing.invalid/redelivery"},
    body:"We could not deliver your package. Pay a small redelivery fee before midnight.",artifact:"Reschedule for $1.20",
    context:"You are expecting a package, but no tracking number appears.",
    options:["Pay because the amount is small","Check your order through the original shopping app","Reply with your address"],correct:1,
    lesson:"The host comes after the @",clue:"billing.invalid",
    why:"In this URL, parcel.example is user information. The browser would connect to billing.invalid. A plausible delivery date does not verify a sender."
  },
  {
    type:"Browser notice",title:"Video playback requires an update",
    fields:{"Page":"watch.invalid","Prompt":"Install player update","Suggested download":"PlayerUpdate.exe"},
    body:"Your video player is out of date. Install now and ignore the warning to continue.",artifact:"Download update",
    context:"The notice is inside a webpage, not your device’s update settings.",
    options:["Close the page and check updates in system settings","Download it and run it once","Temporarily disable protection"],correct:0,
    lesson:"Check who is asking you to install software",clue:"Ignore the warning",
    why:"Fake updates can distribute malware. A webpage can imitate an operating system prompt. Use the device’s built-in updater or your approved software catalog."
  },
  {
    type:"Email",title:"A new device signed in",
    fields:{"From":"Security <alerts@account.example>","Reply-To":"alerts@account.example","Authentication-Results":"DMARC pass (reported)"},
    body:"A new device signed in at 09:12. Review recent activity in your account settings.",artifact:"No links or attachments",
    context:"You signed in on a new phone this morning.",
    options:["Assume this is definitely malicious","Assume reported DMARC proves the login was yours","Check the time and device in the official app"],correct:2,
    lesson:"Verify the event, even when the message looks ordinary",clue:"09:12 · new device",
    why:"The timing is plausible and there is no demand for secrets. Check the activity independently. If the device is unfamiliar, secure your account and report the sign-in."
  }
];
const byId = id=>document.getElementById(id);
function put(parent,tag,text){
  const node=document.createElement(tag);
  node.textContent=text;
  parent.append(node);
  return node;
}
let index=0;
const history=[];
function progress(){
  byId("completion").max=cases.length;
  byId("completion").value=history.length;
  byId("count").textContent="Message "+(index+1)+" of "+cases.length;
  byId("score").textContent=history.filter(Boolean).length+" recommended choices · "+history.length+" answered";
}
function answer(choice){
  if(history.length!==index)return;
  const current=cases[index],good=choice===current.correct;
  history.push(good);
  for(const [i,b] of Array.from(byId("choices").children).entries()){
    b.disabled=true;
    if(i===choice)b.setAttribute("aria-pressed","true");
  }
  const out=byId("answer");
  put(out,"h3",good?"Good decision":"A safer next step");
  if(!good)put(out,"p",current.options[current.correct]);
  put(out,"strong",current.lesson);
  put(out,"code",current.clue);
  put(out,"p",current.why);
  progress();
  if(history.length===cases.length){
    const review=cases.filter((c,i)=>!history[i]).map(c=>c.title);
    put(out,"h3","Practice complete");
    put(out,"p",review.length?"Review these scenarios on your next pass: "+review.join(" · "):"You chose the recommended response in every scenario.");
  }
  byId("advance").hidden=false;
  byId("advance").textContent=history.length===cases.length?"Practice again":"Next message";
  byId("advance").focus({preventScroll:true});
  out.scrollIntoView({block:"nearest"});
}
function render(){
  const current=cases[index];
  progress();
  for(const id of ["metadata","choices","answer"])byId(id).replaceChildren();
  byId("advance").hidden=true;
  byId("channel").textContent=current.type.toUpperCase()+" / FICTIONAL";
  byId("subject").textContent=current.title;
  for(const [key,value] of Object.entries(current.fields)){
    put(byId("metadata"),"dt",key);
    put(byId("metadata"),"dd",value);
  }
  byId("copy").textContent=current.body;
  byId("artifact").textContent=current.artifact;
  byId("context").textContent=current.context;
  current.options.forEach((option,i)=>{
    const b=put(byId("choices"),"button",option);
    b.onclick=()=>answer(i);
  });
}
byId("advance").onclick=()=>{
  index=(index+1)%cases.length;
  if(!index)history.length=0;
  render();
  byId("subject").focus();
};
render();
