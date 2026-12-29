"use strict";
const Insight=(()=>{
  const suffixes=new Set(suffixSnapshot.split(" ").map(rule=>{
    if(/^[\x00-\x7F]+$/.test(rule))return rule;
    const prefix=rule.match(/^(!|\*\.)/)?.[0]||"";
    try{return prefix+new URL("https://"+rule.slice(prefix.length)).hostname;}catch{return rule;}
  }));
  function domain(host){
    const labels=host.toLowerCase().replace(/\.$/,"").split(".");
    if(labels.length<2||/^[\d.]+$/.test(host))return "";
    for(let i=0;i<labels.length;i++){
      const tail=labels.slice(i).join(".");
      if(suffixes.has("!"+tail))return tail;
      if(suffixes.has(tail)||suffixes.has("*."+labels.slice(i+1).join(".")))return i?labels.slice(i-1).join("."):"";
    }
    return "";
  }
  function address(raw){
    if(raw.includes(":")){
      if(!/^[a-f\d:.]+$/i.test(raw))throw Error("Enter an IPv6 address without a zone ID.");
      let ip;
      try{ip=new URL("http://["+raw+"]/").hostname.slice(1,-1);}catch{throw Error("Invalid IPv6 address.");}
      const scope=ip==="::1"?"Loopback":ip==="::"?"Unspecified":/^f[cd]/.test(ip)?"Unique local":/^fe[89ab]/.test(ip)?"Link local":/^ff/.test(ip)?"Multicast":/^2001:db8:/.test(ip)?"Documentation":/^[23]...:/.test(ip)?"Global range · routing unverified":"Reserved or special";
      return {indicators:[ip],flags:[],facts:["IPv6 · "+scope,"Local classification only. Public lookups for IPv6 are unavailable."]};
    }
    if(!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(raw)||raw.split(".").some(x=>+x>255||String(+x)!==x))throw Error("Enter a valid IPv4 or IPv6 address.");
    const scope=publicKind(raw)?"Public range":/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(raw)?"Private":raw.startsWith("127.")?"Loopback":"Special or reserved";
    return {indicators:[raw],flags:[],facts:["IPv4 · "+scope,"Network ownership cannot establish a person's identity."]};
  }
  function linkDetails(r,raw){
    const u=new URL(raw.includes("://")?raw:"https://"+raw);
    const host=r.indicators[0],base=domain(host);
    r.destination={host,domain:base||"Unknown or not applicable",subdomain:base&&host!==base?host.slice(0,-base.length-1):"—",
      scheme:raw.includes("://")?u.protocol.slice(0,-1):"Unspecified",port:u.port||"Default",
      path:u.pathname.length>1?"Present · withheld":"Root",parameters:Array.from(u.searchParams).length,
      credentials:u.username||u.password?"Present · withheld":"Absent",fragment:u.hash?"Withheld":"None"};
    r.facts.push("Registered domain boundary · "+r.destination.domain+" (offline suffix snapshot, including private suffixes).",
      "Only the host is eligible for reputation checks. The page and its content remain unverified.");
  }
  const patterns=[
    ["Authentication code request",60,/\b(send|forward|share|provide|reply with|tell me|enter|confirm|read me)\b.{0,60}\b(otp|mfa code|2fa code|verification code|security code|one.time (?:passcode|code|password)|six.digit code|6.digit code|authentication code)\b/i],
    ["Credential phishing",55,/\b(send|share|provide|reply with|enter|confirm|verify|submit|give|tell me|re.enter|type)\b.{0,45}\b(password|passphrase|credentials|recovery phrase|login details)\b/i],
    ["Payroll diversion",55,/\b(change|update|replace|switch|redirect|move|reroute)\b.{0,60}\b(payroll|direct deposit|salary|bank details|bank account|routing number|payment instructions)\b/i],
    ["Financial request",30,/\b(wire|transfer|buy|purchase|pay|remit|send)\b.{0,45}\b(money|funds|gift cards?|bitcoin|crypto|invoice|payment|deposit|dollars|fee)\b/i],
    ["Procedure bypass",30,/\b(skip|bypass|ignore|avoid)\b.{0,45}\b(approval|callback|procedure|policy|verification|controls?)\b/i],
    ["Secrecy pressure",15,/\b(keep (?:this|it) (?:secret|confidential)|do not tell|don.t inform|between us|no calls)\b/i],
    ["Executive impersonation risk",20,/\b(ceo|chief executive|cfo|president|director)\b.{0,140}\b(gift card|transfer|urgent|wire|payment)/i],
    ["Recruitment scam indicators",35,/\b(interview|job offer|recruiter|employment|hiring)\b.{0,130}\b(upfront|equipment check|processing fee|deposit|pay for|purchase equipment)\b/i],
    ["Account suspension threat",30,/\b(account|access|mailbox)\b.{0,32}\b(locked|disabled|suspended|terminated|closed)\b.{0,90}\b(verify|sign in|click|restore|login)/i],
    ["Document sign-in request",20,/\b(shared|secure|view|open)\b.{0,35}\b(document|invoice|file|folder)\b.{0,70}\b(sign in|login|log in|authenticate)/i],
    ["Invoice payment change",35,/\binvoice\b.{0,100}\b(new account|new bank|updated payment|different account|revised payment)/i]
  ];
  function language(text){
    const raw=text.slice(0,125000).normalize("NFKC").replace(/[\u200b-\u200f\ufeff]/g,"").replace(/\s+/g," ");
    const sentences=raw.split(/[.!?;]\s+/).map(s=>s.replace(/\b(never|do not|don.t|will never|won.t|should not|must not)\s+(?:ask you to )?(?:send|share|provide|enter|give|verify)\b.{0,40}?\b(password|code|credentials|otp)\b/gi," "));
    return patterns.filter(([, ,regex])=>sentences.some(s=>regex.test(s))).map(([label,points])=>({label,points}));
  }
  function context(r,subject,body){
    const text=subject+" "+body;
    r.signals=language(text);
    if(/\b(urgent|immediately|today|within 24 hours|final notice)\b/i.test(text)&&/\b(password|verify|payment|wire|sign in|bank|credentials|gift cards?)\b/i.test(text))
      r.flags.push("Urgent wording accompanies a payment or account request. Confirm separately.");
    for(const reason of r.signals)r.flags.push(reason.label+" · review the request independently.");
    if(/\b(unsubscribe|special offer|limited time sale)\b/i.test(text))r.facts.push("Promotional wording detected. Consent and legitimacy unknown.");
  }
  function outcome(r,k){
    const m=r.mail,flags=r.flags;
    const gaps=r.facts.concat(flags).filter(x=>/incomplete|truncated|unavailable|skipped|stopped at|unsupported|unknown format|only the first|could not be parsed|first 30 links|limit reached|unparsed|unreadable|encrypted entry/i.test(x));
    if(m?.auth.some(x=>x.includes("unknown")))gaps.push("Some authentication results are absent.");
    if(m)gaps.push("Receiving gateway trust has not been verified.");
    if(k===2||k===1)gaps.push("No destination content was visited.");
    if(k>=4&&k<=6)gaps.push("No execution, signature validation or antivirus scan.");
    if(r.bulk?.skipped||r.bulk?.shortened)gaps.push("Some rows were skipped or shortened.");
    if(r.capped)gaps.push("Indicator or relationship display limit reached.");
    const high=m?m.score>=50:flags.some(x=>/MZ header|executable|Embedded credentials|impersonation|authentication code request|credential phishing/i.test(x));
    const risk=high?"High":flags.length?"Review":gaps.length?"Inconclusive":"No rule match";
    const category=m?.reasons.slice().sort((a,b)=>b.points-a.points)[0]?.label||
      (r.facts.some(f=>f.startsWith("Promotional"))?"Possible marketing":flags[0]||"No specific classification");
    const steps=m?.steps.slice()||[k===0?"Correlate with device, time and approved network records.":k<3?"Verify the service using a known bookmark. Keep the submitted URL closed.":k===7?"Review repeated observations by time and affected device.":"Keep the file closed. Compare its digest with approved records."];
    if(m?.reasons.some(x=>/Payroll|Financial|Invoice/.test(x.label)))steps.unshift("Pause the transaction and verify it by calling a known number.");
    if(m?.reasons.some(x=>/Authentication code/.test(x.label)))steps.unshift("Do not share codes or approve unexpected sign-in prompts.");
    if(m?.reasons.some(x=>/Recruitment/.test(x.label)))steps.unshift("Check the vacancy on the employer’s own careers site before paying or sharing documents.");
    return {risk,category,confidence:!gaps.length&&flags.length>1||m&&!m.limited&&m.reasons.length>=2?"Moderate":"Limited",
      coverage:gaps.length?"Partial":"Within local scope",gaps:[...new Set(gaps)],steps};
  }
  function benchmark(){
    const samples=[
      ["Send your verification code","Reply with the OTP","Provide a 6-digit code","Share your MFA code"],
      ["Enter your password","Give us your credentials","Verify the recovery phrase","Submit your login details"],
      ["Change my direct deposit","Update your routing number","Switch payroll","Redirect my salary"],
      ["Wire the funds","Buy gift cards","Transfer money","Pay the invoice"],
      ["Skip the callback","Avoid approval","Ignore policy","Bypass verification"],
      ["Keep this secret","Do not tell anyone","Keep it confidential","No calls"],
      ["The CEO needs a transfer","Director requests urgent help","CFO requested payment","President requests a wire"],
      ["Job offer requires a deposit","Interview requires a processing fee","Recruiter requests upfront costs","Employment requires you to purchase equipment"],
      ["Account locked please verify","Access suspended click now","Mailbox disabled sign in","Account closed restore now"],
      ["View document then sign in","Open file and authenticate","View the folder and log in","Open invoice to login"],
      ["Invoice has new bank details","Invoice with a new account","Invoice with updated payment info","Invoice for a different account"]
    ];
    const controls=["Never share your password","Do not send your security code","Your statement is available","Meeting moved to Friday","Payment received","Your password was changed","Your one-time code expires shortly","Your invoice is ready","Team lunch tomorrow","The job offer was accepted","Verification is complete","Document opened","Your salary statement","An order shipped","Thank you for your purchase","Your receipt is attached","Direct deposit completed","A transfer was received","Please read the handbook","Remember the safety training"];
    let hits=0,misses=0,falseAlarms=0,quiet=0;
    const errors=[];
    function run(text,label){
      for(const value of [text,text.toUpperCase(),"Hello. "+text.replaceAll(" ","  \n")+"!",text.slice(0,2)+"\u200b"+text.slice(2)]){
        const result=language(value);
        if(label){
          if(result.some(x=>x.label===label))hits++;else{misses++;errors.push(label+" · "+value);}
        }else if(result.length){falseAlarms++;errors.push("Control · "+value);}else quiet++;
      }
    }
    samples.forEach((group,i)=>group.forEach(x=>run(x,patterns[i][0])));
    controls.forEach(x=>run(x,null));
    return {hits,misses,falseAlarms,quiet,errors};
  }
  return {benchmark,domain,address,linkDetails,context,outcome,language};
})();
