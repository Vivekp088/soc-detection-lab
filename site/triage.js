"use strict";
// Pure evidence extraction. No network, navigation or HTML rendering.
const Triage = (() => {
  const sha = /^[a-f0-9]{64}$/i;
  function cleanInput(raw){
    const text=raw.trim();
    if(/[\r\n]/.test(text))return text;
    return text.replace(/^#{1,6}[ \t]+/,"").replace(/^hxxp(s?):\/\//i,"http$1://").replaceAll("[.]",".");
  }
  function domainReview(host){
    const labels=host.split(".");
    const flags=[],facts=[];
    // Limit this explanation to familiar single-label suffixes. Do not
    // guess a registrable boundary for multi-label or private suffixes.
    if(labels.length>=3&&["info","com","org","net","example","invalid"].includes(labels.at(-1))){
      const end=labels.slice(-2).join(".");
      const prefix=labels.slice(0,-2);
      facts.push("Hostname ends in "+end+". Labels to its left are subdomains.");
      for(const label of prefix){
        const stem=label.match(/^([a-z][a-z0-9-]{2,})com$/);
        if(stem&&prefix.length>=2){
          flags.push("Possible impersonation. “"+label+"” is a subdomain label under "+end+", not the domain "+stem[1]+".com. Verify the claimed sender separately.");
        }
      }
      if(prefix.slice(1).some(x=>["com","net","org","info"].includes(x)))
        flags.push("A domain-like name appears before "+end+". Check the actual destination.");
    }
    return {flags,facts};
  }
  function link(raw) {
    const value = cleanInput(raw);
    if (!value || value.length > 4096 || /[\s\\]/.test(value))
      throw Error("Enter one website or HTTP(S) URL without spaces.");
    let u;
    try { u = new URL(value.includes("://") ? value : "https://" + value); }
    catch { throw Error("Invalid website or link."); }
    if (!["http:", "https:"].includes(u.protocol) || !u.hostname.includes(".") ||
        !/^[a-z0-9.-]+$/.test(u.hostname)) throw Error("Use a domain or IPv4 address with HTTP(S).");
    const host = u.hostname.replace(/\.$/, "");
    const {flags,facts}=domainReview(host);
    if (u.username || u.password) flags.push("Embedded credentials obscure the destination.");
    if (u.protocol === "http:") flags.push("Unencrypted HTTP.");
    if (host.split(".").some(x => x.startsWith("xn--"))) flags.push("Internationalized name. Verify spelling.");
    if (/^[0-9.]+$/.test(host)) flags.push("Numeric destination. Verify ownership.");
    if (u.port) flags.push("Non-default port.");
    return {indicators:[host], flags, facts:["Destination: " + host,...facts,
      "Scheme: " + u.protocol.slice(0,-1), "Path, query and fragment omitted. No site visited."]};
  }
  function email(raw) {
    if (!raw.trim() || raw.length > 500000) throw Error("Paste up to 500,000 characters of plain email or raw headers.");
    if(!raw.includes("\n")&&!raw.includes(":"))raw="From: "+raw.trim();
    const head = raw.split(/\r?\n\r?\n/)[0].replace(/\r?\n[ \t]+/g," ");
    const domains = new Set(), flags = [], facts = [];
    function address(field) {
      const rows = head.split(/\r?\n/).filter(line => line.toLowerCase().startsWith(field + ":"));
      if (rows.length > 1) flags.push("Multiple " + field + " fields.");
      const line = rows[0] || "";
      const addr=(line.match(/<([^>]*)>/)?.[1] || line.slice(field.length+1)).trim();
      const match=addr.match(/^[^@\s<>]+@([a-z0-9.-]+\.[a-z]{2,63})$/i);
      if(line&&(!match||addr.split("@")[0].length>64||addr.length>254||addr.startsWith(".")||addr.includes("..")||addr.includes(".@")||/@-|\.-|-\./.test(addr))){
        flags.push("Invalid or unsupported "+field+" address format.");
        return "";
      }
      if (!match) return "";
      const domain = match[1].toLowerCase();
      domains.add(domain);
      facts.push(field + " domain: " + domain);
      const review=domainReview(domain);
      facts.push(...review.facts);
      flags.push(...review.flags);
      return domain;
    }
    const from = address("from"), reply = address("reply-to");
    const mailDomains=[...domains];
    if (!from) flags.push("Sender domain unavailable.");
    if (reply && from && reply !== from) flags.push("Reply-To differs from From.");
    const auth = head.split(/\r?\n/).filter(line => /^Authentication-Results:/i.test(line)).join(" ");
    for (const name of ["spf","dkim","dmarc"]) {
      const results = [...auth.matchAll(new RegExp("\\b" + name + "=(\\w+)", "gi"))].map(m=>m[1].toLowerCase());
      facts.push(name.toUpperCase() + " (reported): " + (results.join(", ").slice(0,80) || "unknown"));
      if (results.some(x=>["fail","softfail","permerror"].includes(x))) flags.push(name.toUpperCase()+" failure reported.");
    }
    const urls = raw.match(/https?:\/\/[^\s<>"']+/gi) || [];
    for (const item of urls.slice(0,20)) {
      try {
        const result = link(item);
        domains.add(result.indicators[0]);
        flags.push(...result.flags);
      } catch { flags.push("Unparsed link."); }
    }
    if (urls.length > 20) flags.push("Only the first 20 links inspected.");
    facts.push("Literal links: " + urls.length, "Headers are unverified. Encoded MIME parts and attachments are not inspected.");
    return {flags:[...new Set(flags)],facts:[...new Set(facts)],indicators:[...domains],mailDomains};
  }
  async function file(blob, digest) {
    if (!blob && !sha.test(digest.trim())) throw Error("Select a file or enter a SHA-256 digest.");
    if (blob && digest.trim()) throw Error("Choose one file or one digest.");
    if (blob && blob.size > 25*1024*1024) throw Error("File exceeds 25 MiB. Use a SHA-256 digest instead.");
    const flags = [], facts = ["Hash identification only. No execution or malware scan."];
    let hash = digest.trim().toLowerCase();
    if (blob) {
      const bytes = await blob.arrayBuffer();
      hash = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b=>b.toString(16).padStart(2,"0")).join("");
      facts.push(blob.size + " bytes");
      const sig = new Uint8Array(bytes,0,Math.min(4,bytes.byteLength));
      if (sig[0]===77 && sig[1]===90) flags.push("MZ header. Verify expected file type.");
      if (/\.(pdf|docx?|jpe?g|png|txt)\.(exe|js|scr|cmd|bat)$/i.test(blob.name)) flags.push("Double extension ending in executable type.");
    }
    return {flags, facts, indicators:[hash]};
  }
  function combine(item, report, now=Date.now()) {
    if (!item.indicators.includes(report.indicator) || !Array.isArray(report.sources) ||
        report.sources.length<1 || report.sources.length>10) throw Error("Report does not match this evidence.");
    const names = new Set();
    const age = now - Date.parse(report.checked);
    if (!Number.isFinite(age) || age<0 || age>86400000) throw Error("Use a report collected within the past 24 hours.");
    const facts = [], flags = [];
    for (const row of report.sources) {
      if (!["VirusTotal","URLhaus","AbuseIPDB","Talos","OTX","GreyNoise","RDAP","ThreatFox","MalwareBazaar","urlscan"].includes(row.name) || names.has(row.name) ||
          !["flagged","no flags","unknown","unavailable"].includes(row.status)) throw Error("Invalid source report.");
      names.add(row.name);
      facts.push(row.name + ": " + row.status);
      for (const [field,value] of Object.entries(row.context || {})) {
        if (!["country","network","asn","reports","score","detections","assessed"].includes(field) ||
            !(typeof value==="string" && value.length<=100 || Number.isSafeInteger(value) && value>=0))
          throw Error("Invalid context");
        facts.push(row.name+" · "+field+" = "+value);
      }
      if (row.status==="flagged") flags.push(row.name+" flagged this indicator.");
    }
    return {flags, facts:["Imported • "+report.indicator+" • "+new Date(report.checked).toISOString(),...facts]};
  }
  return {link,email,file,combine,cleanInput};
})();
if(typeof module!=="undefined") module.exports=Triage;
