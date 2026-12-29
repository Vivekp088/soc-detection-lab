"use strict";
// Safe to display. Secret values are read only inside the worker.
const connectors=[
  ["Cloudflare Families","host","Malware DNS filter"],
  ["Google Public DNS","host","DNS comparison"],
  ["RIPEstat","ip","Origin network"],
  ["RIPEstat · GeoLite","ip","Approximate IP location"],
  ["ARIN RDAP","ip","Network registration"],
  ["CIRCL","hash","Known-file database"],
  ["VirusTotal","ip host hash","Engine verdicts","VT_API_KEY"],
  ["AbuseIPDB","ip","Abuse reports · 90 days","ABUSEIPDB_API_KEY"],
  ["URLhaus","ip host hash","Malware distribution history","URLHAUS_AUTH_KEY"],
  ["ThreatFox","host hash","Threat indicators","THREATFOX_AUTH_KEY"],
  ["MalwareBazaar","hash","Malware file records","MALWAREBAZAAR_AUTH_KEY"],
  ["IP Guide","ip","Geolocation and network owner"],
  ["IPLocation.net","ip","Country comparison"],
  ["SANS ISC","ip","Internet Storm Center observations"],
  ["Quad9","host","Threat-filtering DNS"],
  ["CleanBrowsing","host","Security DNS filter"],
  ["Verisign RDAP","host","Registration date for .com and .net"],
  ["DISIFY","mail","Disposable email domain"],
  ["Google DNS · MX","mail","Mail routing and null MX"],
  ["Cloudflare DNS · SPF","mail","Published sender policy"],
  ["Google DNS · DMARC","mail","Published alignment policy"],
  ["Cloudflare DNS · MTA-STS","mail","Mail transport policy signal"],
  ["Google DNS · TLS-RPT","mail","TLS reporting signal"],
  ["Blocklist.de","ip","Reported IP activity"],
  ["urlscan history","host","Historical scan and TLS context"]
].map(([name,kinds,description,key],index)=>({name,kinds:kinds.split(" "),description,key,id:String(index)}));
function publicKind(value){
  if(typeof value!=="string"||value.length>253||/[\s/\\?#@]/.test(value))return "";
  if(/^[a-f0-9]{64}$/.test(value))return "hash";
  if(/^[0-9.]+$/.test(value)){
    const parts=value.split(".");
    if(parts.length!==4||!parts.every(x=>/^(0|[1-9]\d{0,2})$/.test(x)&&Number(x)<256))return "";
    const [a,b,c]=parts.map(Number);
    if([0,10,127].includes(a)||a>=224||(a===100&&b>=64&&b<=127)||(a===169&&b===254)||
      (a===172&&b>=16&&b<=31)||(a===192&&(b===168||b===0||b===88&&c===99))||
      (a===198&&(b===18||b===19||b===51&&c===100))||(a===203&&b===0&&c===113))return "";
    return "ip";
  }
  const labels=value.split("."),tld=labels.at(-1);
  if(labels.length<2||!/^[a-z]{2,63}$/.test(tld)||
    ["txt","pdf","eml","csv","json","doc","docx","xls","xlsx","ppt","pptx","exe","jpg","jpeg","png","gif","webp","log","zip","rar","html","test","example","invalid","local","localhost","internal","intranet","home","lan","corp","arpa","onion","private","alt"].includes(tld)||
    !labels.every(x=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)))return "";
  return "host";
}
