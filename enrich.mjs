// Only a public indicator reaches a fixed provider endpoint. Never fetch the submitted destination.
async function provider(name, url, parse, accept="application/json",options={}){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),name==="SANS ISC"?11000:6000);
  try{
    const response=await fetch(url,{...options,headers:{Accept:accept,...options.headers},redirect:"error",signal:controller.signal,cache:"no-store"});
    if(response.status===429)return {name,status:"Rate limited",detail:"Provider quota reached. Retry later."};
    if([401,403].includes(response.status))return {name,status:"Access denied",detail:"Check provider access and plan."};
    if(name==="VirusTotal"&&response.status===404)return {name,status:"Unknown",detail:"No record for this indicator."};
    if(name==="CIRCL"&&response.status===404)return {name,status:"No known-file match",detail:"Unknown files still need review."};
    if(!response.ok)return {name,status:"Unavailable",detail:"Provider HTTP "+response.status+". No verdict."};
    const reader=response.body.getReader(),decoder=new TextDecoder();
    let data="",length=0;
    for(;;){
      const {value,done}=await reader.read();
      if(done)break;
      length+=value.length;
      if(length>262144){await reader.cancel();throw Error();}
      data+=decoder.decode(value,{stream:true});
    }
    const [status,detail,country,lat,lon]=parse(JSON.parse(data+decoder.decode()));
    return {name,status,detail:String(detail).slice(0,200),
      ...(Number.isFinite(lat)&&Number.isFinite(lon)&&Math.abs(lat)<=90&&Math.abs(lon)<=180?{lat:Math.round(lat),lon:Math.round(lon)}:{}),
      ...(/^[A-Z]{2}$/.test(country)?{country}:{})};
  }catch{return {name,status:"Unavailable",detail:"No usable response. Retry later."};}
  finally{clearTimeout(timer);}
}
function dns(data){
  if(data.Status===3)return ["No such domain","Resolver returned NXDOMAIN."];
  if(data.Status!==0)throw Error();
  const addresses=(data.Answer||[]).filter(r=>r.type===1);
  if(addresses.some(r=>r.data==="0.0.0.0"))return ["Zero address","Possible filtering or a sinkhole. Do not open the link."];
  return addresses.length?["Resolves","An IPv4 answer exists. This does not establish safety."]:["No IPv4 answer","No A record returned."];
}
function optionalSource(c,value,kind,key){
  const q=encodeURIComponent(value);
  const missing=["Unknown","No matching record. Safety unverified."];
  const positive=["Flagged","A matching threat record exists. Review its age and scope before acting."];
  if(c.name==="VirusTotal"){
    const type={ip:"ip_addresses",hash:"files",host:"domains"}[kind];
    return provider(c.name,"https://www.virustotal.com/api/v3/"+type+"/"+q,r=>{
      if(r.data?.id?.toLowerCase()!==value)throw Error();
      const stats=r.data.attributes.last_analysis_stats;
      const counts=["malicious","suspicious","harmless","undetected"].map(k=>stats[k]);
      if(counts.some(n=>!Number.isSafeInteger(n)||n<0)||!counts.some(Boolean))return missing;
      return [counts[0]||counts[1]?"Flagged":"No detections reported",
        counts[0]+" malicious · "+counts[1]+" suspicious · "+counts[3]+" undetected in last analysis."];
    },"application/json",{headers:{"x-apikey":key}});
  }
  if(c.name==="AbuseIPDB"){
    return provider(c.name,"https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress="+q,r=>{
      const d=r.data;
      if(d.ipAddress!==value||!Number.isInteger(d.totalReports)||!Number.isInteger(d.abuseConfidenceScore))throw Error();
      return [d.totalReports&&d.abuseConfidenceScore?"Flagged":"Unknown",
        d.totalReports+" reports in 90 days · confidence "+d.abuseConfidenceScore+"/100."];
    },"application/json",{headers:{Key:key}});
  }
  const headers={"Auth-Key":key};
  if(c.name==="URLhaus"){
    const field=kind==="hash"?"sha256_hash":"host";
    return provider(c.name,"https://urlhaus-api.abuse.ch/v1/"+(kind==="hash"?"payload":"host")+"/",r=>{
      if(r.query_status==="no_results")return missing;
      if(r.query_status!=="ok"||r[field]?.toLowerCase()!==value)throw Error();
      return positive;
    },"application/json",{headers,method:"POST",body:new URLSearchParams({[field]:value})});
  }
  if(c.name==="ThreatFox"){
    const body=kind==="hash"?{query:"search_hash",hash:value}:{query:"search_ioc",search_term:value,exact_match:true};
    return provider(c.name,"https://threatfox-api.abuse.ch/api/v1/",r=>{
      if(r.query_status==="no_result"||r.query_status==="no_results")return missing;
      if(r.query_status!=="ok"||!Array.isArray(r.data))throw Error();
      return r.data.some(x=>kind==="hash"?x.ioc:x.ioc?.toLowerCase()===value)?positive:missing;
    },"application/json",{headers:{...headers,"Content-Type":"application/json"},method:"POST",body:JSON.stringify(body)});
  }
  if(c.name==="MalwareBazaar"){
    return provider(c.name,"https://mb-api.abuse.ch/api/v1/",r=>{
      if(r.query_status==="hash_not_found")return missing;
      if(r.query_status!=="ok"||!r.data?.some(x=>x.sha256_hash?.toLowerCase()===value))throw Error();
      return positive;
    },"application/json",{headers,method:"POST",body:new URLSearchParams({query:"get_info",hash:value})});
  }
  throw Error();
}
// Return only filter outcomes, never a set of target addresses.
async function resolver(name,endpoint,host){
  const question=[0,0,1,0,0,1,0,0,0,0,0,0];
  for(const part of host.split("."))question.push(part.length,...new TextEncoder().encode(part));
  question.push(0,0,1,0,1);
  const control=new AbortController(),timer=setTimeout(()=>control.abort(),6500);
  try{
    const encoded=btoa(String.fromCharCode(...question)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
    const resp=await fetch(endpoint+"?dns="+encoded,{headers:{Accept:"application/dns-message"},
      signal:control.signal,redirect:"error",cache:"no-store"});
    if(resp.status===429)return {name,status:"Rate limited",detail:"Wait before retrying."};
    if(!resp.ok||!resp.headers.get("Content-Type")?.includes("application/dns-message"))return {name,status:"Unavailable",detail:"No DNS message. HTTP "+resp.status+"."};
    const b=new Uint8Array(await resp.arrayBuffer());
    if(b.length<question.length||b.length>65535||!(b[2]&128)||b[2]&2||b[4]||b[5]!==1)throw Error();
    if((b[3]&15)===3)return {name,status:"No such domain",detail:"NXDOMAIN can mean filtering or a missing domain."};
    if(b[3]&15)throw Error();
    let pos=question.length;
    for(let i=0;i<(b[6]*256+b[7]);i++){
      while(pos<b.length&&b[pos]&&b[pos]<64)pos+=1+b[pos];
      if(pos>=b.length)throw Error();
      pos+=b[pos]===0?1:2;
      if(pos+10>b.length)throw Error();
      const type=b[pos]*256+b[pos+1],size=b[pos+8]*256+b[pos+9];
      pos+=10;
      if(pos+size>b.length)throw Error();
      if(type===1&&size===4){
        if(b.slice(pos,pos+4).every(n=>n===0))return {name,status:"Zero address",detail:"Possible filtering or sinkhole."};
        return {name,status:"Resolves",detail:"An IPv4 record was returned. No safety verdict."};
      }
      pos+=size;
    }
    return {name,status:"No IPv4 answer",detail:"No A record returned."};
  }catch{return {name,status:"Unavailable",detail:"No usable DNS response."};}
  finally{clearTimeout(timer);}
}
function mailRecords(id,r){
  if(r.Status===3)return ["No record","No record at the exact name queried."];
  if(r.Status!==0)throw Error();
  const data=(r.Answer||[]).filter(x=>x.type===(id==="18"?15:16)).map(x=>x.data.replace(/"\s*"/g,"").replace(/^"|"$/g,"").trim());
  if(id==="18"){
    if(data.some(x=>/^0\s+\.$/.test(x)))return data.length===1?["Null MX","Domain explicitly declines incoming mail."]:["Conflicting records","Null MX appears alongside other mail routes."];
    return data.length?["MX present",data.length+" mail routes. Individual mailboxes are unverified."]:["No MX","Mail may fall back to address records."];
  }
  const matches=data.filter(x=>({"19":/^v=spf1(?:\s|$)/i,"20":/^v=DMARC1\s*;/i,"21":/^v=STSv1\s*;/i,"22":/^v=TLSRPTv1\s*;/i})[id].test(x));
  if(matches.length>1)return ["Conflicting records","Multiple policy records found at this name."];
  if(!matches.length)return ["No record","No matching policy at this exact name. Parent policies were not evaluated."];
  if(id==="19"){
    const all=matches[0].match(/\s([~?+-]?)all(?:\s|$)/i);
    return ["SPF published",all?"Contains "+(all[1]||"+")+"all. Actual sender authorization was not tested.":"Policy present. Sender authorization was not tested."];
  }
  if(id==="20"){
    const p=matches[0].match(/;\s*p\s*=\s*(none|reject|quarantine)\s*(?:;|$)/i);
    return ["DMARC published",p?"Requested policy · "+p[1]+". Message alignment unverified.":"Policy tag absent or unrecognized."];
  }
  return ["Record present",id==="21"?"STS marker present. No policy document fetched.":"TLS reporting marker present. Delivery not verified."];
}
function extraSource(c,value){
  const {name,id}=c,q=encodeURIComponent(value);
  if(id==="24")return provider(name,"https://urlscan.io/api/v1/search/?size=5&q="+encodeURIComponent('page.domain:"'+value+'"'),r=>{
    if(!Array.isArray(r.results))throw Error();
    const exact=r.results.filter(x=>x.page?.domain?.toLowerCase()===value);
    if(!exact.length)return ["Unknown","No exact host in the latest five search results."];
    const flagged=exact.some(x=>x.verdicts?.overall?.malicious===true);
    const info=exact.map(x=>{
      const date=Date.parse(x.task?.time);
      return [Number.isFinite(date)?new Date(date).toISOString().slice(0,10):"Undated",
        x.page.tlsIssuer||x.page.tlsIssuerName||x.page.tlsProtocol||"TLS unknown"].join(" · ");
    });
    return [flagged?"Flagged":"Historical context",info.join(" / ")+". Past scans only."];
  });
  if(id==="11")return provider(name,"https://ip.guide/"+q,r=>{
    if(r.ip!==value)throw Error();
    const as=r.network?.autonomous_system,place=r.location;
    if(!as?.name&&!place?.country)throw Error();
    let code=place?.country_code||place?.country;
    if(code?.length>2&&typeof Intl.DisplayNames==="function"){
      const names=new Intl.DisplayNames(["en"],{type:"region"});
      const alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZ";
      outer:for(const a of alphabet)for(const b of alphabet){
        if(names.of(a+b)===code){code=a+b;break outer;}
      }
    }
    return ["IP estimate",[place?.country,as?.name,as?.asn?"AS "+as.asn:""].filter(Boolean).join(" · "),code];
  });
  if(id==="12")return provider(name,"https://api.iplocation.net/v2/ip-country",r=>{
    const d=r.data||r;
    if(d.ip!==value||!d.country_code2)throw Error();
    return ["IP country",d.country_code2,d.country_code2];
  },"application/json",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({ip:value})});
  if(id==="13")return provider(name,"https://isc.sans.edu/api/ip/"+q+"?json",r=>{
    const d=r.ip;
    if(!d||d.number?.split(".").map(Number).join(".")!==value)return ["Unavailable","No matching IP record."];
    if(d.count==null||d.count==="")return ["Unknown","No observation count supplied."];
    if(!/^\d+$/.test(String(d.count)))throw Error();
    return [Number(d.count)>0?"Historical reports":"No reports returned",
      d.count+" reports"+(/^\d{4}-\d{2}-\d{2}$/.test(d.maxdate)?" · last "+d.maxdate:"")+". Shared infrastructure may have unrelated activity."];
  },"application/json",{headers:{"User-Agent":"SOCDetectionLab/1.0 (+https://github.com/Vivekp088/soc-detection-lab)"}});
  if(id==="23")return provider(name,"https://api.blocklist.de/api.php?format=json&ip="+q,r=>{
    const count=r.attacks??r.Attacks;
    if(!/^\d+$/.test(String(count)))return ["Unavailable","No supported report count."];
    return [Number(count)>0?"Historical reports":"No reports returned",count+" observations in provider window. Current intent unknown."];
  });
  if(id==="14")return resolver(name,"https://dns.quad9.net/dns-query",value);
  if(id==="15")return resolver(name,"https://doh.cleanbrowsing.org/doh/security-filter/",value);
  if(id==="16"){
    const root=value.split(".").slice(-2).join(".");
    const endpoint=root.endsWith(".net")?"https://rdap.verisign.com/net/v1/domain/":"https://rdap.verisign.com/com/v1/domain/";
    return provider(name,endpoint+encodeURIComponent(root),r=>{
      const date=r.events?.find(e=>e.eventAction==="registration")?.eventDate;
      if(r.ldhName?.toLowerCase()!==root||!Number.isFinite(Date.parse(date)))throw Error();
      return ["Registry date",root+" · registered "+new Date(date).toISOString().slice(0,10)+". Age alone is not a trust signal."];
    },"application/rdap+json");
  }
  if(id==="17")return provider(name,"https://disify.com/api/domain/"+q,r=>{
    if(r.domain?.toLowerCase()!==value||typeof r.disposable!=="boolean")throw Error();
    return [r.disposable?"Disposable domain":"Not listed as disposable","Domain-level result only. Mailbox and sender identity unverified."];
  });
  const prefix={"18":"","19":"","20":"_dmarc.","21":"_mta-sts.","22":"_smtp._tls."}[id];
  if(prefix===undefined)throw Error();
  const base=id==="19"||id==="21"?"https://cloudflare-dns.com/dns-query":"https://dns.google/resolve";
  return provider(name,base+"?type="+(id==="18"?"MX":"TXT")+"&name="+prefix+q,r=>mailRecords(id,r),"application/dns-json");
}
async function enrich(value,kind,selected,env){
  if(selected?.key)return [await optionalSource(selected,value,kind,env[selected.key])];
  if(selected&&Number(selected.id)>=11)return [await extraSource(selected,value)];
  const run=(name,...args)=>!selected||selected.name===name?provider(name,...args):null;
  const q=encodeURIComponent(value);
  if(kind==="host"){
    const rows=await Promise.all([
      run("Cloudflare Families","https://security.cloudflare-dns.com/dns-query?type=A&name="+q,dns,"application/dns-json"),
      run("Google Public DNS","https://dns.google/resolve?type=A&name="+q,dns)
    ]);
    if(rows[0]?.status==="Zero address"&&rows[1]?.status==="Resolves"){
      rows[0].status="Filter signal";
      rows[0].detail="The malware filter returned a zero address while the comparison resolver returned a record. Hold for review.";
    }
    return rows.filter(Boolean);
  }
  if(kind==="ip")return Promise.all([
    run("RIPEstat","https://stat.ripe.net/data/network-info/data.json?resource="+q,r=>{
      if(!Array.isArray(r.data?.asns))throw Error();
      return ["Network",r.data.asns.length?"Origin AS "+r.data.asns.join(", "):"No origin found"];
    }),
    run("RIPEstat · GeoLite","https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource="+q,r=>{
      const place=r.data?.located_resources?.[0]?.locations?.[0];
      if(!place?.country)throw Error();
      return ["Approximate region",[place.city,place.country].filter(Boolean).join(", ")+" · network estimate only",place.country,place.latitude,place.longitude];
    }),
    run("ARIN RDAP","https://rdap.arin.net/registry/ip/"+q,r=>{
      if(!r.name||r.objectClassName!=="ip network")throw Error();
      return ["Registration",[r.name,r.country].filter(Boolean).join(" · ")];
    })
  ].filter(Boolean));
  if(kind==="hash")return [await provider("CIRCL","https://hashlookup.circl.lu/lookup/sha256/"+q,r=>{
    if(r["SHA-256"]?.toLowerCase()!==value)throw Error();
    return ["Known-file match","The exact digest is listed. This is not an antivirus verdict."];
  })];
  return [];
}
// Immutable allowlist. Never forward user data, query strings or request headers.
const readers={
  "qr.js":["https://raw.githubusercontent.com/cozmo/jsQR/8e6a036beafa7053dd44b1b76ac578d22b1b3311/dist/jsQR.js","3325b0888fa4745c4e6940897d8c4f426fbaae76901fcbfe1871a04e90a51655"],
  "tesseract.min.js":["https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/dist/tesseract.min.js","000c27d9cd0def655f77b36c72a389c0ab13793aa31cb4d7aab56d09c0afbc7e"],
  "worker.min.js":["https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/dist/worker.min.js","576b7df7e3393e137e51849357c9adb53fe7ac1bb69bfa06cf3d61520f182c6d"],
  "tesseract-core-lstm.js":["https://cdn.jsdelivr.net/npm/tesseract.js-core@7.0.0/tesseract-core-lstm.js","6510efc4e8b45c5465df30679b9911ffe0071cd2ee982fa064e6f5136ef2de85"],
  "tesseract-core-lstm.wasm":["https://cdn.jsdelivr.net/npm/tesseract.js-core@7.0.0/tesseract-core-lstm.wasm","66b17df6e20c5329a17ffa9c202a47eaa3e32500b253d4c7f38e7f2bc01457c3"],
  "eng.traineddata":["https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/4.1.0/eng.traineddata","7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2"]
};
async function readerAsset(key){
  try{
    const [url,pin]=readers[key];
    const res=await fetch(url,{redirect:"error"});
    if(!res.ok)return new Response(null,{status:502});
    const bytes=await res.arrayBuffer();
    const hash=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",bytes)),b=>b.toString(16).padStart(2,"0")).join("");
    if(hash!==pin)return new Response(null,{status:412});
    return new Response(bytes,{headers:{"Content-Type":key.endsWith(".js")?"text/javascript":key.endsWith(".wasm")?"application/wasm":"application/octet-stream",
      "Cache-Control":"private, max-age=86400","X-Content-Type-Options":"nosniff","Content-Security-Policy":"default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'self'"}});
  }catch{return new Response(null,{status:503});}
}
async function handle(request,env={}){
  const url=new URL(request.url);
  const headers={"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer"};
  if(url.pathname==="/api/integrations"&&request.method==="GET"){
    return Response.json({enabled:connectors.filter(c=>!c.key||env[c.key]).map(c=>c.id)},{headers});
  }
  if(url.pathname==="/api/check"){
    if(request.method!=="POST"||request.headers.get("X-Lab-Check")!=="1"||
       request.headers.get("Content-Type")!=="text/plain"||Number(request.headers.get("Content-Length")||0)>253)
      return new Response(null,{status:400,headers});
    const value=await request.text();
    const kind=publicKind(value);
    if(!kind)return new Response(null,{status:422,headers});
    const id=request.headers.get("X-Lab-Provider");
    const selected=connectors.find(c=>c.id===id);
    if(id!==null&&!selected?.kinds.includes(kind)&&!(kind==="host"&&selected?.kinds.includes("mail")))return new Response(null,{status:422,headers});
    if(selected?.name==="Verisign RDAP"&&!/\.(com|net)$/.test(value))return new Response(null,{status:422,headers});
    if(selected?.key&&!env[selected.key])return new Response(null,{status:409,headers});
    const results=await enrich(value,kind,selected,env);
    return Response.json({indicator:value,checked:new Date().toISOString(),results},{headers});
  }
  if(!["GET","HEAD"].includes(request.method))return new Response(null,{status:405,headers});
  let key=url.pathname.slice(1)||"index.html";
  if(key.startsWith("readers/")&&Object.hasOwn(readers,key.slice(8)))return readerAsset(key.slice(8));
  if(!key.includes("."))key+=".html";
  if(!Object.hasOwn(assets,key))return new Response("Not found",{status:404,headers});
  const mime={html:"text/html",js:"text/javascript",css:"text/css",txt:"text/plain"};
  headers["Content-Type"]=(mime[key.split(".").pop()]||"text/plain")+"; charset=utf-8";
  return new Response(request.method==="HEAD"?null:assets[key],{headers});
}
export default {fetch:handle};
