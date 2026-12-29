// Only a public indicator reaches a fixed provider endpoint. Never fetch the submitted destination.
async function provider(name, url, parse, accept="application/json",options={}){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),6000);
  try{
    const response=await fetch(url,{...options,headers:{Accept:accept,...options.headers},redirect:"error",signal:controller.signal,cache:"no-store"});
    if(response.status===429)return {name,status:"Rate limited",detail:"Provider quota reached. Retry later."};
    if([401,403].includes(response.status))return {name,status:"Access denied",detail:"Check provider access and plan."};
    if(name==="VirusTotal"&&response.status===404)return {name,status:"Unknown",detail:"No record for this indicator."};
    if(name==="CIRCL"&&response.status===404)return {name,status:"No known-file match",detail:"Unknown files still need review."};
    if(!response.ok)throw Error();
    const reader=response.body.getReader(),decoder=new TextDecoder();
    let data="",length=0;
    for(;;){
      const {value,done}=await reader.read();
      if(done)break;
      length+=value.length;
      if(length>262144){await reader.cancel();throw Error();}
      data+=decoder.decode(value,{stream:true});
    }
    const [status,detail]=parse(JSON.parse(data+decoder.decode()));
    return {name,status,detail:String(detail).slice(0,200)};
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
async function enrich(value,kind,selected,env){
  if(selected?.key)return [await optionalSource(selected,value,kind,env[selected.key])];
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
      return ["Approximate region",[place.city,place.country].filter(Boolean).join(", ")+" · network estimate only"];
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
    if(id!==null&&!selected?.kinds.includes(kind))return new Response(null,{status:422,headers});
    if(selected?.key&&!env[selected.key])return new Response(null,{status:409,headers});
    const results=await enrich(value,kind,selected,env);
    return Response.json({indicator:value,checked:new Date().toISOString(),results},{headers});
  }
  if(!["GET","HEAD"].includes(request.method))return new Response(null,{status:405,headers});
  let key=url.pathname.slice(1)||"index.html";
  if(!key.includes("."))key+=".html";
  if(!Object.hasOwn(assets,key))return new Response("Not found",{status:404,headers});
  const mime={html:"text/html",js:"text/javascript",css:"text/css",txt:"text/plain"};
  headers["Content-Type"]=(mime[key.split(".").pop()]||"text/plain")+"; charset=utf-8";
  return new Response(request.method==="HEAD"?null:assets[key],{headers});
}
export default {fetch:handle};
