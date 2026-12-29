// Only a public indicator reaches a fixed provider endpoint. Never fetch the submitted destination.
async function provider(name, url, parse, accept="application/json"){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),6000);
  try{
    const response=await fetch(url,{headers:{Accept:accept},redirect:"error",signal:controller.signal,cache:"no-store"});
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
async function enrich(value,kind){
  const q=encodeURIComponent(value);
  if(kind==="host"){
    const rows=await Promise.all([
      provider("Cloudflare Families","https://security.cloudflare-dns.com/dns-query?type=A&name="+q,dns,"application/dns-json"),
      provider("Google Public DNS","https://dns.google/resolve?type=A&name="+q,dns)
    ]);
    if(rows[0].status==="Zero address"&&rows[1].status==="Resolves"){
      rows[0].status="Filter signal";
      rows[0].detail="The malware filter returned a zero address while the comparison resolver returned a record. Hold for review.";
    }
    return rows;
  }
  if(kind==="ip")return Promise.all([
    provider("RIPEstat","https://stat.ripe.net/data/network-info/data.json?resource="+q,r=>{
      if(!Array.isArray(r.data?.asns))throw Error();
      return ["Network",r.data.asns.length?"Origin AS "+r.data.asns.join(", "):"No origin found"];
    }),
    provider("RIPEstat · GeoLite","https://stat.ripe.net/data/maxmind-geo-lite/data.json?resource="+q,r=>{
      const place=r.data?.located_resources?.[0]?.locations?.[0];
      if(!place?.country)throw Error();
      return ["Approximate region",[place.city,place.country].filter(Boolean).join(", ")+" · network estimate only"];
    }),
    provider("ARIN RDAP","https://rdap.arin.net/registry/ip/"+q,r=>{
      if(!r.name||r.objectClassName!=="ip network")throw Error();
      return ["Registration",[r.name,r.country].filter(Boolean).join(" · ")];
    })
  ]);
  if(kind==="hash")return [await provider("CIRCL","https://hashlookup.circl.lu/lookup/sha256/"+q,r=>{
    if(r["SHA-256"]?.toLowerCase()!==value)throw Error();
    return ["Known-file match","The exact digest is listed. This is not an antivirus verdict."];
  })];
  return [];
}
async function handle(request){
  const url=new URL(request.url);
  const headers={"Cache-Control":"private, no-store","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer"};
  if(url.pathname==="/api/check"){
    if(request.method!=="POST"||request.headers.get("X-Lab-Check")!=="1"||
       request.headers.get("Content-Type")!=="text/plain"||Number(request.headers.get("Content-Length")||0)>253)
      return new Response(null,{status:400,headers});
    const value=await request.text();
    const kind=publicKind(value);
    if(!kind)return new Response(null,{status:422,headers});
    const results=await enrich(value,kind);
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
