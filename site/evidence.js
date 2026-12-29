"use strict";
const Evidence=(()=>{
  const decoder=new TextDecoder();
  function binary(bytes){
    let s="";
    for(let i=0;i<bytes.length;i+=16384)s+=String.fromCharCode(...bytes.subarray(i,i+16384));
    return s;
  }
  function decodePart(text,encoding){
    if(encoding==="base64")text=atob(text.replace(/\s/g,""));
    if(encoding==="quoted-printable")text=text.replace(/=\r?\n/g,"").replace(/=([0-9a-f]{2})/gi,(_,x)=>String.fromCharCode(parseInt(x,16)));
    return Uint8Array.from(text,c=>c.charCodeAt(0));
  }
  function header(head,key){
    return head.split(/\r?\n/).find(l=>l.toLowerCase().startsWith(key+":"))?.slice(key.length+1).trim().slice(0,900)||"";
  }
  function encodedWords(s){
    return s.replace(/=\?([\w-]+)\?([bq])\?([^?]+)\?=/gi,(_,charset,kind,str)=>{
      try{return new TextDecoder(charset).decode(decodePart(kind.toLowerCase()==="q"?str.replaceAll("_"," "):str,kind.toLowerCase()==="b"?"base64":"quoted-printable"));}
      catch{return "[unreadable header]";}
    });
  }
  function add(r,indicator,source){
    if(!indicator||r.indicators.length>=40)return;
    if(!r.indicators.includes(indicator))r.indicators.push(indicator);
    r.edges??=[];
    if(r.edges.length<60&&!r.edges.some(e=>e[0]===source&&e[1]===indicator))r.edges.push([source,indicator]);
  }
  function inspectText(r,text,source){
    text=text.slice(0,500000).replaceAll("&amp;","&").replaceAll("[.]",".");
    const urls=text.match(/h(?:tt|xx)ps?:\/\/[^\s<>"']+/gi)||[];
    for(const raw of urls.slice(0,30)){
      try{
        const link=Triage.link(raw.replace(/[.,);]+$/,""));
        add(r,link.indicators[0],source);r.flags.push(...link.flags);
      }catch{r.facts.push("An embedded link could not be parsed.");}
    }
    if(urls.length>30)r.facts.push("First 30 links inspected in this section.");
    if(/\b(urgent|immediately|within 24 hours|account suspended|final notice|expires today)\b/i.test(text)&&/\b(password|verify|payment|wire|sign in|bank|credentials|gift cards?)\b/i.test(text))
      r.flags.push("Urgent wording accompanies a payment or account request. Confirm separately.");
    for(const m of text.matchAll(/<a\b[^>]{0,1000}\bhref\s*=\s*["']([^"']{1,2048})["'][^>]{0,500}>([^<]{1,256})<\/a>/gi)){
      try{
        const actual=Triage.link(m[1]).indicators[0],display=Triage.link(m[2]).indicators[0];
        if(actual!==display)r.flags.push("Link label shows "+display+" but the destination is "+actual+".");
      }catch{ /* Non-URL button labels have no comparable host. */ }
    }
  }
  // Count each type of evidence once, even in repeated MIME alternatives.
  function assessMail(r){
    const rules=[
      [/DMARC failure/,25,"DMARC failure reported"],
      [/SPF failure|DKIM failure/,10,"SPF or DKIM failure reported"],
      [/Reply-To differs/,15,"Replies go to another domain"],
      [/Multiple from|Multiple reply-to|Possible impersonation|domain-like name|outside the expected/i,20,"Sender or domain needs verification"],
      [/Link label shows|Embedded credentials/,35,"Disguised link destination"],
      [/Numeric destination|Internationalized name|Non-default port|Unencrypted HTTP/,10,"Unusual or insecure link"],
      [/Urgent wording/,20,"Urgent payment or account request"],
      [/MZ header|Double extension|Active attachment/,45,"Potentially executable attachment"],
      [/Archive attachment/,10,"Archive contents unverified"]
    ];
    const reasons=rules.filter(([pattern])=>r.flags.some(f=>pattern.test(f)))
      .map(([,points,label])=>({points,label}));
    const score=Math.min(100,reasons.reduce((n,x)=>n+x.points,0));
    const limited=[...r.flags,...r.facts].some(x=>/unavailable|unsupported|skipped|limit reached|incomplete|stopped at|could not be parsed|First 30 links|Unparsed link|truncated/i.test(x));
    const verdict=score>=50?"High risk · suspected phishing":score>=20||r.flags.length?"Review before acting":limited?"Insufficient evidence":"Few warning signs";
    const steps=[score>=50?"Hold the message and report it to your security team. Preserve the original email.":"Verify unexpected requests through a known contact before replying or opening anything."];
    if(limited)steps.push("Review is incomplete. Check the original message and gateway records.");
    if(r.attachments.length)steps.push("Keep attachments closed. Compare their hashes against approved internal records.");
    if(score>=20)steps.push("If you entered a password, use the official site to change it and revoke active sessions.");
    const auth=r.facts.filter(f=>/^(SPF|DKIM|DMARC) /.test(f));
    r.mail={score,verdict,limited,reasons,auth,steps,attachments:r.attachments};
  }
  async function message(text,isBinary=false){
    if(text.length>8*1024*1024)throw Error("Email limit is 8 MiB.");
    const str=isBinary?text:binary(new TextEncoder().encode(text));
    const first=str.search(/\r?\n\r?\n/);
    const hasHeaders=/^(?:from|to|reply-to|subject|date|received|delivered-to|return-path|authentication-results|mime-version|content-[\w-]+|arc-[\w-]+|x-[\w-]+|message-id|dkim-signature):/im.test(first<0?str:str.slice(0,first));
    const head=encodedWords((!hasHeaders?"":first<0?str:str.slice(0,first)).replace(/\r?\n[ \t]+/g," "));
    if(head.length>100000)throw Error("Headers exceed the inspection limit.");
    if(!str.trim())throw Error("Choose a non-empty message.");
    const r=Triage.email(head||(/^[^\s@]+@[^\s@]+$/.test(str)?str:"From:"));
    r.attachments=[];
    r.facts=r.facts.filter(s=>!s.startsWith("Literal links")&&!s.startsWith("Headers are"));
    r.facts.push("Authentication fields are reported values. Verify them against your receiving mail system.");
    r.events=[];
    for(const name of ["from","reply-to","return-path"]){
      const address=header(head,name);
      const domain=address.match(/@([a-z0-9.-]+\.[a-z]{2,63})\b/i)?.[1]?.toLowerCase();
      if(domain){
        add(r,domain,name);
        if(name==="return-path")r.facts.push("Return-Path domain · "+domain);
        if(name==="from"){
          const display=address.split("<")[0].trim().slice(0,70);
          if(display&&!display.includes("@"))r.facts.push("Displayed sender · "+display);
        }
      }
    }
    for(const line of head.split(/\r?\n/).filter(x=>/^received:/i.test(x)).slice(0,30).reverse()){
      const when=Date.parse(line.slice(line.lastIndexOf(";")+1));
      const ip=line.match(/\[(\d{1,3}(?:\.\d{1,3}){3})\]/)?.[1];
      if(ip&&publicKind(ip)==="ip")add(r,ip,"Reported mail relay");
      r.events.push((Number.isFinite(when)?new Date(when).toISOString():"Time unavailable")+" · Received header"+(ip&&publicKind(ip)==="ip"?" · "+ip:""));
    }
    if(r.events.length)r.facts.push("Mail path is unverified. A relay address does not identify the original sender.");
    inspectText(r,header(head,"subject"),"Subject");
    let visited=0;
    async function part(raw,depth){
      if(++visited>40||depth>5){r.facts.push("MIME inspection stopped at the depth or part limit.");return;}
      const sep=raw.match(/\r?\n\r?\n/);
      if(!sep){r.facts.push("Incomplete MIME part.");return;}
      const h=raw.slice(0,sep.index).replace(/\r?\n[ \t]+/g," "),body=raw.slice(sep.index+sep[0].length);
      const type=header(h,"content-type")||"text/plain";
      const boundary=type.match(/boundary\s*=\s*(?:"([^"]+)"|([^\s;]+))/i);
      if(/^multipart\//i.test(type)&&boundary){
        const token="--"+(boundary[1]||boundary[2]);
        let pos=body.indexOf(token),found=0;
        while(pos>=0&&visited<40){
          const begin=pos+token.length;if(body.startsWith("--",begin))break;
          const next=body.indexOf("\n"+token,begin);
          if(next<0)break;
          await part(body.slice(begin,next).replace(/^\r?\n/,"").replace(/\r$/,""),depth+1);found++;pos=next+1;
        }
        if(!found||visited>=40||!body.startsWith(token+"--",pos))r.facts.push("Multipart structure incomplete or limited.");
        return;
      }
      const disposition=header(h,"content-disposition"),name=encodedWords((disposition+";"+type).match(/\b(?:filename|name)\s*=\s*"?([^";\r\n]+)/i)?.[1]||"").slice(0,120);
      let bytes;
      try{bytes=decodePart(body,header(h,"content-transfer-encoding").toLowerCase());}
      catch{r.flags.push("Malformed MIME encoding. Part skipped.");return;}
      if(name||/^attachment/i.test(disposition)||!/^text\/(html|plain)/i.test(type)){
        const file=new File([bytes],name||"unnamed attachment",{type:type.split(";")[0]});
        const scan=await Triage.file(file,"");
        const active=/\.(exe|bat|cmd|scr|vbs|js|ps1|lnk|hta|msi|iso|docm|xlsm|pptm|html?)$/i.test(file.name)||scan.flags.length>0;
        const archive=/\.(zip|7z|rar|gz|tar)$/i.test(file.name);
        if(active)r.flags.push("Active attachment type or executable signature detected.");
        else if(archive)r.flags.push("Archive attachment. Contents were not inspected.");
        r.attachments.push({name:file.name,bytes:bytes.length,sha256:scan.indicators[0],risk:active?"Potentially active":archive?"Archive":"Unverified"});
        add(r,scan.indicators[0],"Attachment · "+file.name);
        r.facts.push("Attachment · "+file.name+" · "+bytes.length+" bytes · SHA-256 "+scan.indicators[0]);
        r.flags.push(...scan.flags);
        if(/^image\/(png|jpeg|webp)/i.test(type)&&bytes.length<3000000&&visited<10&&typeof window!=="undefined"){
          await image(r,file,false);
        }
      }else{
        let content;
        try{content=new TextDecoder(type.match(/charset="?([\w-]+)/i)?.[1]||"utf-8").decode(bytes);}
        catch{content=decoder.decode(bytes);}
        if(content.length>500000)r.facts.push("Message text truncated at 500,000 characters.");
        inspectText(r,content,"Message body");
      }
    }
    if(!hasHeaders){
      if(str.length>500000)r.facts.push("Message text truncated at 500,000 characters.");
      inspectText(r,decoder.decode(decodePart(str.slice(0,500000),"")),"Message body");
    }
    else if(first>=0)await part(str,0);
    else{
      r.facts.push("Incomplete message. No separate body found.");
      inspectText(r,head,"Message body");
    }
    r.facts.push(visited+" MIME parts examined · limited static review. No attachments executed.");
    return r;
  }
  async function inflate(bytes,format,limit){
    const stream=new Blob([bytes]).stream().pipeThrough(new DecompressionStream(format)).getReader();
    const chunks=[];let size=0;
    for(;;){
      const {value,done}=await stream.read();
      if(done)break;
      size+=value.length;
      if(size>limit){await stream.cancel();throw Error("Expansion limit");}
      chunks.push(value);
    }
    return new Uint8Array(await new Blob(chunks).arrayBuffer());
  }
  async function office(r,bytes){
    const v=new DataView(bytes.buffer,bytes.byteOffset,bytes.byteLength);
    const u16=i=>v.getUint16(i,true),u32=i=>v.getUint32(i,true);
    let tail=bytes.length-22;
    while(tail>=0&&bytes.length-tail<65560&&u32(tail)!==0x06054b50)tail--;
    if(tail<0||u32(tail)!==0x06054b50)throw Error();
    const total=u16(tail+10);
    let cursor=u32(tail+16),budget=4*1024*1024,checked=0;
    for(let i=0;i<Math.min(300,total);i++){
      if(u32(cursor)!==0x02014b50)throw Error();
      const n=u16(cursor+28),name=decoder.decode(bytes.subarray(cursor+46,cursor+46+n));
      const size=u32(cursor+20),pos=u32(cursor+42),method=u16(cursor+10),encrypted=u16(cursor+8)&1;
      cursor+=46+n+u16(cursor+30)+u16(cursor+32);
      if(/vbaProject\.bin$/i.test(name))r.flags.push("Office macro project present. Review before opening.");
      if(/\/embeddings\//i.test(name))r.flags.push("Embedded Office object detected.");
      if(!/\.rels$|(?:word\/document|xl\/sharedStrings|ppt\/slides\/slide\d+|docProps\/core)\.xml$/i.test(name))continue;
      if(encrypted||size>1000000||budget<=0||checked>=50||![0,8].includes(method)){r.facts.push("Office part skipped due to format, encryption or size.");continue;}
      if(u32(pos)!==0x04034b50)throw Error();
      const start=pos+30+u16(pos+26)+u16(pos+28);
      let data=bytes.subarray(start,start+size);
      if(method===8)data=await inflate(data,"deflate-raw",Math.min(budget,1000000));
      budget-=data.length;checked++;
      let xml=decoder.decode(data);
      if(/\.rels$/i.test(name)){
        for(const m of xml.matchAll(/<Relationship\b[^>]{1,4096}>/gi)){
          if(/TargetMode=["']External/i.test(m[0]))inspectText(r,m[0],"Office relationship");
        }
      }else inspectText(r,xml.replace(/<[^>]{0,400}>/g," "),"Office text");
    }
    r.facts.push(checked+" XML parts checked · "+total+" archive entries. No macros or embedded objects executed.");
    if(total>300)r.facts.push("Only the first 300 entries were indexed.");
  }
  async function documentFile(r,file){
    const bytes=new Uint8Array(await file.arrayBuffer());
    const start=binary(bytes.subarray(0,8));
    if(start.startsWith("%PDF-")){
      const text=binary(bytes.subarray(0,4000000));
      r.facts.push("PDF "+start.slice(5)+" · static marker inspection only. Encrypted and compressed objects may be missed.");
      if(/\/(?:JavaScript|JS|Launch|OpenAction|AA)\b/.test(text))r.flags.push("PDF action marker present. Do not open without review.");
      if(/\/EmbeddedFile\b/.test(text))r.flags.push("Embedded file marker in PDF.");
      if(/\/Encrypt\b/.test(text))r.facts.push("PDF encryption marker · coverage incomplete.");
      for(const m of text.matchAll(/\/URI\s*\(([^)]{1,4096})\)/g))inspectText(r,m[1],"PDF link");
      if(bytes.length>4000000)r.facts.push("Only the first 4 MB inspected.");
    }else if(start.startsWith("PK")){
      try{await office(r,bytes);}
      catch{r.facts.push("Archive inspection incomplete. Unsupported, oversized or malformed content.");}
    }else r.facts.push("Unsupported document format. Only file identity was checked.");
  }

  const readers=new Map();
  function reader(name){
    if(!readers.has(name))readers.set(name,new Promise((resolve,reject)=>{
      const script=document.createElement("script");
      script.src=name==="qr"?"/readers/qr.js":"/readers/tesseract.min.js";
      script.onload=resolve;script.onerror=()=>{readers.delete(name);reject(Error());};
      document.head.append(script);
    }));
    return readers.get(name);
  }
  async function image(r,file,ocr){
    let bitmap;
    try{
      const b=new Uint8Array(await file.slice(0,12).arrayBuffer());
      if(!(b[0]===137&&b[1]===80||b[0]===255&&b[1]===216||binary(b).endsWith("WEBP")))throw Error();
      bitmap=await createImageBitmap(file);
      const w=bitmap.width,h=bitmap.height;
      r.facts.push(w+" × "+h+" pixels · "+file.size+" bytes · "+(file.type||"type undeclared"));
      const canvas=document.createElement("canvas"),scale=Math.min(1,1900/Math.max(w,h));
      canvas.width=Math.max(1,Math.round(w*scale));canvas.height=Math.max(1,Math.round(h*scale));
      const ctx=canvas.getContext("2d");
      ctx.fillStyle="white";ctx.fillRect(0,0,canvas.width,canvas.height);ctx.drawImage(bitmap,0,0,canvas.width,canvas.height);
      try{
        await reader("qr");
        const pix=ctx.getImageData(0,0,canvas.width,canvas.height);
        const code=jsQR(pix.data,pix.width,pix.height);
        r.facts.push(code?"QR decoded · payload withheld. Review extracted hosts.":"No QR decoded in this pass.");
        if(code)extract(r,code.data,"QR code");
      }catch{r.facts.push("QR reader unavailable.");}
      if(!ocr)return;
      let worker,timer,closed=false;
      try{
        await reader("ocr");
        const base=location.origin+"/readers";
        await Promise.race([new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error()),45000);}),
          (async()=>{
            worker=await Tesseract.createWorker("eng",1,{workerPath:base+"/worker.min.js",workerBlobURL:false,corePath:base+"/tesseract-core-lstm.js",langPath:base,gzip:false,cacheMethod:"none",errorHandler:()=>{}});
            if(closed){worker.terminate();return;}
            const {data}=await worker.recognize(canvas);
            if(closed)return;
            r.preview=data.text.slice(0,3000);
            r.facts.push("OCR · "+data.text.length+" characters · "+data.confidence+"% recognition confidence. Check transcription manually.");
            extract(r,data.text,"Image text");
          })()]);
      }catch{r.facts.push("OCR unavailable or timed out. Review the image manually.");}
      finally{closed=true;clearTimeout(timer);worker?.terminate();}
    }catch{r.facts.push("Image decoding unavailable. Use a valid PNG, JPEG or WebP.");}
    finally{bitmap?.close();}
  }
  function extract(r,text,source){
    const lines=text.slice(0,500000).split(/\r?\n/,1000);
    for(const [index,line] of lines.entries()){
      if(r.indicators.length>=40)break;
      const label=source==="Row"?source+" "+(index+1):source;
      const cleaned=line.slice(0,4096).replaceAll("[.]",".");
      inspectText(r,cleaned,label);
      const tokens=cleaned.replace(/h(?:xx|tt)ps?:\/\/[^\s,"<>]+/gi," ").split(/[\s,;"'<>()[\]{}=|]+/,200);
      for(let token of tokens){
        token=token.split("@").pop().split(":")[0].toLowerCase();
        if(/^[0-9a-f]{64}$/.test(token)||/^\d{1,3}(\.\d{1,3}){3}$/.test(token)&&token.split(".").every(n=>+n<256)||
           /^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,24}$/.test(token))add(r,token,label);
      }
      const time=cleaned.match(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z/);
      if(time&&Number.isFinite(Date.parse(time[0]))&&r.events.length<60)r.events.push(time[0]+" · "+label);
    }
  }
  async function inspect(k,raw,file,expected){
    if(file&&file.size>25*1024*1024)throw Error("File exceeds 25 MiB.");
    if(file&&k===3&&file.size>8388608)throw Error("Email exceeds 8 MiB.");
    let r;
    if(k===7){
      if(file&&file.size>2097152)throw Error("Export up to 2 MiB as CSV or text.");
      r={facts:["First 1,000 lines, 500,000 characters and 40 unique indicators at most. Verify extracted values before sharing."],flags:[],indicators:[],events:[]};
      extract(r,file?await file.text():raw,"Row");
      if(!r.indicators.length)throw Error("No IPv4, host, URL or SHA-256 found. Export spreadsheets as CSV.");
    }else if(k===3)r=file?await message(binary(new Uint8Array(await file.arrayBuffer())),true):await message(raw);
    else if(k<3){
      r=Triage.link(raw);
      if(k===0)r={indicators:r.indicators,flags:[],facts:["IPv4 address · check network registration and reputation separately."]};
      if(k===2){
        const u=new URL(raw.includes("://")?raw:"https://"+raw);
        for(let value of Array.from(u.searchParams.values()).slice(0,25)){
          for(let i=0;i<2;i++){try{value=decodeURIComponent(value);}catch{break;}}
          if(/^https?:\/\//i.test(value)){
            inspectText(r,value,"Nested URL");
            if(r.indicators.length>1)r.flags.push("A query parameter contains a different destination. Redirect behavior is unverified.");
          }
        }
      }
    }else{
      r=await Triage.file(file,raw);
      if(file){
        const b=binary(new Uint8Array(await file.slice(0,12).arrayBuffer()));
        const type=b.startsWith("\x89PNG\r\n\x1a\n")?"png":b.startsWith("\xff\xd8\xff")?"jpeg":b.startsWith("GIF8")?"gif":b.startsWith("RIFF")&&b.endsWith("WEBP")?"webp":b.startsWith("%PDF")?"pdf":b.startsWith("PK")?"zip":b.startsWith("MZ")?"exe":"unknown";
        r.facts.push("Signature · "+type);
        if(k===5||["png","jpeg","webp"].includes(type)){
          if(type==="unknown"||!file.name.toLowerCase().replace(/\.jpg$/,".jpeg").endsWith("."+type))r.flags.push("Unknown or mismatched image signature.");
          if(["png","jpeg","webp"].includes(type))await image(r,file,k===5);
        }
        if(type==="exe")r.flags.push("Windows executable signature. Verify the file source.");
        if(k===6||["pdf","zip"].includes(type))await documentFile(r,file);
      }
    }
    if(expected){
      if(!/^(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i.test(expected))throw Error("Use a domain like company.com in Expected domain.");
      const d=expected.toLowerCase();
      for(const x of r.indicators.filter(x=>/[a-z]$/i.test(x)&&x.includes("."))){
        if(x===d||x.endsWith("."+d))r.facts.push(x+" matches the expected domain boundary.");
        else r.flags.push(x+" is outside the expected domain. Check whether a third party is authorized.");
      }
    }
    r.flags=[...new Set(r.flags)].slice(0,60);
    r.facts=[...new Set(r.facts)].slice(0,120);
    if(k===3)assessMail(r);
    r.time=new Date().toISOString();
    return r;
  }
  return {inspect};
})();
