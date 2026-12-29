const assert = require("node:assert/strict");
const T = require("../site/triage.js");
const pw = require("playwright");
const engine = process.env.TEST_BROWSER || "chromium";

(async () => {
  assert.throws(()=>T.link("javascript:alert(1)"));
  assert.throws(()=>T.link("file:///tmp/x"));
  assert.deepEqual(T.link("https://good.example@other.example/?secret=5").indicators,["other.example"]);
  const mockHost="notice.northlinecom.billing.invalid";
  for(const sample of [mockHost,"### "+mockHost,"hxxps://notice.northlinecom.billing[.]invalid/pay"]){
    const reviewed=T.link(sample);
    assert.deepEqual(reviewed.indicators,[mockHost]);
    assert.match(reviewed.flags.join(" "),/Possible impersonation/);
    assert.match(reviewed.facts.join(" "),/billing.invalid/);
  }
  assert.deepEqual(T.link("mail.northline.com").flags,[]);
  assert.deepEqual(T.link("reports.example.co.uk").flags,[]);
  assert.match(T.email("From: HR <pay@"+mockHost+">").flags.join(" "),/Possible impersonation/);
  assert.match(T.email("From: HR <pay@example.org>\n\nhttps://"+mockHost+"/pay").flags.join(" "),/Possible impersonation/);
  const mail = T.email("From: a@example.org\nReply-To: b@example.net\nAuthentication-Results: server;\n dkim=fail\n\nhttps://example.net");
  assert.equal(mail.flags.length,2);
  assert.deepEqual(mail.mailDomains,["example.org","example.net"]);
  assert.deepEqual(T.email("tester@gmail.com").mailDomains,["gmail.com"]);
  assert.deepEqual(T.email("From: test..user@gmail.com").mailDomains,[]);
  assert.deepEqual(T.email("From: tester@gmail.com\n\nhttps://example.org").mailDomains,["gmail.com"]);
  const report = {checked:new Date().toISOString(),indicator:"example.org",sources:[
    {name:"VirusTotal",status:"no flags"},{name:"URLhaus",status:"flagged"}]};
  assert.equal(T.combine(mail,report).flags.length,1);
  assert.throws(()=>T.combine(mail,{...report,checked:"2000-01-01"}));
  assert.throws(()=>T.combine(mail,{...report,indicator:"other.example"}));
  await assert.rejects(T.file({size:27000000},""));
  const browser = await pw[engine].launch({executablePath:process.env.LOCAL_CHROME||undefined});
  try {
    const p = await browser.newPage();
    p.setDefaultTimeout(7000);
    const errors = [], network = [];
    p.on("pageerror",e=>errors.push(e.message));
    await p.goto("http://127.0.0.1:8765/desk.html");
    assert.equal(await p.locator("#trend rect").count(),8);
    assert.equal(await p.locator("#mix progress").count(),3);
    await p.fill("#filter","PROC");
    assert.match(await p.innerText("#matches"),/1 of 2/);
    assert.equal(await p.locator("#queue button").first().isVisible(),false);
    await p.fill("#filter","");
    p.on("request",r=>{if (!r.url().startsWith("blob:")) network.push(r.url());});
    await p.locator("#queue button").first().click();
    assert.match(await p.innerText("#details"),/W01/);
    await p.fill("#input","https://good.example@other.example/private?secret=5");
    await p.click("#inspect");
    assert.match(await p.innerText("#results"),/Embedded credentials/);
    await p.click('[data-kind="email"]');
    await p.click("#example");
    await p.click("#inspect");
    assert.match(await p.innerText("#results"),/DMARC failure/);
    await p.locator("details summary").last().click();
    await p.setInputFiles("#report",{name:"test.json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify(report))});
    await p.getByText("URLhaus flagged this indicator.").waitFor();
    await p.fill("#notes","Verify sender");
    const [download] = await Promise.all([p.waitForEvent("download"),p.click("#export")]);
    const output = require("node:fs").readFileSync(await download.path(),"utf8");
    assert.equal(JSON.parse(output).analysis.kind,"email");
    assert.doesNotMatch(output,/help@|Authentication-Results|Reply-To: other/);
    await p.click('[data-kind="file"]');
    await p.setInputFiles("#file",{name:"sample.txt",mimeType:"text/plain",buffer:Buffer.from("abc")});
    await p.click("#inspect");
    await p.getByText("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").waitFor();
    const widths = [320,375,390,600,768,851,1024,1101,1440];
    for(const width of widths){
      await p.setViewportSize({width,height:780});
      assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),String(width));
    }
    await p.click("#clear");
    assert.equal(await p.innerText("#results"),"");
    assert.deepEqual(errors,[]);
    assert.deepEqual(network,[]);
    await p.goto("http://127.0.0.1:8765/awareness.html");
    for(const [step,choice] of [0,0,2,1,0,2].entries()){
      assert.equal(await p.locator("#metadata a,#artifact a,#artifact button").count(),0);
      await p.locator("#choices button").nth(choice).click();
      assert.equal(await p.locator("#choices button:disabled").count(),3);
      assert(await p.locator("#answer code").isVisible());
      if(step===0)assert.match(await p.innerText("#answer"),/safer next step/);
      if(step===5)assert.match(await p.innerText("#score"),/5 recommended choices/);
      for(const width of widths){
        await p.setViewportSize({width,height:780});
        assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"awareness "+width);
      }
      await p.click("#advance");
    }
    assert.match(await p.innerText("#score"),/0 answered/);
    assert.deepEqual(errors,[]);
    await p.route("**/api/integrations",r=>r.fulfill({json:{enabled:["0","1","2","3","4","5","12","17","18","20"]}}));
    await p.goto("http://127.0.0.1:8765/operations.html");
    network.length=0;
    await p.locator("#overview").waitFor();
    assert.equal(await p.locator("#plot button").count(),8);
    await p.click("#plot button");
    await p.click("#interval button");
    await p.locator("#queue").waitFor();
    await p.click('#dock a[href="#overview"]');
    await p.click('#quick button[data-kind="3"]');
    await p.locator("#kind").waitFor();
    assert.equal(await p.inputValue("#kind"),"Email");
    await p.click("#labMenu");
    await p.fill("#labSearch","incident");
    await p.click('#labLinks a[href="#queue"]');
    await p.fill("#find","Leo");
    assert.match(await p.innerText("#title"),/Unexpected document/);
    await p.fill("#find","benefits-check.example");
    assert.equal(await p.locator("#reports button").count(),4);
    await p.fill("#find","");
    await p.selectOption("#owner","Me");
    for(const [i,best] of [1,0,2,1,0].entries()){
      await p.locator("#reports button").nth(i).click();
      await p.locator("#clues button").first().click();
      assert(await p.innerText("#finding"));
      assert.equal(await p.locator("#artifact a,#artifact img").count(),0);
      for(const width of widths){
        await p.setViewportSize({width,height:780});
        assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"operations "+width);
      }
      await p.locator("#clues button").nth(1).click();
      await p.click("#trace");
      assert.equal(await p.locator("#links button").count(),i===4?0:3);
      await p.click("#respond");
      await p.locator("#actions button").nth(best).click();
      assert.match(await p.innerText("#result"),/Inspect two/);
      await p.selectOption("#classification",i===4?"Expected activity":"Suspected incident");
      await p.fill("#note","Reviewed the relevant logs and confirmed with IT.");
      await p.locator("#actions button").nth((best+1)%3).click();
      assert.match(await p.innerText("#result"),/Reconsider/);
      await p.locator("#actions button").nth(best).click();
      assert.match(await p.innerText("#result"),/Recommended/);
    }
    await p.selectOption("#filter","Mine");
    await p.locator("#reports button").first().click();
    await p.locator("#views button").last().click();
    assert.equal(await p.locator("#reports button").count(),1);
    await p.click("#retry");
    assert.match(await p.innerText("#stats"),/4\s*Reviewed/);
    assert.deepEqual(errors,[]);
    assert.deepEqual(network,[]);
    await p.reload();
    assert.match(await p.innerText("#stats"),/4\s*Reviewed/);
    for(const hash of ["overview","investigate","integrations","logs","reportsView","kb"]){
      if(hash==="logs"||hash==="integrations"){
        await p.click("#labMenu");
        await p.click('#labLinks a[href="#'+hash+'"]');
      }else await p.click('nav a[href="#'+hash+'"]');
      await p.locator("#"+hash).waitFor();
      for(const width of widths){
        await p.setViewportSize({width,height:780});
        assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),hash+" "+width);
      }
    }
    await p.click("#newKB");
    await p.fill("#field0","Review identity");
    await p.fill("#field4","Check logs");
    await p.click("#saveKB");
    await p.reload();
    await p.getByText("KB-002 · Review identity").click();
    assert.equal(await p.inputValue("#field4"),"Check logs");
    await p.click("#labMenu");
    await p.click('#labLinks a[href="#logs"]');
    await p.setInputFiles("#csv",{name:"sample.csv",mimeType:"text/csv",buffer:Buffer.from("datetime,host,srcstr,proto,cc\n09:10,sensor,192.0.2.14,TCP,US")});
    const pane=async name=>p.locator("#sections").getByRole("button",{name,exact:true}).click();
    await p.click("#logRows button");
    await pane("Findings");
    assert.match(await p.innerText("#output"),/192.0.2.14/);
    await p.click("#advanced > summary");
    await p.setInputFiles("#imports",["VirusTotal","AbuseIPDB"].map((name,i)=>({
      name:name+".json",mimeType:"application/json",buffer:Buffer.from(JSON.stringify({
        indicator:"192.0.2.14",checked:new Date().toISOString(),
        sources:[{name,status:i?"no flags":"flagged",context:{country:i?"US":"CA"}}]}))
    })));
    await p.getByText("Sources disagree · investigate").waitFor();
    assert.match(await p.innerText("#output"),/Location disagreement/);
    p.once("dialog",d=>d.accept());
    await p.click("#attach");
    await p.click('nav a[href="#reportsView"]');
    await p.locator("#recordText").waitFor({state:"visible"});
    assert.match(await p.innerText("#recordText"),/AbuseIPDB/);
    await p.click("#toKB");
    await p.locator("#field6").waitFor({state:"visible"});
    assert.match(await p.inputValue("#field6"),/INC-/);
    await p.click('nav a[href="#investigate"]');
    await p.locator("#kind").waitFor({state:"visible"});
    await p.selectOption("#kind","Image");
    await p.click("#example");
    await pane("Findings");
    await p.locator("#output").getByText(/Unknown or mismatched/).waitFor();
    await p.click("#practice > summary");
    await p.click("#demoHash");
    await pane("Findings");
    await p.locator("#output").getByText("EICAR test digest recognized").waitFor();
    await p.click("#demoLink");
    assert(await p.isDisabled("#lookup"));
    await p.click("#demoImpersonation");
    assert.match(await p.innerText("#assessment"),/Possible impersonation/);
    assert(await p.isDisabled("#lookup"));
    await p.click("#demoEmail");
    await pane("Findings");
    assert.match(await p.innerText("#output"),/DMARC failure/);
    const sent=[];
    await p.route("**/api/check",async route=>{
      const indicator=route.request().postData();
      sent.push(indicator);
      const id=route.request().headers()["x-lab-provider"];
      const names={"0":"Cloudflare Families","1":"Google Public DNS","2":"RIPEstat","3":"RIPEstat · GeoLite","4":"ARIN RDAP","12":"IPLocation.net","17":"DISIFY","18":"Google DNS · MX","20":"Google DNS · DMARC"};
      await route.fulfill({json:{indicator,checked:new Date().toISOString(),
        results:[{name:names[id],status:indicator.endsWith("example.info")?"No IPv4 answer":id==="0"?"Zero address":"Resolves",country:id==="3"?"CA":id==="12"?"US":undefined,detail:"Test"}]}});
    });
    await p.check("#automatic");
    await p.click('#dock a[href="#overview"]');
    for(const width of [320,768,1440,1920,2048]){
      await p.setViewportSize({width,height:900});
      assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"dashboard "+width);
    }
    await p.fill("#paste","https://malware.testcategory.com/secret?private=1");
    await p.evaluate(()=>document.querySelector("#paste").dispatchEvent(new InputEvent("input",{inputType:"insertFromPaste"})));
    await p.locator("#assessment").getByText(/Hold for review · DNS warning/).waitFor();
    assert.deepEqual(sent,["malware.testcategory.com","malware.testcategory.com"]);
    await p.click("#newIncident");
    await p.locator("#savedCases summary").first().waitFor();
    assert.match(await p.innerText("#savedCases"),/Filter signal/);
    assert.equal(await p.evaluate(()=>localStorage.getItem("soc.v4.incidents")),null);
    const history=p.locator("#savedCases");
    await history.getByRole("button",{name:"Add evidence",exact:true}).click();
    await p.selectOption("#kind","Email");
    await p.fill("#raw","From: notice@example.org\n\nTemporary personal text");
    await p.click("#run");
    await p.click("#newIncident");
    await history.getByText("Evidence inventory · 2",{exact:true}).waitFor();
    assert.doesNotMatch(await p.evaluate(()=>JSON.stringify(saved)),/Temporary personal text/);
    await history.getByRole("combobox",{name:"Status",exact:true}).selectOption("Closed");
    await history.getByRole("button",{name:"Save decision"}).click();
    await history.getByText(/Enter a conclusion and disposition/).waitFor();
    await p.click('#dock a[href="#investigate"]');
    await p.selectOption("#kind","IP address");
    await p.fill("#raw","192.168.1.1");
    await p.click("#run");
    assert(await p.isDisabled("#lookup"));
    assert.equal(sent.length,2);
    await p.click("#demoMailDomain");
    assert.equal(sent.length,2);
    await pane("Intelligence");
    assert.equal(await p.locator("#picks input:checked").count(),0);
    await p.locator("#picks input").first().check();
    await p.click("#lookup");
    await pane("Overview");
    await p.locator("#assessment").getByText(/5 results · 0 pending/).waitFor();
    assert.deepEqual(sent.slice(2),Array(5).fill("gmail.com"));
    assert.match(await p.textContent("#live"),/Google DNS · DMARC/);
    assert.match(await p.innerText("#assessment"),/3 source groups responded/);
    await p.click("#demoIP");
    await p.locator("#assessment").getByText(/IP location sources disagree/).waitFor();
    await p.locator("#assessment").getByText(/4 results · 0 pending/).waitFor();
    assert.deepEqual(sent.slice(7),Array(4).fill("8.8.8.8"));
    await p.selectOption("#kind","Website");
    await p.fill("#raw","### notice.northlinecom.example.info");
    await p.click("#run");
    await p.locator("#assessment").getByText(/2 DNS checks returned no IPv4 address/).waitFor();
    assert.match(await p.innerText("#assessment"),/Possible impersonation/);
    assert.equal(await p.locator("#live .badge.missing").count(),2);
    assert.deepEqual(sent.slice(-2),Array(2).fill("notice.northlinecom.example.info"));
    await p.fill("#raw","news.example.info");
    await p.click("#run");
    await p.locator("#assessment").getByText("Inconclusive · missing DNS evidence").waitFor();
    assert.doesNotMatch(await p.innerText("#assessment"),/impersonation/);
    const countBefore=sent.length;
    await p.click("#nestedExample");
    await pane("Findings");
    await p.locator("#output").getByText(/query parameter contains/).waitFor();
    assert.match(await p.innerText("#output"),/outside.example/);
    assert(await p.isDisabled("#lookup"));
    await p.selectOption("#kind","Email");
    await p.setInputFiles("#blob",{name:"sample.eml",mimeType:"message/rfc822",buffer:Buffer.from("From: test@example.org\r\nContent-Transfer-Encoding: base64\r\n\r\n"+Buffer.from("Urgent payment https://example.net/pay").toString("base64"))});
    await pane("Findings");
    assert.match(await p.innerText("#output"),/example.net/);
    assert.match(await p.innerText("#output"),/Urgent wording/);
    await pane("Overview");
    assert.match(await p.innerText("#mailReview"),/20 \/ 100/);
    assert.equal(await p.locator("#picks input:checked").count(),0);
    assert.doesNotMatch(await p.evaluate(()=>JSON.stringify(structuredReport())),/test@example\.org|Urgent payment https/);
    await pane("Report");
    assert.doesNotMatch(await p.innerText("#exports pre"),/example\.net/);
    await p.click("#clear");
    assert.equal(await p.innerText("#mailReview"),"");
    await p.evaluate(()=>{
      const dataTransfer=new DataTransfer();
      dataTransfer.items.add(new File(["From: a@example.org\nReply-To: b@example.net\nAuthentication-Results: mx; dmarc=fail\n\nUrgent payment required"],"gmail.txt"));
      const drop=new Event("drop",{bubbles:true,cancelable:true});
      Object.defineProperty(drop,"dataTransfer",{value:dataTransfer});
      document.querySelector("#upload").dispatchEvent(drop);
    });
    await p.locator("#mailReview h3").first().waitFor();
    assert.match(await p.innerText("#mailReview"),/60 \/ 100/);
    assert.equal(await p.evaluate(()=>structuredReport().mail.score),60);
    assert.equal(sent.length,countBefore);
    await p.selectOption("#kind",{index:6});
    await p.click("#example");
    await pane("Findings");
    assert.match(await p.innerText("#output"),/portal.example/);
    await p.selectOption("#kind",{index:7});
    await p.fill("#raw","8.8.8.8,192.168.0.1\n8.8.8.8,example.org");
    await p.click("#run");
    await pane("Indicators");
    assert.equal(await p.locator("#inventory input[type=checkbox]").count(),2);
    assert(await p.isDisabled("#lookup"));
    await p.locator("#inventory input[type=checkbox]").first().check();
    assert(!await p.isDisabled("#lookup"));
    await p.click('#investigate a[href="#validationLab"]');
    await p.click("#mailBench button");
    assert.match(await p.innerText("#mailBench"),/176 detected · 0 misses · 0 false alarms · 80 quiet/);
    await p.click("#drill summary");
    await p.click("#measure");
    await p.getByText(/8 evaluated/).waitFor();
    assert.match(await p.innerText("#metrics"),/Misses 0/);
    await p.click('#dock a[href="#investigate"]');
    assert.equal(sent.length,countBefore);
    await p.click("#mode");
    await p.click("#mode");
    for(const width of [320,768,1440]){
      await p.setViewportSize({width,height:900});
      assert(await p.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),"investigate "+width);
    }
    assert.deepEqual(errors,[]);
    console.log(engine+" desk passed");
  } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
