const {chromium,firefox,webkit}=require("playwright");
const assert=require("node:assert/strict");
const fs=require("node:fs");
const engine=process.env.TEST_BROWSER||"chromium";
(async()=>{
 const browser=await ({chromium,firefox,webkit}[engine]).launch({executablePath:process.env.LOCAL_CHROME||undefined,args:engine==="webkit"?[]:["--no-sandbox"]});
 const results=[];
 try{
  // CSP bypass is confined to this test context, for local axe injection.
  const context=await browser.newContext({bypassCSP:true});
  const page=await context.newPage();
  for(const [label,size] of [["desktop",{width:1280,height:800}],["mobile",{width:390,height:844}]]){
   await page.setViewportSize(size);
   for(const path of ["/","/desk.html","/operations.html","/awareness.html","/workspace.html","/guide.html"]){
    await page.goto((process.env.SOC_URL||"http://127.0.0.1:8765").replace(/\/$/,"")+path);
    if(path==="/workspace.html")await page.waitForFunction(()=>document.querySelector("#events").textContent==="13");if(path==="/")await page.waitForFunction(()=>document.querySelector("#lesson-title").textContent.length>0);
    await page.addScriptTag({path:require.resolve("axe-core/axe.min.js")});
    const result=await page.evaluate(async()=>await axe.run({runOnly:{type:"tag",values:["wcag2a","wcag2aa","wcag21a","wcag21aa"]}}));
    results.push({viewport:label,path,passes:result.passes.length,incomplete:result.incomplete.map(x=>({id:x.id,description:x.description})),violations:result.violations.map(x=>({id:x.id,impact:x.impact,nodes:x.nodes.map(n=>n.target)}))});
   }
  }
  fs.writeFileSync("accessibility-"+engine+".json",JSON.stringify({browser:engine,version:browser.version(),checks:results},null,2)+"\n");
  assert.deepEqual(results.flatMap(x=>x.violations),[]);
  console.log("PASS: axe WCAG A/AA scans, desktop and mobile");
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1});
