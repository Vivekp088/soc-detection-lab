const assert=require("node:assert/strict"),S=require("./site/samples.js"),E=require("./site/engine.js");for(const [name,n] of Object.entries(S.sizes)){const t=S.get(name),r=E.importJSONL(t);assert(Buffer.byteLength(t)<=2097152);assert.equal(r.rows.length,n*13);assert.equal(r.alerts.length,n*2);assert.equal(r.quality.length,n*2);assert.equal(r.duplicates,0);assert.equal(S.get(name),t);console.log(name,r.rows.length,r.alerts.length,r.quality.length,Buffer.byteLength(t));}
const event = E.input("reference")[0];
function match(times) {
  const rows = times.map((time,i) => ({...event,id:"f"+i,time:"2026-01-12T"+time+"Z"}));
  rows.push({...event, id:"success",kind:"auth_success",time:"2026-01-12T10:05:00Z"});
  return E.importJSONL(rows.map(r=>JSON.stringify(r)).join("\n")).alerts;
}
assert.deepEqual(match(["10:00:00","10:03:00","10:04:59.999999"])[0].evidence,
  ["f0","f1","f2","success"]);
assert.deepEqual(match(["09:59:59.999999","10:03:00","10:04:00"]),[]);
assert.deepEqual(match(["10:03:00","10:04:00","10:05:00"]),[]);
assert.equal(match(Array(1500).fill("10:02:00"))[0].evidence.length,1501);
console.log("Correlation boundaries and dense event history passed");
