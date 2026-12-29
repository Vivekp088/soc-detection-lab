const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { File } = require("node:buffer");
const { webcrypto } = require("node:crypto");
const context = vm.createContext({File,crypto:webcrypto,TextEncoder,TextDecoder,URL,atob});
for(const name of ["triage","public-indicator","suffixes","legacy-digest","analysis","evidence"]){
  vm.runInContext(fs.readFileSync(path.join(__dirname,"../site",name+".js"),"utf8"),context);
}
const inspect=vm.runInContext("Evidence.inspect",context);
const review=msg=>inspect(3,"",new File([msg],"sample.eml"));
test("reported results and limited evidence do not prove safety",async()=>{
  const {mail}=await review("From: a@example.org\nAuthentication-Results: mx;\n spf=pass; dkim=pass; dmarc=pass\n\nHello");
  assert.equal(mail.score,0);
  assert.equal(mail.auth.length,3);
  assert.doesNotMatch(mail.verdict,/safe/i);
  assert.equal((await review("Urgent payment required")).mail.limited,true);
});
test("Gmail multipart, disguised link, hash and score cap",async()=>{
  const result=await review([
    "From: HR <a@example.org>","Reply-To: b@example.net","Authentication-Results: mx; dmarc=fail",
    "Content-Type: multipart/mixed; boundary=demo","","--demo","Content-Type: text/html","",
    '<a href="https://other.example/private?secret=123">https://company.example</a>',
    "Urgent payment required","--demo","Content-Type: application/octet-stream",
    "Content-Disposition: attachment; filename=invoice.pdf.exe","Content-Transfer-Encoding: base64","","YWJj","--demo--"
  ].join("\r\n"));
  assert.equal(result.mail.score,100);
  assert.equal(result.mail.limited,false);
  assert.equal(result.mail.attachments[0].sha256,"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.match(result.mail.verdict,/High risk/);
  assert.doesNotMatch(JSON.stringify(result),/secret=123/);
});
test("repeated signals score once, malformed parts remain incomplete",async()=>{
  const repeated=await review("From: a@example.org\n\n"+"http://example.org ".repeat(5));
  assert.equal(repeated.mail.score,10);
  const broken=await review("From: a@example.org\nContent-Transfer-Encoding: base64\n\n%");
  assert.equal(broken.mail.limited,true);
  await assert.rejects(inspect(3,"",{size:8388609}),/8 MiB/);
});
test("text input extracts links without retaining body",async()=>{
  const result=await inspect(3,"",new File(["Urgent payment https://example.net/private"],"mail.txt"));
  assert.equal(result.mail.score,20);
  assert.deepEqual(Array.from(result.indicators),["example.net"]);
  assert.doesNotMatch(JSON.stringify(result),/\/private/);
});

test("256 synthetic language variants",()=>{
  const r=vm.runInContext("Insight.benchmark()",context);
  assert.deepEqual([r.hits,r.quiet],[176,80],r.errors.join("\n"));
});
test("local file identifiers match known values",async()=>{
  const r=await inspect(4,"",new File(["abc"],"example.txt"));
  assert.match(JSON.stringify(r),/900150983cd24fb0d6963f7d28e17f72/);
  assert.match(JSON.stringify(r),/a9993e364706816aba3e25717850c26c9cd0d89d/);
});

test("bulk coverage, duplicates and time ordering",async()=>{
  const r=await inspect(7,"2026-01-02T01:00:00.123Z,8.8.8.8,8.8.8.8\n2026-01-02T01:00:00Z,8.8.8.8\nmissing");
  assert.equal(r.records[0].count,2);
  assert.equal(r.records[0].start,"2026-01-02T01:00:00Z");
  assert.equal(r.bulk.invalid,1);
  const many=await inspect(7,Array.from({length:5010},(_,i)=>"h"+i+".example").join("\n"));
  assert.equal(many.records.length,5000);
  assert.equal(many.bulk.skipped,10);
});
test("scope and domain boundaries",async()=>{
  for(const [host,expected] of [["mail.unit.co.uk","unit.co.uk"],["sub.user.github.io","user.github.io"],["a.city.kawasaki.jp","city.kawasaki.jp"]])
    assert.equal((await inspect(1,host)).destination.domain,expected);
  assert.match((await inspect(0,"2001:db8::1")).facts[0],/Documentation/);
  assert.equal(vm.runInContext('publicKind("payroll.txt")',context),"");
  assert.equal(vm.runInContext('publicKind("192.168.0.1")',context),"");
});
