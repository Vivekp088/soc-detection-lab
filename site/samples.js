(function(root,factory){const api=factory(typeof module==="object"&&module.exports?require("./engine.js"):root.SOC);if(typeof module==="object"&&module.exports)module.exports=api;else root.SampleEvidence=api;})(globalThis,function(SOC){
"use strict";
const sizes={starter:1,practice:80,large:600};
function get(name){if(!Object.hasOwn(sizes,name))throw Error("Unknown dataset");const rows=[];for(let i=0;i<sizes[name];i++){for(const r of SOC.input("reference")){rows.push({...r,id:"g"+i+"-"+r.id,host:"g"+i+"-"+r.host,time:new Date(Date.parse(r.time)+i*3600000).toISOString()});}}return rows.map(r=>JSON.stringify(r)).join("\n")+"\n";}
return {get,sizes};});
