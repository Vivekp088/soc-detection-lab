import fs from "node:fs";
const directory=process.argv[2]||"public";
const files=fs.readdirSync(directory).filter(f=>/^[\w.-]+\.(?:js|css|html|txt)$/.test(f));
if(!files.includes("index.html"))throw Error("Build standalone assets first.");
const assets=Object.fromEntries(files.map(f=>[f,fs.readFileSync(directory+"/"+f,"utf8")]));
const source=assets["public-indicator.js"]+"\nconst assets="+JSON.stringify(assets)+";\n"+fs.readFileSync("enrich.mjs","utf8");
fs.mkdirSync("dist/server",{recursive:true});
fs.writeFileSync("dist/server/index.js",source);
if(fs.existsSync(".openai/hosting.json")){
  fs.mkdirSync("dist/.openai",{recursive:true});
  fs.copyFileSync(".openai/hosting.json","dist/.openai/hosting.json");
}
