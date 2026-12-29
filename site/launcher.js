"use strict";
(()=>{
  const icons={
    home:"M3 10 12 3l9 7v11h-6v-7H9v7H3Z",
    case:"M3 7h18v14H3z M8 7V4h8v3 M3 12h18 M11 12v2h2v-2",
    search:"M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6",
    report:"M5 2h10l4 4v16H5Z M14 2v5h5 M9 12h6 M9 16h5",
    book:"M12 6Q7 3 2 5v15q5-2 10 0 5-2 10 0V5q-5-2-10 1v14",
    grid:"M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
    globe:"M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M2 12h20 M12 2q-9 10 0 20 9-10 0-20",
    mail:"M2 5h20v14H2z M2 6l10 8L22 6",
    image:"M3 3h18v18H3Z M3 17l6-6 5 5 3-3 4 4 M17 8a1 1 0 1 1-2 0 1 1 0 1 1 2 0",
    bars:"M4 20V9 M10 20V4 M16 20V12 M22 20V7"
  };
  for(const target of document.querySelectorAll("#dock [data-icon],#quick [data-icon],#labMenu")){
    const ns="http://www.w3.org/2000/svg";
    const icon=document.createElementNS(ns,"svg"),path=document.createElementNS(ns,"path");
    icon.setAttribute("viewBox","0 0 24 24");
    icon.setAttribute("aria-hidden","true");
    path.setAttribute("d",icons[target.dataset.icon]);
    icon.append(path);target.prepend(icon);
  }
  const current=document.querySelector(".siblings [aria-current]");
  if(current)current.parentNode.scrollLeft=Math.max(0,current.offsetLeft-18);
  const dialog=document.getElementById("launcher");
  const search=document.getElementById("labSearch");
  const groups=[...document.querySelectorAll("#labLinks>div")];
  function filter(){
    const q=search.value.toLowerCase().trim();
    for(const group of groups){
      for(const a of group.querySelectorAll("a")){
        const terms=a.textContent+" "+a.getAttribute("href")+(a.hash==="#investigate"?" ip email website file image url link":"");
        a.hidden=!terms.toLowerCase().includes(q);
      }
      group.hidden=!group.querySelector("a:not([hidden])");
    }
    document.getElementById("emptyLaunch").hidden=groups.some(g=>!g.hidden);
  }
  function show(){
    search.value="";filter();dialog.showModal();search.focus();
  }
  search.oninput=filter;
  search.onkeydown=e=>{
    if(e.key==="Enter")dialog.querySelector("a:not([hidden])")?.click();
  };
  document.getElementById("labMenu").onclick=show;
  document.getElementById("labClose").onclick=()=>dialog.close();
  dialog.addEventListener("click",e=>{
    if(e.target.closest("a")||e.target===dialog)dialog.close();
  });
  document.addEventListener("keydown",e=>{
    if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==="k"){
      e.preventDefault();show();
    }
  });
})();
