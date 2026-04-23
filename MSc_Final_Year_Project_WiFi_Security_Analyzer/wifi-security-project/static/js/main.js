/* WiFi Security Analyzer - main.js */

// Toast
let _tt;
function toast(msg,type="success",ms=4000){
  const el=document.getElementById("toast");
  el.textContent=msg; el.className="show "+type;
  clearTimeout(_tt); _tt=setTimeout(()=>el.className="",ms);
}

// Quality from dBm - never returns ?
function qualFromDbm(dbm){
  if(dbm===undefined||dbm===null)return"Unknown";
  if(dbm>=-50)return"Excellent";if(dbm>=-60)return"Good";
  if(dbm>=-70)return"Fair";if(dbm>=-80)return"Poor";return"Very Poor";
}
function qualColor(q){
  return(q==="Excellent"||q==="Good")?"#4caf7d":q==="Fair"?"#f59e0b":"#ef4444";
}
function qualBadgeClass(q){
  return(q==="Excellent"||q==="Good")?"badge-green":q==="Fair"?"badge-orange":"badge-red";
}
function riskColor(r){return r==="High Risk"?"#ef4444":r==="Moderate"?"#f59e0b":"#4caf7d";}
function scoreClass(s){return s>=70?"hi":s>=40?"mid":"lo";}
function esc(s){return s?String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;"):"";}

// Scanning overlay
const SCAN_STEPS=[
  {icon:"🔍",text:"Detecting connected network…"},
  {icon:"📡",text:"Running Scapy packet capture…"},
  {icon:"🔐",text:"Extracting encryption & auth details…"},
  {icon:"🤖",text:"Running Random Forest classifier…"},
  {icon:"🧠",text:"Running SVM classifier…"},
  {icon:"🚨",text:"Running Isolation Forest anomaly detection…"},
  {icon:"💡",text:"Generating LIME explanations…"},
  {icon:"📊",text:"Computing security score…"},
  {icon:"💾",text:"Saving to database…"},
];

function showScanOverlay(){
  const ov=document.getElementById("scan-overlay");
  ov.style.display="flex";
  const stepsEl=document.getElementById("overlay-steps");
  stepsEl.innerHTML=SCAN_STEPS.map((s,i)=>
    `<div class="step-row" id="step-${i}"><span class="step-icon">${s.icon}</span>${s.text}</div>`
  ).join("");
  let i=0;
  return setInterval(()=>{
    if(i>0)document.getElementById("step-"+(i-1))?.classList.replace("active","done");
    const el=document.getElementById("step-"+i);
    if(el){el.classList.add("active");document.getElementById("overlay-status").textContent=SCAN_STEPS[i].text;}
    i++;
  },700);
}
function hideScanOverlay(timer){
  clearInterval(timer);
  document.getElementById("scan-overlay").style.display="none";
}

// Header scan count
(async()=>{
  try{
    const d=await(await fetch("/api/dashboard-stats")).json();
    const el=document.getElementById("hdr-count");
    if(el)el.textContent=d.total_scans+" Scans";
  }catch{}
})();

// Chart.js defaults
Chart.defaults.color="#8892b0";
Chart.defaults.borderColor="#2a3558";
Chart.defaults.font.family="'Segoe UI',system-ui,sans-serif";
Chart.defaults.font.size=12;
