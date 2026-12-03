(() => {
  const COLORS = {Normal:"#2ee6a6",Botnet:"#b48cff",BruteForce:"#ff9f43",DoS:"#ff5d5d",PortScan:"#4cc3ff",WebAttack:"#ff6fb5"};
  const DESC = {
    Normal: "Traffic looks benign and matches typical legitimate behaviour.",
    Botnet: "Pattern resembles command-and-control or bot-driven beaconing traffic.",
    BruteForce: "Many failed logins suggest a credential-guessing attempt.",
    DoS: "High packet/connection rates suggest a denial-of-service flood.",
    PortScan: "Many unique ports probed across hosts suggests reconnaissance.",
    WebAttack: "Behaviour is consistent with an attack on a web service (e.g. injection, XSS)."
  };
  const SELECTS = {
    protocol_type: ["tcp","udp","icmp"],
    service: ["http","https","dns","ftp","smtp","ssh"]
  };
  const GROUPS = [
    {title:"Connection", fields:[
      ["protocol_type","Protocol","select"],["service","Service","select"],
      ["duration","Duration (s)","float"],["src_bytes","Source bytes","float"],["dst_bytes","Destination bytes","float"]]},
    {title:"Packets & flags", fields:[
      ["packets_fwd","Packets forward","int"],["packets_bwd","Packets backward","int"],
      ["syn_count","SYN count","int"],["rst_count","RST count","int"]]},
    {title:"Authentication", fields:[
      ["failed_logins","Failed logins","int"],["login_success","Login success (0/1)","int"]]},
    {title:"Traffic statistics", fields:[
      ["connection_count","Connection count","int"],["srv_count","Service count","int"],
      ["serror_rate","SYN error rate","rate"],["rerror_rate","REJ error rate","rate"],
      ["same_srv_rate","Same-service rate","rate"],["diff_srv_rate","Diff-service rate","rate"],
      ["dst_host_count","Destination hosts","int"],["unique_ports_contacted","Unique ports contacted","int"]]},
    {title:"Flow metrics", fields:[
      ["avg_packet_size","Avg packet size","float"],["flow_bytes_per_sec","Flow bytes / s","float"],
      ["flow_packets_per_sec","Flow packets / s","float"]]}
  ];
  const DEFAULTS = {protocol_type:"tcp",service:"http",duration:1.5,src_bytes:300,dst_bytes:500,packets_fwd:10,packets_bwd:10,
    syn_count:1,rst_count:0,failed_logins:0,connection_count:10,srv_count:8,serror_rate:0.05,rerror_rate:0.05,
    same_srv_rate:0.85,diff_srv_rate:0.05,dst_host_count:5,unique_ports_contacted:3,login_success:0,
    avg_packet_size:30,flow_bytes_per_sec:300,flow_packets_per_sec:10};

  const $ = s => document.querySelector(s);
  const form = $("#flowForm"), fieldsEl = $("#fields");
  let ranges = {};

  // ---- build form
  function buildForm(){
    fieldsEl.innerHTML = "";
    GROUPS.forEach(g => {
      const fs = document.createElement("fieldset");
      fs.innerHTML = `<legend>${g.title}</legend><div class="grid"></div>`;
      const grid = fs.querySelector(".grid");
      g.fields.forEach(([name,label,type]) => {
        const wrap = document.createElement("div"); wrap.className = "field";
        let input;
        if(type === "select"){
          input = `<select id="${name}" name="${name}">${SELECTS[name].map(o=>`<option>${o}</option>`).join("")}</select>`;
        } else {
          const r = ranges[name] || {};
          const step = type==="int" ? 1 : type==="rate" ? 0.001 : "any";
          const min = type==="rate" ? 0 : (r.min ?? 0);
          const max = type==="rate" ? 1 : "";
          input = `<input id="${name}" name="${name}" type="number" step="${step}" min="${min}" ${max!==""?`max="${max}"`:""} required>`;
        }
        wrap.innerHTML = `<label for="${name}">${label}</label>${input}`;
        grid.appendChild(wrap);
      });
      fieldsEl.appendChild(fs);
    });
    setValues(DEFAULTS);
  }
  function setValues(v){ Object.entries(v).forEach(([k,val]) => { const el = document.getElementById(k); if(el) el.value = val; }); }
  function getValues(){
    const o = {};
    new FormData(form).forEach((v,k) => { o[k] = (k==="protocol_type"||k==="service") ? v : Number(v); });
    return o;
  }

  // ---- samples
  async function loadSamples(){
    try{
      const s = await (await fetch("/static/samples.json")).json();
      const box = $("#sampleButtons");
      Object.keys(s).forEach(label => {
        const b = document.createElement("button");
        b.type = "button"; b.className = "chip"; b.style.setProperty("--c", COLORS[label]);
        b.innerHTML = `<i></i>${label}`;
        let n = 0;
        b.addEventListener("click", () => { setValues(s[label][n++ % s[label].length]); hideResult(); });
        b.title = "Click repeatedly to cycle through examples";
        box.appendChild(b);
      });
    }catch(e){ /* samples optional */ }
  }

  // ---- result
  function hideResult(){ $("#resultBody").hidden = true; $("#empty").hidden = false; $("#error").hidden = true; }
  function showResult(r){
    $("#empty").hidden = true; $("#error").hidden = true; $("#resultBody").hidden = false;
    const c = COLORS[r.prediction] || "var(--accent)";
    const v = $("#verdict"); v.textContent = r.prediction; v.style.setProperty("--vc", c);
    $("#confText").textContent = (r.confidence*100).toFixed(1) + "%";
    $("#verdictDesc").textContent = DESC[r.prediction] || "";
    const bars = $("#bars"); bars.innerHTML = "";
    Object.entries(r.probabilities).sort((a,b)=>b[1]-a[1]).forEach(([k,p],i) => {
      const d = document.createElement("div"); d.className = "bar" + (i===0?" best":"");
      d.innerHTML = `<span>${k}</span><div class="track"><div class="fill" style="--c:${COLORS[k]}"></div></div><span class="pct">${(p*100).toFixed(1)}%</span>`;
      bars.appendChild(d);
      requestAnimationFrame(() => d.querySelector(".fill").style.width = (p*100)+"%");
    });
  }
  function showError(msg){ $("#resultBody").hidden = true; $("#empty").hidden = true; const e = $("#error"); e.textContent = msg; e.hidden = false; }

  form.addEventListener("submit", async ev => {
    ev.preventDefault();
    const btn = $("#predictBtn"); btn.disabled = true; btn.textContent = "Analyzing…";
    try{
      const res = await fetch("/api/predict", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(getValues())});
      const data = await res.json();
      res.ok ? showResult(data) : showError(data.error || "Prediction failed.");
    }catch(e){ showError("Could not reach the server."); }
    btn.disabled = false; btn.textContent = "Analyze flow";
  });
  $("#resetBtn").addEventListener("click", () => { setValues(DEFAULTS); hideResult(); });

  // ---- tabs
  document.querySelectorAll(".tab").forEach(t => t.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach(x => x.classList.toggle("active", x===t));
    document.querySelectorAll(".tabpanel").forEach(p => p.classList.toggle("active", p.id === "tab-"+t.dataset.tab));
  }));

  // ---- batch
  const fileInput = $("#csvFile"), drop = $("#drop");
  function pick(f){ if(!f) return; $("#dropText").textContent = f.name; $("#batchBtn").disabled = false; }
  fileInput.addEventListener("change", () => pick(fileInput.files[0]));
  ["dragenter","dragover"].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.add("over"); }));
  ["dragleave","drop"].forEach(e => drop.addEventListener(e, ev => { ev.preventDefault(); drop.classList.remove("over"); }));
  drop.addEventListener("drop", ev => { fileInput.files = ev.dataTransfer.files; pick(fileInput.files[0]); });

  $("#batchBtn").addEventListener("click", async () => {
    const btn = $("#batchBtn"), err = $("#batchError");
    err.hidden = true; $("#batchOut").hidden = true; btn.disabled = true; btn.textContent = "Running…";
    const fd = new FormData(); fd.append("file", fileInput.files[0]);
    try{
      const res = await fetch("/api/predict_batch", {method:"POST", body:fd});
      const d = await res.json();
      if(!res.ok){ err.textContent = d.error || "Batch failed."; err.hidden = false; }
      else renderBatch(d);
    }catch(e){ err.textContent = "Could not reach the server."; err.hidden = false; }
    btn.disabled = false; btn.textContent = "Run batch";
  });
  function renderBatch(d){
    $("#summary").innerHTML = `<div class="stat" style="--c:var(--accent)"><b>${d.total}</b><span>flows analysed</span></div>` +
      Object.entries(d.counts).sort((a,b)=>b[1]-a[1]).map(([k,n]) =>
        `<div class="stat" style="--c:${COLORS[k]}"><b>${n}</b><span>${k} · ${(n/d.total*100).toFixed(1)}%</span></div>`).join("");
    $("#batchRows").innerHTML = d.rows.map(r =>
      `<tr><td>${r.row}</td><td><span class="tag" style="--c:${COLORS[r.prediction]}">${r.prediction}</span></td><td class="mono">${(r.confidence*100).toFixed(1)}%</td></tr>`).join("");
    $("#batchNote").textContent = d.total > d.rows.length ? `Showing first ${d.rows.length} of ${d.total} rows.` : "";
    $("#batchOut").hidden = false;
  }

  // ---- live monitor
  const live = {after:0, timer:null, alerts:0, running:false};
  $("#thr").addEventListener("input", e => $("#thrVal").textContent = e.target.value);
  $("#mode").addEventListener("change", e => $("#ifaceWrap").style.display = e.target.value==="live" ? "" : "none");
  async function loadIfaces(){
    try{ const l = await (await fetch("/api/live/interfaces")).json();
      l.forEach(i => { const o = document.createElement("option"); o.value = i.name; o.textContent = i.label; $("#iface").appendChild(o); });
    }catch(e){}
  }
  function beep(){
    try{ const a = new (window.AudioContext||window.webkitAudioContext)(), o = a.createOscillator(), g = a.createGain();
      o.type="square"; o.frequency.value=880; g.gain.value=.05; o.connect(g); g.connect(a.destination); o.start(); setTimeout(()=>{o.stop();a.close();},250);
    }catch(e){}
  }
  function notify(ev){
    const msg = `${ev.prediction} from ${ev.src} → ${ev.dst} (${(ev.confidence*100).toFixed(0)}%)`;
    const b = $("#alertBanner"); b.innerHTML = `<b>⚠ ALERT</b> ${msg}`; b.hidden = false;
    beep();
    try{ if("Notification" in window && Notification.permission==="granted") new Notification("Intrusion alert", {body: msg}); }catch(e){}
  }
  function renderLive(d){
    const err = $("#liveError");
    if(d.error){ err.textContent = d.error; err.hidden = false; } else err.hidden = true;
    const tb = $("#liveRows");
    d.events.forEach(ev => {
      live.after = Math.max(live.after, ev.id);
      const tr = document.createElement("tr"); if(ev.alert) tr.className = "alert";
      tr.innerHTML = `<td class="mono">${ev.time}</td><td class="mono">${ev.src}</td><td class="mono">${ev.dst}:${ev.dport||""}</td><td>${ev.service}</td><td>${ev.packets}</td>` +
        `<td><span class="tag" style="--c:${COLORS[ev.prediction]}">${ev.prediction}</span></td><td class="mono">${(ev.confidence*100).toFixed(0)}%</td>`;
      tb.prepend(tr);
      while(tb.children.length > 200) tb.lastChild.remove();
      if(ev.alert){ live.alerts++; notify(ev); }
    });
    const bd = $("#liveBadge"); bd.textContent = live.alerts; bd.hidden = live.alerts===0;
    const total = Object.values(d.counts).reduce((a,b)=>a+b,0);
    $("#liveStats").innerHTML = `<div class="stat" style="--c:var(--accent)"><b>${total}</b><span>flows classified${d.running?" · "+d.active_flows+" active":""}</span></div>` +
      Object.entries(d.counts).sort((a,b)=>b[1]-a[1]).map(([k,n]) => `<div class="stat" style="--c:${COLORS[k]}"><b>${n}</b><span>${k}</span></div>`).join("");
    setRunning(d.running);
  }
  function setRunning(r){ live.running = r; $("#liveStart").textContent = r ? "Stop monitoring" : "Start monitoring"; }
  async function poll(){
    if(live.starting) return;
    try{ renderLive(await (await fetch("/api/live/status?after="+live.after)).json()); }catch(e){}
  }
  $("#liveStart").addEventListener("click", async () => {
    const err = $("#liveError"); err.hidden = true;
    if(live.running){ await fetch("/api/live/stop",{method:"POST"}); setRunning(false); return; }
    if("Notification" in window && Notification.permission==="default") Notification.requestPermission();
    live.starting = true;
    const res = await fetch("/api/live/start", {method:"POST", headers:{"Content-Type":"application/json"},
      body: JSON.stringify({mode:$("#mode").value, iface:$("#iface").value, threshold:$("#thr").value/100})});
    const d = await res.json();
    live.starting = false;
    if(!res.ok){ err.textContent = d.error; err.hidden = false; setRunning(false); return; }
    $("#alertBanner").hidden = true; setRunning(true);
  });
  $("#liveClear").addEventListener("click", async () => {
    await fetch("/api/live/clear",{method:"POST"}); $("#liveRows").innerHTML = ""; live.alerts = 0; $("#alertBanner").hidden = true; poll();
  });
  setInterval(poll, 1000);

  // ---- init
  async function init(){
    try{ ranges = await (await fetch("/static/ranges.json")).json(); }catch(e){}
    buildForm(); loadSamples(); loadIfaces();
    const st = $("#status");
    try{
      const h = await (await fetch("/api/health")).json();
      st.classList.add("ok"); $("#statusText").textContent = `Model ready · ${h.classes.length} classes`;
    }catch(e){ st.classList.add("bad"); $("#statusText").textContent = "Server unreachable"; }
  }
  init();
})();