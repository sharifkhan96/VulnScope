"""Render a scan result as a self-contained interactive HTML report.

No external assets or network calls: findings are embedded as JSON and rendered
client-side with vanilla JS, so the file works offline and is easy to share.
"""

from __future__ import annotations

import datetime
import html
import json
import os

from .engine import ScanResult
from .findings import Severity
from . import symbolic, __version__


def _summary(result: ScanResult) -> dict:
    by_sev = {s.label: 0 for s in Severity}
    by_cwe: dict[str, dict] = {}
    total = 0
    for f in result.findings:
        total += 1
        by_sev[f.severity.label] += 1
        c = f.cwe
        e = by_cwe.setdefault(c.cwe_id, {"id": c.cwe_id, "title": c.title, "count": 0})
        e["count"] += 1
    return {
        "files": len(result.files),
        "parsed": result.parsed_ok,
        "total": total,
        "bySeverity": by_sev,
        "byCwe": sorted(by_cwe.values(), key=lambda x: -x["count"]),
    }


def build_data(result: ScanResult, title: str) -> dict:
    files = []
    for fid, fr in enumerate(result.files):
        findings = []
        for i, f in enumerate(fr.findings):
            d = f.to_dict()
            d["id"] = "f%d_%d" % (fid, i)
            findings.append(d)
        files.append({
            "path": fr.path,
            "name": os.path.basename(fr.path),
            "error": fr.error,
            "lines": (fr.source.splitlines() if fr.source else []),
            "findings": findings,
        })
    return {
        "title": title,
        "version": __version__,
        "generated": datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "z3": symbolic.HAS_Z3,
        "summary": _summary(result),
        "files": files,
    }


def render_html(result: ScanResult, title: str = "VulnScope report") -> str:
    data = build_data(result, title)
    payload = json.dumps(data).replace("</", "<\\/")
    return _TEMPLATE.replace("/*__DATA__*/null", payload).replace("__TITLE__", html.escape(title))


_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>__TITLE__</title>
<style>
:root{
  --bg:#0f1117; --panel:#171a22; --panel2:#1e222c; --line:#2a2f3a;
  --fg:#e6e9ef; --muted:#9aa4b2; --accent:#6ea8fe; --accent2:#8b5cf6;
  --code:#11131a; --hl:#3a2a12;
  --crit:#ff5c6c; --high:#ff7a59; --med:#f2b53d; --low:#5aa9ff; --info:#7f8a9b;
  --ok:#3ddc97;
}
[data-theme="light"]{
  --bg:#f5f6f8; --panel:#ffffff; --panel2:#f0f2f6; --line:#e2e6ec;
  --fg:#1a1f29; --muted:#5a6578; --accent:#2563eb; --accent2:#7c3aed;
  --code:#f7f8fa; --hl:#fff3d6;
  --crit:#d1293d; --high:#d9480f; --med:#b8860b; --low:#1d6fd6; --info:#64748b;
  --ok:#0f9d58;
}
*{box-sizing:border-box}
body{margin:0;font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  background:var(--bg);color:var(--fg)}
code,pre,.mono{font-family:"SF Mono",ui-monospace,"JetBrains Mono",Menlo,Consolas,monospace}
a{color:var(--accent)}
header{position:sticky;top:0;z-index:10;background:var(--panel);border-bottom:1px solid var(--line);
  padding:14px 22px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
header h1{font-size:17px;margin:0;font-weight:650;letter-spacing:.2px}
header .tag{font-size:11px;color:var(--muted)}
.spacer{flex:1}
.btn{background:var(--panel2);color:var(--fg);border:1px solid var(--line);border-radius:7px;
  padding:6px 11px;cursor:pointer;font-size:12.5px}
.btn:hover{border-color:var(--accent)}
.wrap{max-width:1180px;margin:0 auto;padding:22px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:14px;margin-bottom:18px}
.tile{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.tile .n{font-size:30px;font-weight:700;line-height:1}
.tile .l{color:var(--muted);font-size:12px;margin-top:6px;text-transform:uppercase;letter-spacing:.6px}
.sevbar{display:flex;height:14px;border-radius:7px;overflow:hidden;border:1px solid var(--line);margin-top:10px}
.sevbar span{display:block}
.legend{display:flex;gap:14px;flex-wrap:wrap;margin-top:10px;font-size:12px;color:var(--muted)}
.dot{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px;vertical-align:-1px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin-bottom:18px}
.panel h2{font-size:13px;text-transform:uppercase;letter-spacing:.7px;color:var(--muted);margin:0 0 12px}
.controls{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.controls select,.controls input{background:var(--panel2);color:var(--fg);border:1px solid var(--line);
  border-radius:7px;padding:7px 9px;font-size:13px}
.chip{display:inline-flex;align-items:center;gap:6px;padding:4px 9px;border-radius:999px;font-size:11.5px;
  border:1px solid var(--line);cursor:pointer;user-select:none}
.chip.off{opacity:.4}
.finding{border:1px solid var(--line);border-left-width:4px;border-radius:10px;margin-bottom:12px;
  background:var(--panel);overflow:hidden}
.finding .head{padding:13px 16px;display:flex;gap:12px;align-items:center;cursor:pointer}
.finding .head:hover{background:var(--panel2)}
.sevpill{font-size:10.5px;font-weight:700;padding:3px 8px;border-radius:6px;color:#0b0d12;white-space:nowrap}
.finding .title{flex:1;min-width:0}
.finding .title .msg{font-weight:600}
.finding .title .meta{color:var(--muted);font-size:12px;margin-top:2px}
.cwebadge{font-size:11px;color:var(--muted);border:1px solid var(--line);border-radius:6px;padding:2px 7px}
.chbadge{font-size:11px;color:#0b0d12;background:var(--accent2);border-radius:6px;padding:2px 7px;font-weight:600}
.caret{color:var(--muted);transition:transform .15s}
.finding.open .caret{transform:rotate(90deg)}
.body{display:none;padding:0 16px 16px;border-top:1px solid var(--line)}
.finding.open .body{display:block}
.body .grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:14px}
@media(max-width:800px){.body .grid{grid-template-columns:1fr}}
.kv{margin:0 0 10px}
.kv .k{font-size:11px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);margin-bottom:3px}
.witness{background:var(--hl);border:1px solid var(--line);border-radius:8px;padding:10px 12px;font-size:12.5px}
.witness .wl{font-size:10.5px;text-transform:uppercase;letter-spacing:.6px;color:var(--med);font-weight:700;margin-bottom:4px}
.trace{list-style:none;margin:0;padding:0}
.trace li{position:relative;padding:5px 0 5px 20px;font-size:12.5px}
.trace li:before{content:"";position:absolute;left:4px;top:11px;width:7px;height:7px;border-radius:50%;background:var(--accent)}
.trace li:not(:last-child):after{content:"";position:absolute;left:7px;top:16px;bottom:-2px;width:1px;background:var(--line)}
.trace .ln{color:var(--muted);margin-right:6px}
.trace .note{color:var(--muted);font-style:italic}
pre.src{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto;
  font-size:12px;line-height:1.5;max-height:340px}
pre.src .row{display:block;white-space:pre}
pre.src .gi{color:var(--muted);display:inline-block;width:38px;text-align:right;margin-right:12px;user-select:none}
pre.src .hit{background:var(--hl)}
pre.src .hit .gi{color:var(--med);font-weight:700}
.filehdr{font-size:12px;color:var(--muted);margin:22px 0 10px;border-bottom:1px solid var(--line);padding-bottom:6px}
.empty{color:var(--muted);text-align:center;padding:40px}
.footer{color:var(--muted);font-size:12px;text-align:center;padding:26px 0}
.err{color:var(--high);font-size:12px}
</style>
</head>
<body>
<header>
  <h1>🛡️ <span id="htitle"></span></h1>
  <span class="tag" id="htag"></span>
  <span class="spacer"></span>
  <button class="btn" id="expandAll">Expand all</button>
  <button class="btn" id="themeBtn">Toggle theme</button>
</header>
<div class="wrap">
  <div class="panel" id="about">
    <h2>About this report</h2>
    <p style="margin:0 0 8px">
      <b>VulnScope</b> is a static + symbolic analyzer for C. It parses source to an AST,
      runs a taint/dataflow pass to find memory-safety and injection bugs, and for each
      flag derives a concrete bug-triggering <i>witness</i>. Every finding below is the
      tool's own output, with the dataflow trace, a plain-English explanation of the
      CWE, and the fix.
    </p>
    <p style="margin:0;color:var(--muted);font-size:12.5px">
      Click any finding to expand it. Use the filters to slice by severity, CWE or file.
    </p>
  </div>
  <div class="tiles" id="tiles"></div>

  <div class="panel">
    <h2>Severity</h2>
    <div class="sevbar" id="sevbar"></div>
    <div class="legend" id="sevlegend"></div>
  </div>

  <div class="panel">
    <h2>Filters</h2>
    <div class="controls">
      <span id="sevchips"></span>
      <select id="cweSel"><option value="">All CWEs</option></select>
      <select id="fileSel"><option value="">All files</option></select>
      <input id="search" type="search" placeholder="search message / rule…" style="flex:1;min-width:180px">
    </div>
  </div>

  <div id="findings"></div>
  <div class="footer" id="footer"></div>
</div>

<script>
const DATA = /*__DATA__*/null;
const SEV = ["Critical","High","Medium","Low","Info"];
const SEVVAR = {Critical:"--crit",High:"--high",Medium:"--med",Low:"--low",Info:"--info"};
const esc = s => (s==null?"":String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const cssv = v => getComputedStyle(document.documentElement).getPropertyValue(v).trim();

const state = {sev:new Set(SEV), cwe:"", file:"", q:""};

function allFindings(){
  const out=[];
  DATA.files.forEach(f=>f.findings.forEach(x=>out.push(Object.assign({__file:f},x))));
  return out;
}

function tiles(){
  const s=DATA.summary;
  const highPlus=(s.bySeverity.Critical||0)+(s.bySeverity.High||0);
  const t=[["Findings",s.total],["High / Critical",highPlus],
           ["Files scanned",s.files],["CWE classes",s.byCwe.length]];
  document.getElementById("tiles").innerHTML=t.map(
    ([l,n])=>`<div class="tile"><div class="n">${n}</div><div class="l">${l}</div></div>`).join("");
}

function sevBar(){
  const s=DATA.summary.bySeverity, tot=DATA.summary.total||1;
  document.getElementById("sevbar").innerHTML=SEV.map(k=>{
    const w=100*(s[k]||0)/tot;
    return w>0?`<span style="width:${w}%;background:${cssv(SEVVAR[k])}" title="${k}: ${s[k]}"></span>`:"";
  }).join("");
  document.getElementById("sevlegend").innerHTML=SEV.map(k=>
    `<span><span class="dot" style="background:${cssv(SEVVAR[k])}"></span>${k} · ${s[k]||0}</span>`).join("");
}

function buildControls(){
  const cweSel=document.getElementById("cweSel");
  DATA.summary.byCwe.forEach(c=>{
    const o=document.createElement("option");o.value=c.id;o.textContent=`${c.id} · ${c.title} (${c.count})`;
    cweSel.appendChild(o);
  });
  const fileSel=document.getElementById("fileSel");
  DATA.files.forEach(f=>{ if(f.findings.length){
    const o=document.createElement("option");o.value=f.path;o.textContent=`${f.name} (${f.findings.length})`;
    fileSel.appendChild(o);}});
  document.getElementById("sevchips").innerHTML=SEV.map(k=>
    `<span class="chip" data-sev="${k}"><span class="dot" style="background:${cssv(SEVVAR[k])}"></span>${k}</span>`).join(" ");
  document.querySelectorAll(".chip").forEach(c=>c.onclick=()=>{
    const k=c.dataset.sev; state.sev.has(k)?state.sev.delete(k):state.sev.add(k);
    c.classList.toggle("off",!state.sev.has(k)); render();});
  cweSel.onchange=e=>{state.cwe=e.target.value;render()};
  fileSel.onchange=e=>{state.file=e.target.value;render()};
  document.getElementById("search").oninput=e=>{state.q=e.target.value.toLowerCase();render()};
}

function snippet(file,line){
  const lines=file.lines, from=Math.max(1,line-4), to=Math.min(lines.length,line+3);
  let out="";
  for(let i=from;i<=to;i++){
    const hit=i===line?" hit":"";
    out+=`<span class="row${hit}"><span class="gi">${i}</span>${esc(lines[i-1]||"")}</span>`;
  }
  return `<pre class="src">${out}</pre>`;
}

function findingCard(f){
  const col=cssv(SEVVAR[f.severity_label]);
  const trace=(f.taint||[]).map(s=>
    `<li><span class="ln mono">L${s.line}</span><span class="mono">${esc(s.code)}</span><div class="note">${esc(s.note)}</div></li>`).join("");
  const witness=f.witness?`<div class="witness"><div class="wl">symbolic witness</div>${esc(f.witness)}</div>`:"";
  const ev=(f.evidence||[]).length?`<div class="kv"><div class="k">Evidence</div>${f.evidence.map(e=>esc(e)).join("<br>")}</div>`:"";
  return `<div class="finding" style="border-left-color:${col}" data-id="${f.id}">
    <div class="head">
      <span class="sevpill" style="background:${col}">${f.severity_label}</span>
      <div class="title">
        <div class="msg">${esc(f.message)}</div>
        <div class="meta mono">${esc(f.__file.name)}:${f.line} · ${esc(f.function)}() · confidence ${esc(f.confidence)}</div>
      </div>
      <span class="cwebadge">${f.cwe.id}</span>
      <span class="caret">▶</span>
    </div>
    <div class="body">
      <div class="kv"><div class="k">What it is</div>${esc(f.cwe.what)}</div>
      <div class="kv"><div class="k">Why it matters</div>${esc(f.cwe.why)}</div>
      ${witness}
      <div class="grid">
        <div>
          <div class="kv"><div class="k">Dataflow trace (source → sink)</div><ul class="trace">${trace||"<li>—</li>"}</ul></div>
          ${ev}
          <div class="kv"><div class="k">How to fix</div>${esc(f.cwe.fix)}</div>
        </div>
        <div>
          <div class="kv"><div class="k">Source · ${esc(f.__file.name)}</div>${snippet(f.__file,f.line)}</div>
        </div>
      </div>
    </div></div>`;
}

function render(){
  let items=allFindings().filter(f=>
    state.sev.has(f.severity_label) &&
    (!state.cwe||f.cwe.id===state.cwe) &&
    (!state.file||f.__file.path===state.file) &&
    (!state.q||(f.message+" "+f.rule+" "+f.cwe.id).toLowerCase().includes(state.q)));
  const host=document.getElementById("findings");
  if(!items.length){host.innerHTML='<div class="empty">No findings match the current filters.</div>';
    document.getElementById("footer").textContent=footerText(0);return;}
  // group by file, preserve severity order
  const byFile=new Map();
  items.forEach(f=>{(byFile.get(f.__file.path)||byFile.set(f.__file.path,[]).get(f.__file.path)).push(f)});
  let out="";
  for(const [path,fs] of byFile){
    out+=`<div class="filehdr mono">${esc(path)} — ${fs.length} finding(s)</div>`;
    out+=fs.map(findingCard).join("");
  }
  host.innerHTML=out;
  host.querySelectorAll(".finding .head").forEach(h=>h.onclick=()=>h.parentElement.classList.toggle("open"));
  document.getElementById("footer").textContent=footerText(items.length);
}

function footerText(n){
  return `Showing ${n} finding(s) · generated ${DATA.generated} · VulnScope v${DATA.version} · `
    +`symbolic solver: ${DATA.z3?"Z3":"closed-form"}`;
}

// parse errors panel
function parseErrors(){
  const errs=DATA.files.filter(f=>f.error);
  if(!errs.length)return;
  const div=document.createElement("div");div.className="panel";
  div.innerHTML="<h2>Files that could not be parsed</h2>"+errs.map(f=>
    `<div class="err mono">${esc(f.name)}: ${esc(f.error)}</div>`).join("");
  document.getElementById("findings").before(div);
}

document.getElementById("htitle").textContent=DATA.title;
document.getElementById("htag").textContent=`${DATA.summary.total} findings · ${DATA.summary.files} files · ${DATA.generated}`;
document.getElementById("themeBtn").onclick=()=>{
  const r=document.documentElement;r.dataset.theme=r.dataset.theme==="dark"?"light":"dark";
  sevBar();render();};
let expanded=false;
document.getElementById("expandAll").onclick=e=>{
  expanded=!expanded;document.querySelectorAll(".finding").forEach(f=>f.classList.toggle("open",expanded));
  e.target.textContent=expanded?"Collapse all":"Expand all";};

tiles();sevBar();buildControls();parseErrors();render();
</script>
</body>
</html>
"""
