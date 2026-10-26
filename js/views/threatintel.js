/* ── Threat Intelligence View ─────────────────────────────────────────────── */
const ThreatIntelView = (() => {
  let _timer       = null;   // 60s frontend poll
  let _countTimer  = null;   // 1s countdown tick
  let _pollTimer   = null;   // active refresh poll (3s)
  let _items       = [];
  let _sources     = {};
  let _filter      = { source: '', severity: '', tag: '', search: '' };
  let _lastRefresh = 0;
  let _total       = 0;
  let _nextRefresh = 0;      // epoch ms of predicted next server refresh
  const SERVER_INTERVAL = 30 * 60 * 1000; // server auto-refreshes every 30 min

  // ── Tech profile ───────────────────────────────────────────
  const DEFAULT_TECH = ['docker','linux','ubuntu','ssh','php','node.js','nginx','python','mysql','redis','wordpress','apache'];
  let _techProfile = [];      // list of keyword strings
  let _ctiAlerts   = [];      // matched CTI items this session
  let _alertedIds  = {};      // id → true, prevents duplicate incidents

  function loadTechProfile() {
    try {
      const saved = JSON.parse(localStorage.getItem('ti_tech_profile') || 'null');
      _techProfile = Array.isArray(saved) ? saved : DEFAULT_TECH.slice();
    } catch { _techProfile = DEFAULT_TECH.slice(); }
  }
  function saveTechProfile() {
    try { localStorage.setItem('ti_tech_profile', JSON.stringify(_techProfile)); } catch {}
  }

  function matchesTech(item) {
    if (!_techProfile.length) return [];
    const haystack = ((item.title||'') + ' ' + (item.description||'') + ' ' + (item.tags||[]).join(' ')).toLowerCase();
    return _techProfile.filter(t => haystack.includes(t.toLowerCase()));
  }

  const SEV_ORDER = ['critical','high','medium','low','info'];
  const SEV_COLOR = { critical:'#ee3124', high:'#f97316', medium:'#eab308', low:'#22c55e', info:'#00c8ff' };
  const SEV_BG    = { critical:'rgba(238,49,36,0.12)', high:'rgba(249,115,22,0.12)', medium:'rgba(234,179,8,0.12)', low:'rgba(34,197,94,0.12)', info:'rgba(0,200,255,0.10)' };

  const TAG_ICONS = {
    CVE:'🔴', KEV:'⚡', Exploit:'💣', Ransomware:'🔒', APT:'🎯', Patch:'🔧',
    Phishing:'🎣', Malware:'🦠', Container:'🐳', Linux:'🐧', Windows:'🪟', Network:'🌐', HN:'🟠',
  };

  function html(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }
  function ago(iso) {
    if (!iso) return '—';
    const d = Math.floor((Date.now() - new Date(iso)) / 1000);
    if (d < 60)   return `${d}s ago`;
    if (d < 3600) return `${Math.floor(d/60)}m ago`;
    if (d < 86400)return `${Math.floor(d/3600)}h ago`;
    return `${Math.floor(d/86400)}d ago`;
  }

  function render() {
    return `
<div class="ti-wrap">
  <div class="ti-header">
    <div class="ti-title-row">
      <div>
        <h2 class="ti-heading">Threat Intelligence</h2>
        <p class="ti-sub">Real-time CTI aggregated from security feeds — auto-refreshes every 30 min</p>
      </div>
      <div class="ti-header-actions">
        <div class="ti-refresh-status">
          <span class="ti-status-dot" id="tiStatusDot"></span>
          <span id="tiLastRefresh" class="ti-last-refresh">Loading…</span>
          <span id="tiCountdown" class="ti-countdown"></span>
        </div>
        <button class="btn-ti-refresh" id="tiRefreshBtn" title="Force refresh all feeds">↺ Refresh Now</button>
      </div>
    </div>
    <div class="ti-source-strip" id="tiSourceStrip">Loading feeds…</div>

    <!-- Tech Profile bar -->
    <div class="ti-tech-bar" id="tiTechBar">
      <span class="ti-tech-label">Tech Profile:</span>
      <div class="ti-tech-chips" id="tiTechChips"></div>
      <input class="ti-tech-input" id="tiTechInput" placeholder="+ Add technology…" autocomplete="off" autocorrect="off" spellcheck="false">
    </div>
  </div>

  <!-- CTI Alerts panel -->
  <div class="ti-alert-panel" id="tiAlertPanel" style="display:none">
    <div class="ti-alert-hdr">
      <span class="ti-alert-icon">⚡</span>
      <span class="ti-alert-title">CTI Alerts — Your Technologies Affected</span>
      <span class="ti-alert-badge" id="tiAlertBadge">0</span>
      <button class="ti-alert-clear" id="tiAlertClear">Dismiss all</button>
    </div>
    <div class="ti-alert-feed" id="tiAlertFeed"></div>
  </div>

  <div class="ti-controls">
    <div class="ti-search-wrap">
      <span class="ti-search-icon">🔍</span>
      <input class="ti-search" id="tiSearch" type="text" placeholder="Search titles, CVEs, descriptions…" autocomplete="off">
    </div>
    <div class="ti-filters">
      <select class="ti-select" id="tiSevFilter">
        <option value="">All Severities</option>
        <option value="critical">Critical</option>
        <option value="high">High</option>
        <option value="medium">Medium</option>
        <option value="low">Low</option>
        <option value="info">Info</option>
      </select>
      <select class="ti-select" id="tiSrcFilter">
        <option value="">All Sources</option>
      </select>
      <select class="ti-select" id="tiTagFilter">
        <option value="">All Tags</option>
        <option value="CVE">CVE</option>
        <option value="KEV">CISA KEV</option>
        <option value="Exploit">Exploit</option>
        <option value="Ransomware">Ransomware</option>
        <option value="APT">APT</option>
        <option value="Patch">Patch</option>
        <option value="Malware">Malware</option>
        <option value="Phishing">Phishing</option>
      </select>
      <button class="btn-ti-clear" id="tiClearBtn">✕ Clear</button>
    </div>
    <div class="ti-count" id="tiCount"></div>
  </div>

  <div class="ti-feed" id="tiFeed">
    <div class="ti-loading">
      <div class="ti-spinner"></div>
      <span>Fetching threat intelligence feeds…</span>
    </div>
  </div>
</div>

<style>
/* ── Layout ────────────────────────────────────────────────── */
.ti-wrap { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-orient:vertical; -webkit-box-direction:normal;
  -ms-flex-direction:column; flex-direction:column; min-height:100%; }
.ti-header { padding:16px 20px 0; -ms-flex-negative:0; flex-shrink:0; }
.ti-title-row { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-pack:justify; -ms-flex-pack:justify; justify-content:space-between;
  -webkit-box-align:start; -ms-flex-align:start; align-items:flex-start;
  gap:12px; -ms-flex-wrap:wrap; flex-wrap:wrap; }
.ti-heading { font-size:18px; font-weight:600; color:var(--fg); margin:0 0 2px; }
.ti-sub { font-size:12px; color:var(--fg-dim); margin:0; }
.ti-header-actions { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center; gap:12px; -ms-flex-negative:0; flex-shrink:0; }
.ti-refresh-status { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center; gap:6px; }
.ti-status-dot { width:8px; height:8px; border-radius:50%; background:#22c55e;
  -ms-flex-negative:0; flex-shrink:0; -webkit-transition:background .3s; transition:background .3s; }
.ti-status-dot.refreshing { background:#00c8ff;
  -webkit-animation:ti-pulse 1s ease-in-out infinite; animation:ti-pulse 1s ease-in-out infinite; }
@-webkit-keyframes ti-pulse { 0%,100%{opacity:1} 50%{opacity:.3} }
@keyframes ti-pulse { 0%,100%{opacity:1} 50%{opacity:.3} }
.ti-last-refresh { font-size:11px; color:var(--fg-dim); }
.ti-countdown { font-size:11px; color:rgba(0,200,255,0.7); font-variant-numeric:tabular-nums; }

/* ── Buttons ───────────────────────────────────────────────── */
.btn-ti-refresh { background:rgba(0,200,255,0.1); border:1px solid rgba(0,200,255,0.3); color:#00c8ff;
  padding:6px 14px; border-radius:6px; font-size:12px; cursor:pointer;
  -webkit-transition:background .15s; transition:background .15s;
  -webkit-appearance:none; -moz-appearance:none; appearance:none; }
.btn-ti-refresh:hover { background:rgba(0,200,255,0.2); }
.btn-ti-refresh:disabled { opacity:.5; cursor:default; }

/* ── Source strip ──────────────────────────────────────────── */
.ti-source-strip { display:-webkit-box; display:-ms-flexbox; display:flex;
  -ms-flex-wrap:wrap; flex-wrap:wrap; gap:8px; padding:12px 0 14px; min-height:44px; }
.ti-src-chip { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  gap:6px; padding:5px 10px; border-radius:6px;
  font-size:11px; border:1px solid var(--border); background:var(--bg-elevated); cursor:default; }
.ti-src-chip .src-dot { width:7px; height:7px; border-radius:50%; -ms-flex-negative:0; flex-shrink:0; }
.ti-src-chip.ok    .src-dot { background:#22c55e; }
.ti-src-chip.error .src-dot { background:#ee3124; }
.ti-src-chip.pending .src-dot { background:#eab308; }
.ti-src-chip .src-count { color:var(--fg-dim); font-size:10px; }

/* ── Controls bar ──────────────────────────────────────────── */
.ti-controls { display:-webkit-box; display:-ms-flexbox; display:flex;
  -ms-flex-wrap:wrap; flex-wrap:wrap; -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  gap:10px; padding:10px 20px 12px; border-bottom:1px solid var(--border);
  position:sticky; top:0; z-index:10; background:var(--bg-surface,var(--bg-base,#0d1117));
  -webkit-backdrop-filter:blur(6px); backdrop-filter:blur(6px); }
.ti-search-wrap { position:relative; -webkit-box-flex:1; -ms-flex:1; flex:1; min-width:180px; }
.ti-search-icon { position:absolute; left:10px; top:50%; -webkit-transform:translateY(-50%); transform:translateY(-50%); font-size:13px; }
.ti-search { width:100%; padding:7px 10px 7px 32px; background:var(--bg-elevated);
  border:1px solid var(--border); border-radius:6px; color:var(--fg); font-size:13px;
  -webkit-box-sizing:border-box; box-sizing:border-box;
  -webkit-appearance:none; -moz-appearance:none; appearance:none; }
.ti-search:focus { outline:none; border-color:rgba(0,200,255,0.4); }
.ti-filters { display:-webkit-box; display:-ms-flexbox; display:flex; gap:8px; -ms-flex-wrap:wrap; flex-wrap:wrap; }
.ti-select { padding:7px 10px; background:var(--bg-elevated); border:1px solid var(--border);
  border-radius:6px; color:var(--fg); font-size:12px; cursor:pointer;
  -webkit-appearance:none; -moz-appearance:none; appearance:none; }
.ti-select:focus { outline:none; border-color:rgba(0,200,255,0.4); }
.btn-ti-clear { padding:7px 12px; background:transparent; border:1px solid var(--border);
  border-radius:6px; color:var(--fg-dim); font-size:12px; cursor:pointer;
  -webkit-appearance:none; -moz-appearance:none; appearance:none; }
.btn-ti-clear:hover { border-color:rgba(238,49,36,0.4); color:#ee3124; }
.ti-count { font-size:12px; color:var(--fg-dim); white-space:nowrap; }

/* ── Feed grid — responsive columns ───────────────────────── */
.ti-feed { display:-webkit-box; display:-ms-flexbox; display:flex;
  -ms-flex-wrap:wrap; flex-wrap:wrap; gap:12px; -ms-flex-line-pack:start; align-content:flex-start;
  padding:16px 20px 24px; }
.ti-feed > * { -webkit-box-flex:1; -ms-flex:1 1 340px; flex:1 1 340px; min-width:0; max-width:100%; }

/* override for full-width states */
.ti-loading, .ti-empty { -webkit-box-flex:1; -ms-flex:1 1 100%; flex:1 1 100%; width:100%; }

.ti-loading { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  -webkit-box-pack:center; -ms-flex-pack:center; justify-content:center;
  gap:14px; padding:60px 0; color:var(--fg-dim); font-size:14px; }
.ti-spinner { width:24px; height:24px; border:2px solid var(--border);
  border-top-color:#00c8ff; border-radius:50%;
  -webkit-animation:ti-spin .8s linear infinite; animation:ti-spin .8s linear infinite; }
@-webkit-keyframes ti-spin { to { -webkit-transform:rotate(360deg); transform:rotate(360deg); } }
@keyframes ti-spin { to { -webkit-transform:rotate(360deg); transform:rotate(360deg); } }
.ti-empty { text-align:center; padding:60px 0; color:var(--fg-dim); font-size:14px; }

/* ── Cards ─────────────────────────────────────────────────── */
.ti-card { background:var(--bg-elevated); border:1px solid var(--border); border-radius:8px;
  padding:14px 16px; display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-orient:vertical; -webkit-box-direction:normal; -ms-flex-direction:column; flex-direction:column;
  gap:8px; -webkit-transition:border-color .15s; transition:border-color .15s; cursor:pointer;
  -webkit-box-sizing:border-box; box-sizing:border-box; }
.ti-card:hover { border-color:rgba(0,200,255,0.3); }
.ti-card-top { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-pack:justify; -ms-flex-pack:justify; justify-content:space-between;
  -webkit-box-align:start; -ms-flex-align:start; align-items:flex-start; gap:8px; }
.ti-card-sev { font-size:10px; font-weight:700; padding:3px 8px; border-radius:4px;
  letter-spacing:.06em; text-transform:uppercase; -ms-flex-negative:0; flex-shrink:0; }
.ti-card-source { font-size:10px; color:var(--fg-dim); -ms-flex-negative:0; flex-shrink:0;
  white-space:nowrap; overflow:hidden; text-overflow:ellipsis; max-width:120px; }
.ti-card-title { font-size:13px; font-weight:500; color:var(--fg); line-height:1.45;
  overflow:hidden; max-height:5.8em; word-break:break-word; }
.ti-card-desc { font-size:11px; color:var(--fg-dim); line-height:1.5;
  overflow:hidden; max-height:3.6em; word-break:break-word; }
.ti-card-bottom { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-pack:justify; -ms-flex-pack:justify; justify-content:space-between;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center; gap:8px; -ms-flex-wrap:wrap; flex-wrap:wrap; }
.ti-card-tags { display:-webkit-box; display:-ms-flexbox; display:flex; -ms-flex-wrap:wrap; flex-wrap:wrap; gap:4px; }
.ti-tag { font-size:10px; padding:2px 7px; border-radius:3px; background:rgba(0,200,255,0.1);
  color:#00c8ff; border:1px solid rgba(0,200,255,0.2); white-space:nowrap; }
.ti-tag.cve     { background:rgba(238,49,36,0.1);  color:#ee3124; border-color:rgba(238,49,36,0.25); }
.ti-tag.kev     { background:rgba(238,49,36,0.18); color:#ff6b5b; border-color:rgba(238,49,36,0.4); }
.ti-tag.exploit { background:rgba(249,115,22,0.12);color:#f97316; border-color:rgba(249,115,22,0.3); }
.ti-card-time { font-size:10px; color:var(--fg-dim); white-space:nowrap; }
.ti-cve-list { display:-webkit-box; display:-ms-flexbox; display:flex; -ms-flex-wrap:wrap; flex-wrap:wrap; gap:4px; }
.ti-cve { font-size:10px; font-family:monospace,Courier,sans-serif; padding:2px 6px; border-radius:3px;
  background:rgba(238,49,36,0.1); color:#ff8878; border:1px solid rgba(238,49,36,0.2); white-space:nowrap; }

/* ── Detail overlay ────────────────────────────────────────── */
.ti-detail-overlay { position:fixed; top:0; left:0; right:0; bottom:0;
  background:rgba(0,0,0,0.65); z-index:300;
  display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  -webkit-box-pack:center; -ms-flex-pack:center; justify-content:center; padding:20px;
  -webkit-box-sizing:border-box; box-sizing:border-box; }
.ti-detail-panel { background:var(--bg-surface); border:1px solid var(--border); border-radius:10px;
  width:100%; max-width:680px; max-height:80vh; display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-orient:vertical; -webkit-box-direction:normal; -ms-flex-direction:column; flex-direction:column;
  overflow:hidden; -webkit-box-sizing:border-box; box-sizing:border-box; }
.ti-detail-header { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-pack:justify; -ms-flex-pack:justify; justify-content:space-between;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  padding:16px 20px; border-bottom:1px solid var(--border); -ms-flex-negative:0; flex-shrink:0; }
.ti-detail-header h3 { font-size:14px; font-weight:600; color:var(--fg); margin:0; }
.ti-detail-close { background:none; border:none; color:var(--fg-dim); font-size:20px; cursor:pointer; line-height:1; }
.ti-detail-body { overflow-y:auto; padding:20px; -webkit-overflow-scrolling:touch; }
.ti-detail-row { display:-webkit-box; display:-ms-flexbox; display:flex; gap:12px;
  padding:7px 0; border-bottom:1px solid rgba(255,255,255,0.04); font-size:13px; }
.ti-detail-row:last-child { border-bottom:none; }
.ti-detail-label { color:var(--fg-dim); font-size:11px; text-transform:uppercase;
  letter-spacing:.06em; padding-top:2px; width:130px; min-width:130px; -ms-flex-negative:0; flex-shrink:0; }
.ti-detail-val { color:var(--fg); word-break:break-word; min-width:0; }
.ti-detail-link { color:#00c8ff; text-decoration:none; word-break:break-all; }
.ti-detail-link:hover { text-decoration:underline; }

/* ── Tech Profile bar ───────────────────────────────────────── */
.ti-tech-bar { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  gap:8px; padding:8px 0 12px; -ms-flex-wrap:wrap; flex-wrap:wrap; }
.ti-tech-label { font-size:11px; font-weight:600; color:var(--fg-dim);
  text-transform:uppercase; letter-spacing:.06em; white-space:nowrap; }
.ti-tech-chips { display:-webkit-box; display:-ms-flexbox; display:flex;
  -ms-flex-wrap:wrap; flex-wrap:wrap; gap:5px; -webkit-box-flex:1; -ms-flex:1; flex:1; }
.ti-tech-chip { display:-webkit-inline-box; display:-ms-inline-flexbox; display:inline-flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center; gap:4px;
  padding:3px 8px; border-radius:4px; font-size:11px; font-weight:500;
  background:rgba(0,200,255,0.08); border:1px solid rgba(0,200,255,0.25); color:#00c8ff;
  cursor:default; }
.ti-tech-chip .tc-del { background:none; border:none; color:rgba(0,200,255,0.5);
  cursor:pointer; font-size:13px; line-height:1; padding:0 0 0 2px; }
.ti-tech-chip .tc-del:hover { color:#ee3124; }
.ti-tech-input { padding:4px 10px; background:var(--bg-elevated); border:1px dashed rgba(0,200,255,0.3);
  border-radius:4px; color:var(--fg); font-size:11px; width:160px;
  -webkit-appearance:none; -moz-appearance:none; appearance:none; }
.ti-tech-input:focus { outline:none; border-color:rgba(0,200,255,0.6); border-style:solid; }
.ti-tech-input::-webkit-input-placeholder { color:var(--fg-dim); }
.ti-tech-input:-ms-input-placeholder { color:var(--fg-dim); }
.ti-tech-input::placeholder { color:var(--fg-dim); }

/* ── CTI Alerts panel ───────────────────────────────────────── */
.ti-alert-panel { -ms-flex-negative:0; flex-shrink:0; margin:0;
  border-top:2px solid #ee3124; border-bottom:1px solid rgba(238,49,36,0.2);
  background:rgba(238,49,36,0.05); }
.ti-alert-hdr { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center;
  gap:8px; padding:10px 20px; cursor:pointer; -ms-flex-negative:0; flex-shrink:0; }
.ti-alert-icon { font-size:14px; }
.ti-alert-title { font-size:12px; font-weight:700; color:#ff6b5b; letter-spacing:.04em;
  text-transform:uppercase; -webkit-box-flex:1; -ms-flex:1; flex:1; }
.ti-alert-badge { background:#ee3124; color:#fff; font-size:10px; font-weight:700;
  padding:2px 7px; border-radius:10px; min-width:20px; text-align:center; }
.ti-alert-clear { background:none; border:1px solid rgba(238,49,36,0.4); color:rgba(238,49,36,0.8);
  border-radius:4px; font-size:11px; padding:3px 10px; cursor:pointer; }
.ti-alert-clear:hover { background:rgba(238,49,36,0.1); }
.ti-alert-feed { display:-webkit-box; display:-ms-flexbox; display:flex;
  -ms-flex-wrap:nowrap; flex-wrap:nowrap; gap:10px;
  padding:0 20px 12px; overflow-x:auto; -webkit-overflow-scrolling:touch; }
.ti-alert-card { -ms-flex-negative:0; flex-shrink:0; width:320px;
  background:var(--bg-elevated); border:1px solid rgba(238,49,36,0.4); border-radius:8px;
  padding:12px 14px; cursor:pointer; position:relative; }
.ti-alert-card:hover { border-color:#ee3124; }
.ti-alert-card-new { border-color:#ee3124;
  -webkit-animation:ti-alert-glow .6s ease-out; animation:ti-alert-glow .6s ease-out; }
@-webkit-keyframes ti-alert-glow { from { -webkit-box-shadow:0 0 12px rgba(238,49,36,0.5); box-shadow:0 0 12px rgba(238,49,36,0.5); } }
@keyframes ti-alert-glow { from { -webkit-box-shadow:0 0 12px rgba(238,49,36,0.5); box-shadow:0 0 12px rgba(238,49,36,0.5); } }
.ti-alert-top { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-align:center; -ms-flex-align:center; align-items:center; gap:6px; margin-bottom:6px; }
.ti-alert-sev { font-size:10px; font-weight:700; padding:2px 7px; border-radius:3px;
  text-transform:uppercase; letter-spacing:.05em; }
.ti-alert-matched { font-size:10px; background:rgba(238,49,36,0.12);
  color:#ff8878; border:1px solid rgba(238,49,36,0.3); padding:2px 7px; border-radius:3px; }
.ti-alert-inc { font-size:10px; background:rgba(234,179,8,0.12);
  color:#eab308; border:1px solid rgba(234,179,8,0.3); padding:2px 7px; border-radius:3px; }
.ti-alert-title-text { font-size:12px; font-weight:500; color:var(--fg); line-height:1.4;
  overflow:hidden; max-height:3.6em; }
.ti-alert-meta { display:-webkit-box; display:-ms-flexbox; display:flex;
  -webkit-box-pack:justify; -ms-flex-pack:justify; justify-content:space-between;
  margin-top:8px; font-size:10px; color:var(--fg-dim); }

/* in main feed, matched cards get a left accent */
.ti-card.ti-card-matched { border-left:3px solid rgba(238,49,36,0.6); }

/* ── Responsive breakpoints ─────────────────────────────────── */
@media (max-width: 700px) {
  .ti-header { padding:12px 14px 0; }
  .ti-controls { padding:0 14px 10px; }
  .ti-feed { padding:12px 14px; gap:10px; }
  .ti-feed > * { -ms-flex-preferred-size:100%; flex-basis:100%; }
  .ti-title-row { -webkit-box-orient:vertical; -webkit-box-direction:normal; -ms-flex-direction:column; flex-direction:column; gap:8px; }
  .ti-header-actions { width:100%; -webkit-box-pack:justify; -ms-flex-pack:justify; justify-content:space-between; }
  .ti-detail-label { width:90px; min-width:90px; }
}
@media (max-width: 480px) {
  .ti-filters { width:100%; }
  .ti-select { -webkit-box-flex:1; -ms-flex:1; flex:1; min-width:80px; }
  .ti-detail-row { -webkit-box-orient:vertical; -webkit-box-direction:normal; -ms-flex-direction:column; flex-direction:column; gap:2px; }
  .ti-detail-label { width:auto; min-width:0; }
}
</style>`;
  }

  // ── Tech profile UI ─────────────────────────────────────────
  function renderTechChips() {
    const wrap = document.getElementById('tiTechChips');
    if (!wrap) return;
    wrap.innerHTML = _techProfile.map((t, i) =>
      `<span class="ti-tech-chip">${html(t)}<button class="tc-del" data-i="${i}" title="Remove">×</button></span>`
    ).join('');
    wrap.querySelectorAll('.tc-del').forEach(btn => {
      btn.addEventListener('click', () => {
        _techProfile.splice(parseInt(btn.dataset.i, 10), 1);
        saveTechProfile();
        renderTechChips();
        runTechMatch();
      });
    });
  }

  function addTech(val) {
    const t = val.trim().toLowerCase();
    if (!t || _techProfile.includes(t)) return;
    _techProfile.push(t);
    saveTechProfile();
    renderTechChips();
    runTechMatch();
  }

  // ── Tech matching + alerts ───────────────────────────────────
  function runTechMatch() {
    if (!_items.length) return;
    const newAlerts = [];
    _items.forEach(item => {
      const matched = matchesTech(item);
      if (matched.length) newAlerts.push(Object.assign({}, item, { _matched: matched }));
    });
    // sort: critical first, then high, then others; newest within tier
    newAlerts.sort((a, b) => {
      const sOrder = { critical:0, high:1, medium:2, low:3, info:4 };
      const sd = (sOrder[a.severity]||4) - (sOrder[b.severity]||4);
      if (sd !== 0) return sd;
      return new Date(b.published) - new Date(a.published);
    });
    _ctiAlerts = newAlerts;

    // Auto-create incidents for critical/high NEW matches
    newAlerts.forEach(item => {
      if (_alertedIds[item.id]) return;
      if (item.severity !== 'critical' && item.severity !== 'high') return;
      _alertedIds[item.id] = true;
      createCTIIncident(item);
    });

    renderAlertPanel();
    renderCards(); // re-render feed with matched highlights
  }

  function renderAlertPanel() {
    const panel = document.getElementById('tiAlertPanel');
    const feed  = document.getElementById('tiAlertFeed');
    const badge = document.getElementById('tiAlertBadge');
    if (!panel || !feed) return;
    if (!_ctiAlerts.length) { panel.style.display = 'none'; return; }
    panel.style.display = '';
    if (badge) badge.textContent = _ctiAlerts.length;

    feed.innerHTML = _ctiAlerts.map(item => alertCardHTML(item)).join('');
    feed.querySelectorAll('.ti-alert-card').forEach((card, i) => {
      card.addEventListener('click', () => showDetail(_ctiAlerts[i]));
    });
  }

  function alertCardHTML(item) {
    const sev   = item.severity || 'info';
    const color = SEV_COLOR[sev] || '#aaa';
    const bg    = SEV_BG[sev]   || 'rgba(255,255,255,0.05)';
    const matched = (item._matched || []).map(t => `<span class="ti-alert-matched">⚠ ${html(t)}</span>`).join('');
    const incBadge = _alertedIds[item.id] && (sev === 'critical' || sev === 'high')
      ? '<span class="ti-alert-inc">INC created</span>' : '';
    return `<div class="ti-alert-card ti-alert-card-new">
  <div class="ti-alert-top">
    <span class="ti-alert-sev" style="color:${color};background:${bg}">${sev}</span>
    ${matched}${incBadge}
  </div>
  <div class="ti-alert-title-text">${html(item.title)}</div>
  <div class="ti-alert-meta">
    <span>${html(item.source)}</span>
    <span>${ago(item.published)}</span>
  </div>
</div>`;
  }

  async function createCTIIncident(item) {
    try {
      const apiKey = _apiKey();
      const sev = item.severity || 'info';
      const sevMap = { critical:'CRITICAL', high:'HIGH', medium:'MEDIUM', low:'LOW', info:'INFO' };
      const cveStr = (item.cves||[]).slice(0,3).join(', ');
      const body = {
        rule_id:     'PH_RULE_CTI_MATCH',
        title:       '[CTI Alert] ' + item.title.slice(0, 120),
        description: 'CTI match on monitored technology: ' + (item._matched||[]).join(', ') +
                     '. Source: ' + item.source +
                     (cveStr ? '. CVEs: ' + cveStr : '') +
                     '. ' + (item.description||'').slice(0, 200),
        severity:    sevMap[sev] || 'HIGH',
        source_ip:   'external',
        host:        'cti-monitor',
        status:      'open',
        category:    'CTI',
        tags:        ['CTI', 'auto'].concat(item._matched||[]).concat(item.cves||[]).slice(0, 8),
      };
      await fetch('/api/incidents', {
        method: 'POST',
        headers: { 'Content-Type':'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify(body),
      });
    } catch(e) { console.warn('CTI incident creation failed:', e.message); }
  }

  function mount(container) {
    loadTechProfile();
    renderTechChips();

    const techInput = document.getElementById('tiTechInput');
    if (techInput) {
      techInput.addEventListener('keydown', e => {
        if (e.key === 'Enter' || e.key === ',') {
          e.preventDefault();
          addTech(techInput.value);
          techInput.value = '';
        }
      });
      techInput.addEventListener('blur', () => {
        if (techInput.value.trim()) { addTech(techInput.value); techInput.value = ''; }
      });
    }

    const clearBtn = document.getElementById('tiAlertClear');
    if (clearBtn) clearBtn.addEventListener('click', () => {
      _ctiAlerts = [];
      const panel = document.getElementById('tiAlertPanel');
      if (panel) panel.style.display = 'none';
    });

    document.getElementById('tiRefreshBtn').addEventListener('click', forceRefresh);
    document.getElementById('tiSearch').addEventListener('input', e => {
      _filter.search = e.target.value;
      renderCards();
    });
    document.getElementById('tiSevFilter').addEventListener('change', e => {
      _filter.severity = e.target.value;
      renderCards();
    });
    document.getElementById('tiSrcFilter').addEventListener('change', e => {
      _filter.source = e.target.value;
      renderCards();
    });
    document.getElementById('tiTagFilter').addEventListener('change', e => {
      _filter.tag = e.target.value;
      renderCards();
    });
    document.getElementById('tiClearBtn').addEventListener('click', () => {
      _filter = { source:'', severity:'', tag:'', search:'' };
      document.getElementById('tiSearch').value = '';
      document.getElementById('tiSevFilter').value = '';
      document.getElementById('tiSrcFilter').value = '';
      document.getElementById('tiTagFilter').value = '';
      renderCards();
    });

    fetchData();
    // Poll every 60s to pick up server auto-refresh results
    _timer = setInterval(fetchData, 60 * 1000);
    // Countdown ticks every second
    _countTimer = setInterval(tickCountdown, 1000);
  }

  function unmount() {
    clearInterval(_timer);
    clearInterval(_countTimer);
    clearInterval(_pollTimer);
    _timer = null;
    _countTimer = null;
    _pollTimer = null;
  }

  function _apiKey() {
    try { return (typeof SIEM_DATA !== 'undefined' && SIEM_DATA.apiKey) || 'fortisiem-changeme'; } catch { return 'fortisiem-changeme'; }
  }

  async function _apiFetch(path, opts) {
    const r = await fetch(path, Object.assign({ headers: { 'X-API-Key': _apiKey(), 'Content-Type': 'application/json' } }, opts || {}));
    if (!r.ok) throw new Error('HTTP ' + r.status);
    return r.json();
  }

  function _applyData(data) {
    _items       = data.items || [];
    _sources     = data.sources || {};
    _lastRefresh = data.lastRefresh || 0;
    _total       = data.total || 0;
    _nextRefresh = _lastRefresh ? _lastRefresh + SERVER_INTERVAL : Date.now() + SERVER_INTERVAL;
    renderSourceStrip();
    populateSourceFilter();
    runTechMatch();   // also calls renderCards() inside
    updateLastRefresh(data.refreshing);
  }

  async function fetchData() {
    const feed = document.getElementById('tiFeed');
    try {
      const params = new URLSearchParams({ limit: 200 });
      if (_filter.source)   params.set('source',   _filter.source);
      if (_filter.severity) params.set('severity', _filter.severity);
      if (_filter.tag)      params.set('tag',      _filter.tag);
      if (_filter.search)   params.set('search',   _filter.search);
      const data = await _apiFetch('/api/threat-intel?' + params);
      _applyData(data);
    } catch(e) {
      console.error('CTI fetch error', e);
      if (feed && !feed.querySelector('.ti-card')) {
        feed.innerHTML = `
          <div style="width:100%;text-align:center;padding:60px 20px;color:var(--fg-dim)">
            <div style="font-size:28px;margin-bottom:12px">⚠</div>
            <div style="font-size:14px;margin-bottom:6px;color:var(--fg)">Could not load threat intelligence</div>
            <div style="font-size:12px;margin-bottom:20px">${html(e.message)}</div>
            <button onclick="ThreatIntelView._retry()" style="padding:8px 20px;background:rgba(0,200,255,0.1);border:1px solid rgba(0,200,255,0.3);color:#00c8ff;border-radius:6px;cursor:pointer;font-size:13px">↺ Retry</button>
          </div>`;
      }
    }
  }

  // Force a full re-fetch from external sources, then poll until the server is done
  async function forceRefresh() {
    const btn = document.getElementById('tiRefreshBtn');
    if (!btn || btn.disabled) return;
    btn.disabled = true;
    btn.textContent = '↺ Refreshing…';

    const prevRefresh = _lastRefresh;
    let attempts = 0;

    // Tell server to reset all source caches and start re-fetching
    try {
      await _apiFetch('/api/threat-intel/refresh', { method: 'POST' });
    } catch(e) {
      btn.disabled = false;
      btn.textContent = '↺ Refresh Now';
      return;
    }

    // Poll every 3s until server reports refreshing:false AND lastRefresh changed
    clearInterval(_pollTimer);
    _pollTimer = setInterval(async () => {
      attempts++;
      try {
        const params = new URLSearchParams({ limit: 200 });
        if (_filter.source)   params.set('source',   _filter.source);
        if (_filter.severity) params.set('severity', _filter.severity);
        if (_filter.tag)      params.set('tag',      _filter.tag);
        if (_filter.search)   params.set('search',   _filter.search);
        const data = await _apiFetch('/api/threat-intel?' + params);

        // Update source strip with live status while refreshing
        _sources = data.sources || {};
        renderSourceStrip();
        updateLastRefresh(data.refreshing);

        const done = !data.refreshing && (data.lastRefresh !== prevRefresh || attempts > 5);
        if (done || attempts >= 40) {
          clearInterval(_pollTimer);
          _pollTimer = null;
          _applyData(data);
          btn.disabled = false;
          btn.textContent = '↺ Refresh Now';
        }
      } catch(e) {
        attempts += 2; // count errors as double towards giving up
      }
    }, 3000);
  }

  function renderSourceStrip() {
    const strip = document.getElementById('tiSourceStrip');
    if (!strip) return;
    const chips = Object.entries(_sources).map(([id, s]) => {
      const cls = s.status === 'ok' ? 'ok' : s.status === 'error' ? 'error' : 'pending';
      const tip = s.error ? ` title="${html(s.error)}"` : '';
      return `<div class="ti-src-chip ${cls}"${tip}>
        <span class="src-dot"></span>
        <span>${html(s.name)}</span>
        ${s.count ? `<span class="src-count">${s.count}</span>` : ''}
      </div>`;
    }).join('');
    strip.innerHTML = chips || '<span style="color:var(--fg-dim);font-size:12px">No sources loaded yet</span>';
  }

  function populateSourceFilter() {
    const sel = document.getElementById('tiSrcFilter');
    if (!sel) return;
    const current = sel.value;
    const options = ['<option value="">All Sources</option>'];
    Object.entries(_sources).forEach(([id, s]) => {
      options.push(`<option value="${html(id)}">${html(s.name)}</option>`);
    });
    sel.innerHTML = options.join('');
    sel.value = current;
  }

  function updateLastRefresh(isRefreshing) {
    const el   = document.getElementById('tiLastRefresh');
    const dot  = document.getElementById('tiStatusDot');
    if (!el) return;
    if (isRefreshing) {
      el.textContent = 'Refreshing feeds…';
      if (dot) { dot.className = 'ti-status-dot refreshing'; }
    } else {
      el.textContent = _lastRefresh ? 'Updated ' + ago(new Date(_lastRefresh).toISOString()) : 'Not yet fetched';
      if (dot) { dot.className = 'ti-status-dot'; }
    }
  }

  function tickCountdown() {
    const el = document.getElementById('tiCountdown');
    if (!el || !_nextRefresh) return;
    const ms = _nextRefresh - Date.now();
    if (ms <= 0) {
      el.textContent = '— refreshing soon';
      return;
    }
    const m = Math.floor(ms / 60000);
    const s = Math.floor((ms % 60000) / 1000);
    el.textContent = '· next ' + m + 'm ' + (s < 10 ? '0' : '') + s + 's';
  }

  function renderCards() {
    const feed = document.getElementById('tiFeed');
    if (!feed) return;

    // Apply client-side filters on top of API result
    let items = _items;
    if (_filter.search) {
      const needle = _filter.search.toLowerCase();
      items = items.filter(i =>
        (i.title||'').toLowerCase().includes(needle) ||
        (i.description||'').toLowerCase().includes(needle) ||
        (i.cves||[]).some(c => c.toLowerCase().includes(needle))
      );
    }
    if (_filter.severity) items = items.filter(i => i.severity === _filter.severity);
    if (_filter.source)   items = items.filter(i => i.source_id === _filter.source);
    if (_filter.tag)      items = items.filter(i => (i.tags||[]).some(t => t.toLowerCase() === _filter.tag.toLowerCase()));

    const countEl = document.getElementById('tiCount');
    if (countEl) countEl.textContent = items.length ? `${items.length.toLocaleString()} items` : '';

    if (!items.length) {
      feed.innerHTML = `<div class="ti-empty">
        ${_total === 0 && !_lastRefresh
          ? '<div class="ti-spinner" style="margin:0 auto 16px"></div><br>Fetching intelligence feeds — first load may take 30–60 seconds…'
          : 'No items match the current filters.'}
      </div>`;
      return;
    }

    // Build a set of matched item ids for fast lookup
    const matchedSet = {};
    _ctiAlerts.forEach(a => { matchedSet[a.id] = a._matched; });

    feed.innerHTML = items.map(item => cardHTML(item, matchedSet[item.id])).join('');
    feed.querySelectorAll('.ti-card').forEach((card, i) => {
      card.addEventListener('click', () => showDetail(items[i]));
    });
  }

  function cardHTML(item, matched) {
    const sev   = item.severity || 'info';
    const color = SEV_COLOR[sev] || '#aaa';
    const bg    = SEV_BG[sev]   || 'rgba(255,255,255,0.05)';
    const tags  = (item.tags || []).slice(0, 5).map(t => {
      const icon = TAG_ICONS[t] || '';
      const cls  = t === 'CVE' ? 'cve' : t === 'KEV' ? 'kev' : t === 'Exploit' ? 'exploit' : '';
      return `<span class="ti-tag ${cls}">${icon ? icon+' ' : ''}${html(t)}</span>`;
    }).join('');
    const cves  = (item.cves || []).slice(0, 4).map(c => `<span class="ti-cve">${html(c)}</span>`).join('');
    const matchedBadges = matched && matched.length
      ? matched.map(t => `<span class="ti-alert-matched">⚠ ${html(t)}</span>`).join('') : '';

    return `<div class="ti-card${matched && matched.length ? ' ti-card-matched' : ''}">
  <div class="ti-card-top">
    <span class="ti-card-sev" style="color:${color};background:${bg}">${sev}</span>
    <span class="ti-card-source">${html(item.source)}</span>
  </div>
  <div class="ti-card-title">${html(item.title)}</div>
  ${item.description ? `<div class="ti-card-desc">${html(item.description)}</div>` : ''}
  ${cves ? `<div class="ti-cve-list">${cves}</div>` : ''}
  <div class="ti-card-bottom">
    <div class="ti-card-tags">${matchedBadges}${tags}</div>
    <span class="ti-card-time">${ago(item.published)}</span>
  </div>
</div>`;
  }

  function showDetail(item) {
    const existing = document.querySelector('.ti-detail-overlay');
    if (existing) existing.remove();

    const sev   = item.severity || 'info';
    const color = SEV_COLOR[sev] || '#aaa';
    const bg    = SEV_BG[sev]   || 'rgba(255,255,255,0.05)';
    const tags  = (item.tags || []).map(t => {
      const cls = t === 'CVE' ? 'cve' : t === 'KEV' ? 'kev' : t === 'Exploit' ? 'exploit' : '';
      return `<span class="ti-tag ${cls}">${TAG_ICONS[t]||''} ${html(t)}</span>`;
    }).join('');
    const cves  = (item.cves || []).map(c =>
      `<a class="ti-cve" href="https://nvd.nist.gov/vuln/detail/${c}" target="_blank" rel="noopener">${html(c)}</a>`
    ).join(' ');

    const row = (label, val) => `<div class="ti-detail-row">
      <div class="ti-detail-label">${label}</div>
      <div class="ti-detail-val">${val}</div>
    </div>`;

    const pubDate = item.published ? new Date(item.published).toLocaleString() : '—';

    const overlay = document.createElement('div');
    overlay.className = 'ti-detail-overlay';
    overlay.innerHTML = `<div class="ti-detail-panel">
  <div class="ti-detail-header">
    <h3>Intelligence Item</h3>
    <button class="ti-detail-close" id="tiDetailClose">✕</button>
  </div>
  <div class="ti-detail-body">
    ${row('Severity', `<span class="ti-card-sev" style="color:${color};background:${bg}">${sev}</span>`)}
    ${row('Source', html(item.source))}
    ${row('Title', html(item.title))}
    ${row('Description', html(item.description || '—'))}
    ${row('CVEs', cves || '—')}
    ${row('Tags', tags || '—')}
    ${row('Published', pubDate)}
    ${row('Link', item.link ? `<a class="ti-detail-link" href="${html(item.link)}" target="_blank" rel="noopener">${html(item.link)}</a>` : '—')}
  </div>
</div>`;

    document.body.appendChild(overlay);
    overlay.addEventListener('click', e => { if (e.target === overlay) overlay.remove(); });
    overlay.querySelector('#tiDetailClose').addEventListener('click', () => overlay.remove());
  }

  return {
    render,
    mount,
    unmount,
    _retry: fetchData,
    onLive() {},
  };
})();
