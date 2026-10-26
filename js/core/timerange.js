/* FortiSIEM Pro — Global Time Range Singleton */
const TimeRange = (() => {
  const PRESETS = [
    { id:'1h',  label:'Last 1h',  ms: 3_600_000 },
    { id:'6h',  label:'Last 6h',  ms: 21_600_000 },
    { id:'24h', label:'Last 24h', ms: 86_400_000 },
    { id:'7d',  label:'Last 7d',  ms: 604_800_000 },
    { id:'30d', label:'Last 30d', ms: 2_592_000_000 },
  ];

  let _preset = '24h';
  let _from   = null;   // Date or null
  let _to     = null;   // Date or null
  let _callbacks = [];

  function rangeISO() {
    if (_preset === 'custom' && _from && _to) {
      return { from: _from.toISOString(), to: _to.toISOString() };
    }
    const p = PRESETS.find(x => x.id === _preset) || PRESETS[2];
    const now = new Date();
    return { from: new Date(now - p.ms).toISOString(), to: now.toISOString() };
  }

  function label() {
    if (_preset === 'custom' && _from && _to) {
      const fmt = d => d.toLocaleString([], { month:'short', day:'numeric', hour:'2-digit', minute:'2-digit' });
      return `${fmt(_from)} → ${fmt(_to)}`;
    }
    return PRESETS.find(x => x.id === _preset)?.label || 'Last 24h';
  }

  function setPreset(id) {
    _preset = id;
    _from = null; _to = null;
    _notify();
    _renderBar();
  }

  function setCustom(from, to) {
    _preset = 'custom';
    _from = from;
    _to   = to;
    _notify();
    _renderBar();
  }

  function onChange(fn) { _callbacks.push(fn); }

  function _notify() {
    for (const fn of _callbacks) { try { fn(); } catch {} }
  }

  // ── Picker bar HTML ─────────────────────────────────────────────────────────
  function _toLocalDT(d) {
    const pad = n => String(n).padStart(2,'0');
    return `${d.getFullYear()}-${pad(d.getMonth()+1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function renderBar() {
    const bar = document.getElementById('global-time-bar');
    if (!bar) return;
    const custom = _preset === 'custom';
    bar.innerHTML = `
      <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">
        <span style="font-size:10px;color:var(--fg-muted);font-weight:600;letter-spacing:.08em;flex-shrink:0">TIME RANGE</span>
        ${PRESETS.map(p => `
          <button id="trp-${p.id}" onclick="TimeRange.setPreset('${p.id}')"
            class="btn btn-xs ${_preset === p.id ? 'btn-primary' : 'btn-ghost'}" style="min-width:58px">
            ${p.label}
          </button>`).join('')}
        <button id="trp-custom" onclick="TimeRange._toggleCustom()"
          class="btn btn-xs ${custom ? 'btn-primary' : 'btn-ghost'}">
          &#128197; Custom
        </button>
        <span style="font-size:11px;color:var(--fg-muted);margin-left:4px" id="tr-label">${label()}</span>
        <button class="btn btn-xs btn-ghost" onclick="TimeRange._refresh()" title="Refresh" style="margin-left:auto">&#8635;</button>
      </div>
      <div id="tr-custom-row" style="display:${custom?'flex':'none'};
           align-items:center;gap:8px;flex-wrap:wrap;margin-top:6px">
        <span style="font-size:10px;color:var(--fg-muted);font-weight:600">FROM</span>
        <input type="datetime-local" id="tr-from-dt" class="filter-input" style="font-size:11px"
          value="${_from ? _toLocalDT(_from) : _toLocalDT(new Date(Date.now()-86400000))}">
        <span style="font-size:10px;color:var(--fg-muted);font-weight:600">TO</span>
        <input type="datetime-local" id="tr-to-dt" class="filter-input" style="font-size:11px"
          value="${_to ? _toLocalDT(_to) : _toLocalDT(new Date())}">
        <button class="btn btn-primary btn-xs" onclick="TimeRange._applyCustom()">Apply</button>
        <button class="btn btn-ghost btn-xs" onclick="TimeRange.setPreset('24h')">Cancel</button>
      </div>`;
  }

  function _renderBar() { renderBar(); }

  function _toggleCustom() {
    if (_preset === 'custom') { setPreset('24h'); return; }
    _preset = 'custom';
    _renderBar();
  }

  function _applyCustom() {
    const fromEl = document.getElementById('tr-from-dt');
    const toEl   = document.getElementById('tr-to-dt');
    if (!fromEl?.value || !toEl?.value) return;
    const f = new Date(fromEl.value);
    const t = new Date(toEl.value);
    if (f >= t) { if (typeof App !== 'undefined') App.toast('Start must be before end', 'error'); return; }
    setCustom(f, t);
  }

  function _refresh() { _notify(); }

  return {
    get preset() { return _preset; },
    rangeISO,
    label,
    setPreset,
    setCustom,
    onChange,
    renderBar,
    _toggleCustom,
    _applyCustom,
    _refresh,
    PRESETS,
  };
})();
