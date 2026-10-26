/* FortiSIEM Pro — Alerts View (real data) */

// Escape HTML for safe rendering inside <pre>
function _escHtml(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// Syntax-highlight a JSON string with span colours
function _syntaxJson(json) {
  return _escHtml(json).replace(
    /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+\-]?\d+)?)/g,
    m => {
      let cls = 'color:#ce9178'; // string
      if (/^"/.test(m)) {
        if (/:$/.test(m)) cls = 'color:#9cdcfe'; // key
      } else if (/true|false/.test(m)) cls = 'color:#569cd6';
      else if (/null/.test(m))         cls = 'color:#808080';
      else                              cls = 'color:#b5cea8'; // number
      return `<span style="${cls}">${m}</span>`;
    });
}

const AlertsView = {
  _alerts:   [],
  _stats:    { critical:0, high:0, medium:0, acked:0 },
  _filter:   'all',
  _hostFilter: '',
  _interval: null,

  render() {
    return `
    <div class="view" style="padding:0">
      <div style="padding:12px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;align-items:center;gap:12px">
        <div>
          <div class="view-title">Security Alerts</div>
          <div class="view-subtitle">Real-time correlation alerts from your infrastructure</div>
        </div>
        <div class="view-actions" style="margin-left:auto">
          <button class="btn btn-secondary btn-sm" onclick="AlertsView.acknowledgeAll()">Acknowledge All</button>
          <button class="btn btn-primary btn-sm" onclick="AlertsView.configure()">⚙ Rules</button>
        </div>
      </div>

      <!-- Stats row -->
      <div style="display:grid;grid-template-columns:repeat(4,1fr);border-bottom:1px solid var(--border)">
        <div class="alrt-stat" id="as-critical" onclick="AlertsView.setFilter('critical')" style="border-right:1px solid var(--border)">
          <div class="alrt-stat-val" style="color:var(--critical)" id="asc-crit">—</div>
          <div class="alrt-stat-lbl">Critical</div>
        </div>
        <div class="alrt-stat" id="as-high" onclick="AlertsView.setFilter('high')" style="border-right:1px solid var(--border)">
          <div class="alrt-stat-val" style="color:var(--high)" id="asc-high">—</div>
          <div class="alrt-stat-lbl">High</div>
        </div>
        <div class="alrt-stat" id="as-medium" onclick="AlertsView.setFilter('medium')" style="border-right:1px solid var(--border)">
          <div class="alrt-stat-val" style="color:var(--medium)" id="asc-med">—</div>
          <div class="alrt-stat-lbl">Medium</div>
        </div>
        <div class="alrt-stat" onclick="AlertsView.setFilter('acked')">
          <div class="alrt-stat-val" style="color:var(--muted)" id="asc-acked">—</div>
          <div class="alrt-stat-lbl">Acknowledged</div>
        </div>
      </div>

      <!-- Filter bar -->
      <div class="filter-bar">
        <button class="btn btn-sm ${this._filter==='all'?'btn-primary':'btn-ghost'}" onclick="AlertsView.setFilter('all')">All</button>
        <button class="btn btn-sm ${this._filter==='critical'?'btn-primary':'btn-ghost'}" onclick="AlertsView.setFilter('critical')">Critical</button>
        <button class="btn btn-sm ${this._filter==='high'?'btn-primary':'btn-ghost'}" onclick="AlertsView.setFilter('high')">High</button>
        <button class="btn btn-sm ${this._filter==='unacked'?'btn-primary':'btn-ghost'}" onclick="AlertsView.setFilter('unacked')">Unacknowledged</button>
        <select class="filter-input" id="alrt-host" onchange="AlertsView._setHost(this.value)" style="margin-left:auto">
          <option value="">All Hosts</option>
          ${(SIEM_DATA.knownHosts||[]).map(h=>`<option value="${h}" ${this._hostFilter===h?'selected':''}>${h}</option>`).join('')}
        </select>
      </div>

      <!-- Alert list -->
      <div id="alrt-list" style="overflow-y:auto;height:calc(100vh - 280px);padding:12px 16px">
        <div style="text-align:center;padding:40px;color:var(--muted)">Loading alerts…</div>
      </div>
    </div>
    <style>
      .alrt-stat { padding:14px 20px;text-align:center;cursor:pointer;transition:background .15s }
      .alrt-stat:hover { background:var(--bg-hover) }
      .alrt-stat-val { font-size:24px;font-weight:700;font-variant-numeric:tabular-nums }
      .alrt-stat-lbl { font-size:11px;color:var(--muted);margin-top:2px }
      .alrt-card { background:var(--bg-card);border:1px solid var(--border);border-radius:8px;
        margin-bottom:10px;padding:14px 16px }
      .alrt-card.acked { opacity:0.45 }
    </style>`;
  },

  mount() {
    if (!this._hostFilter && SIEM_DATA.hostFilter.host) this._hostFilter = SIEM_DATA.hostFilter.host;
    this._fetch();
    this._interval = setInterval(() => this._fetch(), 15000);
  },

  unmount() {
    clearInterval(this._interval);
    this._interval = null;
  },

  onLive(eventName, data) {
    if (eventName === 'ws_alert') {
      this._alerts.unshift(data);
      this._updateStats();
      this._renderList();
    }
  },

  async _fetch() {
    if (!SIEM_DATA.serverUrl) {
      document.getElementById('alrt-list').innerHTML =
        '<div style="text-align:center;padding:40px;color:var(--muted)">Connect a server first → <button class="btn btn-sm btn-ghost" onclick="App._showSetupBanner()">Configure</button></div>';
      return;
    }
    try {
      const { from, to } = TimeRange.rangeISO();
      const resp = await SIEM_DATA.fetchAlerts({ limit:100, from, to });
      this._alerts = resp.alerts || [];
      this._updateStats();
      this._renderList();
    } catch (e) {
      document.getElementById('alrt-list').innerHTML =
        `<div style="text-align:center;padding:40px;color:var(--muted)">Error loading alerts: ${e.message}</div>`;
    }
  },

  _updateStats() {
    const a = this._alerts;
    this._stats = {
      critical: a.filter(x => x.severity === 'critical').length,
      high:     a.filter(x => x.severity === 'high').length,
      medium:   a.filter(x => x.severity === 'medium').length,
      acked:    a.filter(x => x.acknowledged).length,
    };
    const s = v => document.getElementById(v);
    if (s('asc-crit'))  s('asc-crit').textContent  = this._stats.critical;
    if (s('asc-high'))  s('asc-high').textContent  = this._stats.high;
    if (s('asc-med'))   s('asc-med').textContent   = this._stats.medium;
    if (s('asc-acked')) s('asc-acked').textContent = this._stats.acked;
  },

  _setHost(h) {
    this._hostFilter = h;
    SIEM_DATA.hostFilter.host = h;
    this._renderList();
  },

  _filtered() {
    const h = this._hostFilter || SIEM_DATA.hostFilter.host;
    let all;
    switch (this._filter) {
      case 'critical': all = this._alerts.filter(a => a.severity === 'critical'); break;
      case 'high':     all = this._alerts.filter(a => a.severity === 'high');     break;
      case 'medium':   all = this._alerts.filter(a => a.severity === 'medium');   break;
      case 'unacked':  all = this._alerts.filter(a => !a.acknowledged);           break;
      case 'acked':    all = this._alerts.filter(a => a.acknowledged);            break;
      default:         all = this._alerts;
    }
    if (h) all = all.filter(a => (a.host||'').toLowerCase().includes(h.toLowerCase()));
    return all;
  },

  _renderList() {
    const el = document.getElementById('alrt-list');
    if (!el) return;
    const data = this._filtered();

    if (!data.length) {
      el.innerHTML = `<div style="text-align:center;padding:40px;color:var(--muted)">
        <div style="font-size:32px;margin-bottom:12px">✅</div>
        <div>${this._filter === 'all' ? 'No alerts yet — correlation engine is watching.' : 'No alerts match this filter.'}</div>
      </div>`;
      return;
    }

    el.innerHTML = data.map(a => this._card(a)).join('');
  },

  _card(a) {
    // Store alert in a map keyed by id so onclick avoids HTML-escaping issues
    if (!AlertsView._alertMap) AlertsView._alertMap = {};
    AlertsView._alertMap[a.id] = a;

    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)' };
    const col   = sevColor[a.severity] || 'var(--muted)';
    const ts    = a.timestamp ? new Date(a.timestamp).toLocaleString() : '—';
    const acked = !!a.acknowledged;
    const mitreTag = a.mitre ? `<span class="chip chip-accent">${a.mitre}</span>` : '';
    return `<div class="alrt-card ${acked?'acked':''}" style="border-left:4px solid ${col}">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:8px">
        <div style="flex:1;min-width:0">
          <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap">
            <span class="sev sev-${a.severity}">${a.severity}</span>
            <span style="font-weight:600;font-size:13px">${a.rule_name || 'Security Alert'}</span>
            ${mitreTag}
          </div>
          <div style="color:var(--fg-secondary);font-size:12px;margin-bottom:8px">${a.description || '—'}</div>
          <div style="display:flex;flex-wrap:wrap;gap:12px;font-size:11px;color:var(--fg-muted)">
            ${a.host      ? `<span>🖥 <code style="font-size:10px">${a.host}</code></span>`      : ''}
            ${a.source_ip ? `<span>🌐 <code style="font-size:10px">${a.source_ip}</code></span>` : ''}
            ${a.user      ? `<span>👤 <code style="font-size:10px">${a.user}</code></span>`      : ''}
            <span>🕐 ${ts}</span>
          </div>
        </div>
        <div style="display:flex;flex-direction:column;gap:6px;flex-shrink:0;align-items:stretch">
          ${!acked
            ? `<button class="btn btn-secondary btn-xs" onclick="AlertsView.ack('${a.id}')">Acknowledge</button>`
            : `<span style="font-size:11px;color:var(--fg-muted);text-align:center;padding:4px 8px">✓ Acked</span>`}
          <button class="btn btn-primary btn-xs" onclick="AlertsView.showDetail('${a.id}')">🔍 Details</button>
        </div>
      </div>
    </div>`;
  },

  async ack(id) {
    try {
      await SIEM_DATA.acknowledgeAlert(id);
      const a = this._alerts.find(x => x.id === id);
      if (a) a.acknowledged = true;
      this._updateStats();
      this._renderList();
      App.toast('Alert acknowledged');
    } catch (e) {
      App.toast('Could not acknowledge: ' + e.message, 'error');
    }
  },

  async acknowledgeAll() {
    const unacked = this._alerts.filter(a => !a.acknowledged);
    if (!unacked.length) { App.toast('No unacknowledged alerts', 'warning'); return; }
    for (const a of unacked) {
      try { await SIEM_DATA.acknowledgeAlert(a.id); a.acknowledged = true; } catch {}
    }
    this._updateStats();
    this._renderList();
    App.toast(`${unacked.length} alerts acknowledged`);
  },

  async showDetail(idOrJson) {
    let a = (AlertsView._alertMap || {})[idOrJson];
    if (!a) {
      try { a = JSON.parse(idOrJson); } catch { return; }
    }
    if (!a) return;

    // Fetch source event from server (may not exist if very old)
    let srcEvent = null;
    if (a.event_id && SIEM_DATA.serverUrl) {
      try {
        srcEvent = await fetch(`${SIEM_DATA.serverUrl}/api/events/${a.event_id}`, {
          headers: { 'X-API-Key': SIEM_DATA.apiKey }
        }).then(r => r.ok ? r.json() : null);
      } catch {}
    }

    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)' };
    const col = sevColor[a.severity] || 'var(--muted)';
    const ts  = a.timestamp ? new Date(a.timestamp).toLocaleString() : '—';

    // ── Tab: Overview ────────────────────────────────────────────────────────
    const overviewHtml = `
      <div style="display:flex;gap:10px;align-items:center;margin-bottom:16px;padding:12px 14px;
                  background:var(--bg-elevated);border-radius:8px;border-left:4px solid ${col}">
        <span class="sev sev-${a.severity}" style="font-size:13px">${a.severity.toUpperCase()}</span>
        <div>
          <div style="font-weight:700;font-size:14px">${a.rule_name}</div>
          <div style="color:var(--muted);font-size:12px;margin-top:2px">${a.description}</div>
        </div>
        ${a.mitre ? `<span class="chip chip-accent" style="margin-left:auto">${a.mitre}</span>` : ''}
      </div>
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
        ${[
          ['Alert ID',   `<code style="font-size:11px;word-break:break-all">${a.id}</code>`],
          ['Rule ID',    `<code style="font-size:11px">${a.rule_id}</code>`],
          ['Host',       a.host      ? `<code>${a.host}</code>`      : '<span style="color:var(--muted)">—</span>'],
          ['Source IP',  a.source_ip ? `<code>${a.source_ip}</code>` : '<span style="color:var(--muted)">—</span>'],
          ['User',       a.user      ? `<code>${a.user}</code>`      : '<span style="color:var(--muted)">—</span>'],
          ['MITRE',      a.mitre     ? `<span class="chip chip-accent">${a.mitre}</span>` : '<span style="color:var(--muted)">—</span>'],
          ['Triggered',  ts],
          ['Acknowledged', a.acknowledged
            ? '<span style="color:var(--low)">✅ Yes</span>'
            : '<span style="color:var(--high)">❌ No</span>'],
          ['Event ID',   a.event_id  ? `<code style="font-size:10px;word-break:break-all">${a.event_id}</code>` : '<span style="color:var(--muted)">—</span>'],
          ['Agent',      srcEvent?.agent_id ? `<code>${srcEvent.agent_id}</code>` : '<span style="color:var(--muted)">—</span>'],
          ['Log Source', srcEvent?.log_source || '<span style="color:var(--muted)">—</span>'],
          ['Process',    srcEvent?.process   ? `<code>${srcEvent.process}${srcEvent.pid?' ['+srcEvent.pid+']':''}</code>` : '<span style="color:var(--muted)">—</span>'],
        ].map(([k,v]) => `
          <div style="background:var(--bg-elevated);border-radius:6px;padding:8px 10px">
            <div style="font-size:10px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--muted);margin-bottom:4px">${k}</div>
            <div style="font-size:12px">${v}</div>
          </div>`).join('')}
      </div>`;

    // ── Tab: Raw ─────────────────────────────────────────────────────────────
    const rawHtml = srcEvent?.raw_log
      ? `<div style="margin-bottom:10px;font-size:11px;color:var(--muted)">
           Original syslog line that triggered this alert:
         </div>
         <pre style="background:#000;border:1px solid var(--border);border-radius:6px;padding:14px;
                     font-family:var(--font-mono);font-size:11px;line-height:1.7;
                     overflow-x:auto;white-space:pre-wrap;word-break:break-all;color:#f0e8e8;
                     max-height:200px;overflow-y:auto">${_escHtml(srcEvent.raw_log)}</pre>
         <div style="margin-top:12px;font-size:11px;color:var(--muted)">Parsed fields:</div>
         <div style="margin-top:8px;display:grid;grid-template-columns:1fr 1fr;gap:6px">
           ${[
             ['Timestamp', srcEvent.timestamp],
             ['Host',      srcEvent.host],
             ['Process',   `${srcEvent.process||'?'} [PID ${srcEvent.pid||'?'}]`],
             ['Event Type',srcEvent.event_type],
             ['Severity',  srcEvent.severity],
             ['Log Source',srcEvent.log_source],
             ['Message',   srcEvent.message],
           ].map(([k,v]) => `
             <div style="background:var(--bg-elevated);border-radius:6px;padding:7px 10px">
               <div style="font-size:10px;font-weight:700;text-transform:uppercase;color:var(--muted);margin-bottom:3px">${k}</div>
               <div style="font-size:11px;font-family:var(--font-mono);word-break:break-word">${_escHtml(String(v||'—'))}</div>
             </div>`).join('')}
         </div>`
      : `<div style="text-align:center;padding:40px;color:var(--muted)">
           <div style="font-size:28px;margin-bottom:10px">🔍</div>
           <div>Source event not found in memory.</div>
           <div style="font-size:11px;margin-top:6px">Event ID: <code>${a.event_id||'none'}</code></div>
         </div>`;

    // ── Tab: JSON ─────────────────────────────────────────────────────────────
    const alertJson  = JSON.stringify(a, null, 2);
    const sourceJson = srcEvent ? JSON.stringify(srcEvent, null, 2) : null;
    const jsonHtml = `
      <div style="margin-bottom:8px;display:flex;gap:6px">
        <button onclick="AlertsView._jsonTab('alert')"   id="jt-alert"  class="btn btn-primary btn-xs">Alert Object</button>
        <button onclick="AlertsView._jsonTab('source')"  id="jt-source" class="btn btn-ghost  btn-xs" ${!sourceJson?'disabled':''}>Source Event</button>
        <button onclick="AlertsView._copyJson()" class="btn btn-ghost btn-xs" style="margin-left:auto">⎘ Copy</button>
      </div>
      <pre id="alrt-json-pre" style="background:#000;border:1px solid var(--border);border-radius:6px;
           padding:14px;font-family:var(--font-mono);font-size:11px;line-height:1.6;
           overflow:auto;max-height:360px;white-space:pre;color:#f0e8e8">${_syntaxJson(alertJson)}</pre>`;

    // Store for copy/tab switching
    AlertsView._detailJsons = { alert: alertJson, source: sourceJson };
    AlertsView._detailActiveJson = 'alert';

    const tabs = ['overview','raw','json'];
    const tabLabels = { overview:'📋 Overview', raw:'📄 Raw Log', json:'{ } JSON' };

    App.showModal(``, `
      <div style="display:flex;flex-direction:column;gap:0;min-height:500px">

        <!-- Alert header banner -->
        <div style="display:flex;align-items:center;gap:10px;padding:12px 16px;
                    border-bottom:1px solid var(--border);background:var(--bg-elevated);
                    border-radius:8px 8px 0 0;margin:-16px -16px 0 -16px">
          <div style="width:4px;height:40px;background:${col};border-radius:2px;flex-shrink:0"></div>
          <div style="flex:1;min-width:0">
            <div style="font-weight:700;font-size:14px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${a.rule_name}</div>
            <div style="font-size:11px;color:var(--muted);margin-top:2px">${ts} · ${a.host||'unknown host'}</div>
          </div>
          <span class="sev sev-${a.severity}">${a.severity}</span>
          ${a.mitre ? `<span class="chip chip-accent" style="font-size:10px">${a.mitre}</span>` : ''}
        </div>

        <!-- Tab strip -->
        <div style="display:flex;border-bottom:1px solid var(--border);margin:0 -16px;padding:0 16px;background:var(--bg-surface)">
          ${tabs.map(t => `
            <button id="adtab-${t}" onclick="AlertsView._adSwitch('${t}')"
              style="padding:9px 16px;border:none;background:none;cursor:pointer;font-size:12px;font-weight:600;
                     border-bottom:2px solid ${t==='overview'?'var(--accent)':'transparent'};
                     color:${t==='overview'?'var(--fg-primary)':'var(--fg-muted)'};
                     margin-bottom:-1px;white-space:nowrap;transition:color .1s">
              ${tabLabels[t]}
            </button>`).join('')}
        </div>

        <!-- Tab content -->
        <div id="adtab-content" style="flex:1;overflow-y:auto;padding-top:14px">
          ${overviewHtml}
        </div>

        <!-- Footer -->
        <div style="display:flex;gap:8px;justify-content:flex-end;padding-top:12px;border-top:1px solid var(--border);margin-top:12px">
          <button class="btn btn-ghost btn-sm" onclick="App.closeModal()">Close</button>
          ${!a.acknowledged
            ? `<button class="btn btn-secondary btn-sm" onclick="AlertsView.ack('${a.id}');App.closeModal()">✓ Acknowledge</button>`
            : ''}
        </div>
      </div>`, { wide: true });

    // Store tab content for switching
    AlertsView._detailTabs = { overview: overviewHtml, raw: rawHtml, json: jsonHtml };
  },

  _adSwitch(tab) {
    const content = document.getElementById('adtab-content');
    if (!content) return;
    content.innerHTML = AlertsView._detailTabs[tab] || '';
    document.querySelectorAll('[id^="adtab-"]').forEach(btn => {
      if (!btn.id.startsWith('adtab-') || btn.id === 'adtab-content') return;
      const t = btn.id.replace('adtab-','');
      btn.style.borderBottomColor = t === tab ? 'var(--accent)' : 'transparent';
      btn.style.color = t === tab ? 'var(--fg-primary)' : 'var(--fg-muted)';
    });
  },

  _jsonTab(which) {
    AlertsView._detailActiveJson = which;
    const pre = document.getElementById('alrt-json-pre');
    if (pre) pre.innerHTML = _syntaxJson(AlertsView._detailJsons[which] || '{}');
    ['alert','source'].forEach(k => {
      const btn = document.getElementById(`jt-${k}`);
      if (btn) { btn.className = k === which ? 'btn btn-primary btn-xs' : 'btn btn-ghost btn-xs'; }
    });
  },

  _copyJson() {
    const text = AlertsView._detailJsons[AlertsView._detailActiveJson] || '';
    navigator.clipboard.writeText(text).then(() => App.toast('Copied to clipboard')).catch(() => {
      const pre = document.getElementById('alrt-json-pre');
      if (pre) { const sel = window.getSelection(); const r = document.createRange();
        r.selectNodeContents(pre); sel.removeAllRanges(); sel.addRange(r); }
    });
  },

  setFilter(f) {
    this._filter = f;
    // Re-render the filter buttons
    const el = document.querySelector('.filter-bar');
    if (el) {
      el.querySelectorAll('button').forEach(b => {
        const bFilter = b.textContent.toLowerCase().replace('unacknowledged','unacked');
        b.className = `btn btn-sm ${this._filter === bFilter || (this._filter === 'all' && b.textContent === 'All') ? 'btn-primary' : 'btn-ghost'}`;
      });
    }
    this._renderList();
  },

  configure() {
    App.showModal('Correlation Rules', `
      <div style="display:flex;flex-direction:column;gap:12px;font-size:13px">
        <p style="color:var(--muted);margin:0">Active correlation rules running on your logs:</p>
        ${[
          { id:'brute_force', name:'SSH Brute Force', sev:'critical', desc:'5+ failed logins from same IP in 60 seconds' },
          { id:'priv_esc',    name:'Sudo Privilege Escalation', sev:'high', desc:'sudo command run as root' },
          { id:'new_account', name:'New User Account', sev:'medium', desc:'New system user created' },
          { id:'sys_critical',name:'Critical System Event', sev:'critical', desc:'syslog priority 0/1/2 (emerg/alert/crit)' },
          { id:'after_hours', name:'After-Hours Authentication', sev:'medium', desc:'Successful login between 22:00–06:00' },
        ].map(r => `
          <div style="display:flex;gap:12px;align-items:center;padding:10px;background:var(--bg-base);border-radius:6px">
            <span class="sev sev-${r.sev}">${r.sev}</span>
            <div style="flex:1"><div style="font-weight:500">${r.name}</div><div style="color:var(--muted);font-size:11px">${r.desc}</div></div>
          </div>`).join('')}
        <div style="margin-top:4px;display:flex;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Close</button>
        </div>
      </div>`);
  },
};
