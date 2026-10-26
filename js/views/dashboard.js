/* FortiSIEM Pro — Dashboard View */
const DashboardView = {
  _stats:        null,
  _alerts:       [],
  _interval:     null,
  _streamPaused: false,
  _streamSeeded: false,

  // ── Render ──────────────────────────────────────────────────────────────────
  render() {
    return `
    <div class="view" style="padding:0;display:flex;flex-direction:column;height:100%;overflow:hidden">

      <!-- Title bar -->
      <div style="display:flex;align-items:center;justify-content:space-between;padding:10px 20px;
                  border-bottom:1px solid var(--border);background:var(--bg-surface);flex-shrink:0">
        <div>
          <div class="view-title" style="margin:0">Summary</div>
          <div class="view-subtitle" style="margin:0" id="db-range-label">${TimeRange.label()}</div>
        </div>
        <div style="display:flex;align-items:center;gap:8px" id="db-collector-strip"></div>
      </div>

      <!-- Scrollable content -->
      <div style="flex:1;overflow-y:auto;padding:16px 20px">

        <!-- KPI row -->
        <div class="kpi-row" id="kpi-row">
          ${this._kpiTile('kpi-eps',      '—', 'Events / Second',    'var(--accent)',   '⚡')}
          ${this._kpiTile('kpi-total',    '—', 'Total Events',        'var(--low)',      '📋')}
          ${this._kpiTile('kpi-critical', '—', 'Critical / High',    'var(--critical)', '🔴')}
          ${this._kpiTile('kpi-agents',   '—', 'Online Collectors',  'var(--medium)',   '📡')}
          ${this._kpiTile('kpi-incidents','—', 'Open Incidents',     'var(--high)',     '⚠️')}
        </div>

        <!-- Event volume chart -->
        <div class="card" style="margin-bottom:14px">
          <div class="card-header">
            <span class="card-title" id="db-chart-title">Event Volume — Last 24h</span>
            <span id="db-last-update" style="font-size:11px;color:var(--muted)"></span>
          </div>
          <canvas id="db-chart" style="width:100%;height:150px"></canvas>
        </div>

        <!-- Middle grid: severity + top types + MITRE tactics -->
        <div class="db-grid" style="margin-bottom:14px;align-items:start">
          <!-- Severity distribution -->
          <div class="card" style="overflow:hidden">
            <div class="card-header"><span class="card-title">Severity Distribution</span></div>
            <div id="db-sev-bars" style="padding:10px 16px 14px"></div>
          </div>
          <!-- Top event types -->
          <div class="card" style="overflow:hidden">
            <div class="card-header"><span class="card-title">Top Event Categories</span></div>
            <div id="db-top-types" style="padding:10px 16px 14px"></div>
          </div>
          <!-- MITRE ATT&CK Tactics -->
          <div class="card" style="overflow:hidden">
            <div class="card-header"><span class="card-title">MITRE ATT&amp;CK Coverage</span></div>
            <div id="db-mitre-tactics" style="padding:10px 16px 14px"></div>
          </div>
        </div>

        <!-- Bottom grid -->
        <div class="db-grid">
          <!-- Live event stream -->
          <div class="card" style="grid-column:1/3">
            <div class="card-header">
              <span class="card-title">
                <span class="pulse-dot-sm"></span>Real-Time Event Stream
              </span>
              <label style="font-size:11px;color:var(--muted);display:flex;align-items:center;gap:4px;cursor:pointer">
                <input type="checkbox" id="db-stream-pause" onchange="DashboardView.toggleStreamPause(this.checked)"> Pause
              </label>
            </div>
            <div id="db-stream" style="
              font-family:'JetBrains Mono',monospace;font-size:11px;
              height:180px;overflow-y:auto;padding:8px 12px;
              display:flex;flex-direction:column-reverse;
              background:var(--bg-base);border-top:1px solid var(--border)"></div>
          </div>

          <!-- Recent triggered rules / alerts -->
          <div class="card">
            <div class="card-header">
              <span class="card-title">Triggered Rules</span>
              <button class="btn btn-sm btn-ghost" onclick="App.nav('alerts')">View All →</button>
            </div>
            <div id="db-alerts" style="overflow-y:auto;max-height:220px"></div>
          </div>
        </div>

        <!-- No-server banner -->
        <div id="db-no-server" style="display:none;
          position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);
          background:var(--bg-elevated);border:1px solid var(--border);border-radius:12px;
          padding:32px 40px;text-align:center;max-width:400px;z-index:50">
          <div style="font-size:36px;margin-bottom:12px">📡</div>
          <h3 style="margin:0 0 8px">No Server Connected</h3>
          <p style="color:var(--muted);font-size:13px;margin:0 0 16px">Start the collector server then connect.</p>
          <button class="btn btn-primary" onclick="App._showSetupBanner()">Connect Server</button>
        </div>

      </div><!-- end scroll -->
    </div>

    <style>
      .kpi-row { display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:14px }
      .kpi-tile { background:var(--bg-card);border:1px solid var(--border);border-radius:8px;
                  padding:14px 16px;display:flex;align-items:center;gap:12px }
      .kpi-icon { font-size:22px;width:36px;text-align:center }
      .kpi-val  { font-size:24px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1 }
      .kpi-lbl  { font-size:11px;color:var(--fg-muted);margin-top:2px }
      .db-grid  { display:grid;grid-template-columns:1fr 1fr 1fr;gap:14px }
      .sev-bar-row { display:flex;align-items:center;gap:8px;margin-bottom:8px;font-size:12px }
      .sev-bar-track { flex:1;height:6px;background:var(--border);border-radius:3px;overflow:hidden }
      .sev-bar-fill  { height:100%;border-radius:3px;transition:width .4s }
      .hbar-row { display:flex;align-items:center;gap:6px;margin-bottom:6px;font-size:11px }
      .hbar-name { width:120px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--fg-muted) }
      .hbar-track { flex:1;height:5px;background:var(--border);border-radius:2px;overflow:hidden }
      .hbar-fill  { height:100%;background:var(--accent);border-radius:2px;transition:width .4s }
      .hbar-cnt  { width:40px;text-align:right;color:var(--fg-muted);font-variant-numeric:tabular-nums }
      .pulse-dot-sm { display:inline-block;width:7px;height:7px;border-radius:50%;
        background:var(--low);animation:pulse 1.4s infinite;margin-right:6px;vertical-align:middle }
      .alert-row { padding:10px 14px;border-bottom:1px solid var(--border);font-size:12px;
                   display:flex;gap:8px;align-items:flex-start }
      .alert-row:last-child { border-bottom:none }
      @media(max-width:1100px){.kpi-row{grid-template-columns:repeat(3,1fr)}}
      @media(max-width:900px){
        .db-grid{grid-template-columns:1fr!important}
        .kpi-row{grid-template-columns:repeat(2,1fr)}
      }
    </style>`;
  },

  _kpiTile(id, val, label, color, icon) {
    return `<div class="kpi-tile">
      <div class="kpi-icon">${icon}</div>
      <div><div class="kpi-val" id="${id}" style="color:${color}">${val}</div>
      <div class="kpi-lbl">${label}</div></div>
    </div>`;
  },

  // ── Mount / unmount ─────────────────────────────────────────────────────────
  mount() {
    this._loadData();
    this._interval = setInterval(() => this._loadData(), 15000);
  },

  unmount() {
    clearInterval(this._interval);
    this._interval = null;
    this._streamSeeded = false;
  },

  // ── WebSocket live events ───────────────────────────────────────────────────
  onLive(eventName, data) {
    switch (eventName) {
      case 'ws_init':
        if (data?.stats)  this._applyStats(data.stats);
        if (data?.recent) this._seedStream(data.recent);
        if (data?.alerts) {
          this._renderAlerts(data.alerts.slice(0,10));
          this._renderMitreTactics(data.alerts);
        }
        break;
      case 'ws_stats':
        // Only update KPIs in real-time; don't overwrite ranged chart
        this._updateLiveKPIs(data);
        break;
      case 'ws_event':
        this._appendStream(data);
        break;
      case 'ws_alert':
        this._prependAlert(data);
        break;
    }
  },

  // ── Data loading ────────────────────────────────────────────────────────────
  async _loadData() {
    if (!SIEM_DATA.serverUrl) {
      document.getElementById('db-no-server')?.style.setProperty('display','block');
      return;
    }
    document.getElementById('db-no-server')?.style.setProperty('display','none');

    const { from, to } = TimeRange.rangeISO();

    try {
      const [stats, alertsResp, recentEvts] = await Promise.all([
        SIEM_DATA.fetchStats({ from, to }),
        SIEM_DATA.fetchAlerts({ limit:10, acknowledged:false }),
        SIEM_DATA.fetchEvents({ limit:50 }),
      ]);

      this._applyStats(stats);
      this._renderAlerts(alertsResp.alerts || []);
      this._renderMitreTactics(alertsResp.alerts || []);
      if (recentEvts.events?.length && !this._streamSeeded) {
        this._seedStream(recentEvts.events);
        this._streamSeeded = true;
      }

      const lbl = document.getElementById('db-range-label');
      if (lbl) lbl.textContent = TimeRange.label();
      const ct = document.getElementById('db-chart-title');
      if (ct) ct.textContent = `Event Volume — ${TimeRange.label()}`;
      const now = new Date().toLocaleTimeString();
      const el  = document.getElementById('db-last-update');
      if (el) el.textContent = `Updated ${now}`;

    } catch (e) {
      if (e.message !== 'no_server') console.error('[Dashboard]', e);
    }
  },

  // ── Apply stats to UI ───────────────────────────────────────────────────────
  _applyStats(stats) {
    if (!stats) return;
    this._stats = stats;
    this._set('kpi-eps',      (stats.eps || 0).toFixed(1));
    this._set('kpi-total',    (stats.total || 0).toLocaleString());
    this._set('kpi-critical', ((stats.bySeverity?.critical||0) + (stats.bySeverity?.high||0)).toLocaleString());
    this._set('kpi-agents',   `${stats.onlineAgents||0}/${stats.agentCount||0}`);
    this._set('kpi-incidents', (stats.openIncidents || stats.incidents || 0).toLocaleString());
    this._drawChart(stats.hourly || []);
    this._renderSevBars(stats.bySeverity || {});
    this._renderHBars('db-top-types', stats.topEventTypes || [], 'var(--accent)');
    this._renderCollectorStrip(stats);
  },

  _updateLiveKPIs(stats) {
    if (!stats) return;
    this._set('kpi-eps', (stats.eps || 0).toFixed(1));
    // Update total + critical from live stats broadcast (covers the current time range)
    if (stats.total    != null) this._set('kpi-total',    stats.total.toLocaleString());
    if (stats.bySeverity) {
      const crit = (stats.bySeverity.critical||0) + (stats.bySeverity.high||0);
      this._set('kpi-critical', crit.toLocaleString());
    }
    if (stats.onlineAgents != null) this._set('kpi-agents', `${stats.onlineAgents}/${stats.agentCount||0}`);
  },

  _set(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; },

  // ── Event volume chart ──────────────────────────────────────────────────────
  _drawChart(hourly) {
    const canvas = document.getElementById('db-chart');
    if (!canvas) return;
    const dpr = window.devicePixelRatio || 1;
    const W   = canvas.parentElement?.clientWidth || 600;
    const H   = 150;
    canvas.width  = W * dpr;
    canvas.height = H * dpr;
    canvas.style.width  = W + 'px';
    canvas.style.height = H + 'px';
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);
    ctx.clearRect(0, 0, W, H);

    if (!hourly.length) {
      ctx.fillStyle = '#4a5568';
      ctx.font = '12px Inter,sans-serif';
      ctx.textAlign = 'center';
      ctx.fillText('Waiting for data…', W/2, H/2);
      return;
    }

    const pad    = { t:10, r:12, b:30, l:46 };
    const cW     = W - pad.l - pad.r;
    const cH     = H - pad.t - pad.b;
    const counts = hourly.map(h => h.count || 0);
    const maxV   = Math.max(...counts, 1);
    const barW   = cW / hourly.length;

    // Grid lines
    ctx.strokeStyle = 'rgba(0,200,255,0.07)';
    ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = pad.t + (cH / 4) * i;
      ctx.beginPath(); ctx.moveTo(pad.l, y); ctx.lineTo(pad.l + cW, y); ctx.stroke();
    }

    // Gradient fill
    const grad = ctx.createLinearGradient(0, pad.t, 0, pad.t + cH);
    grad.addColorStop(0, 'rgba(0,200,255,0.28)');
    grad.addColorStop(1, 'rgba(0,200,255,0.02)');

    // Area fill
    ctx.beginPath();
    hourly.forEach((h, i) => {
      const x = pad.l + i * barW + barW / 2;
      const y = pad.t + cH - (h.count / maxV) * cH;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.lineTo(pad.l + (hourly.length - 1) * barW + barW / 2, pad.t + cH);
    ctx.lineTo(pad.l + barW / 2, pad.t + cH);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();

    // Line
    ctx.beginPath();
    hourly.forEach((h, i) => {
      const x = pad.l + i * barW + barW / 2;
      const y = pad.t + cH - (h.count / maxV) * cH;
      i === 0 ? ctx.moveTo(x, y) : ctx.lineTo(x, y);
    });
    ctx.strokeStyle = '#00c8ff';
    ctx.lineWidth   = 2;
    ctx.stroke();

    // Dots on data points with count > 0
    ctx.fillStyle = '#33d4ff';
    hourly.forEach((h, i) => {
      if (!h.count) return;
      const x = pad.l + i * barW + barW / 2;
      const y = pad.t + cH - (h.count / maxV) * cH;
      ctx.beginPath(); ctx.arc(x, y, 3, 0, Math.PI * 2); ctx.fill();
    });

    // Y-axis labels
    ctx.fillStyle = '#4a5568';
    ctx.font = '10px Inter,sans-serif';
    ctx.textAlign = 'right';
    for (let i = 0; i <= 4; i++) {
      const v = Math.round(maxV - (maxV / 4) * i);
      ctx.fillText(v >= 1000 ? (v/1000).toFixed(1)+'K' : v, pad.l - 4, pad.t + (cH/4)*i + 3);
    }

    // X-axis labels — adapt label density to bucket count
    ctx.textAlign = 'center';
    const bucketMs = hourly[0]?.bucketMs;
    const step = hourly.length <= 24 ? 1
               : hourly.length <= 48 ? 2
               : hourly.length <= 72 ? 3
               : Math.ceil(hourly.length / 10);

    hourly.forEach((h, i) => {
      if (i % step !== 0) return;
      const x   = pad.l + i * barW + barW / 2;
      const d   = new Date(h.hour);
      const lbl = bucketMs < 3_600_000
        ? d.toLocaleTimeString([], { hour:'2-digit', minute:'2-digit' })
        : bucketMs < 86_400_000
          ? d.toLocaleTimeString([], { hour:'2-digit', minute:'2-digit' })
          : d.toLocaleDateString([], { month:'short', day:'numeric' });
      ctx.fillText(lbl, x, H - 6);
    });
  },

  // ── Severity bars — fixed rows, update numbers+widths in place ─────────────
  _renderSevBars(bySev) {
    const el = document.getElementById('db-sev-bars');
    if (!el) return;
    const ROWS = [
      { name:'Critical', key:'critical', color:'var(--critical)' },
      { name:'High',     key:'high',     color:'var(--high)'     },
      { name:'Medium',   key:'medium',   color:'var(--medium)'   },
      { name:'Low',      key:'low',      color:'var(--low)'      },
      { name:'Info',     key:'info',     color:'var(--fg-muted)' },
    ];
    const max = Math.max(...ROWS.map(s => bySev[s.key] || 0), 1);

    // First render: build static skeleton rows once
    if (!el.dataset.seeded) {
      el.dataset.seeded = '1';
      el.innerHTML = ROWS.map(s => `
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:10px">
          <span style="width:58px;flex-shrink:0;color:${s.color};font-size:11px;font-weight:600">${s.name}</span>
          <div style="flex:1;height:6px;background:var(--bg-elevated,#1c2330);border-radius:3px;overflow:hidden;min-width:0">
            <div id="db-sbar-fill-${s.key}" style="height:100%;border-radius:3px;background:${s.color};
              width:0%;transition:width .4s cubic-bezier(.4,0,.2,1);max-width:100%"></div>
          </div>
          <span id="db-sbar-cnt-${s.key}" style="width:52px;flex-shrink:0;text-align:right;
            font-variant-numeric:tabular-nums;color:var(--fg-muted,#8b949e);font-size:11px">0</span>
        </div>`).join('');
    }

    // Update widths + numbers without touching DOM structure
    ROWS.forEach(s => {
      const cnt  = bySev[s.key] || 0;
      const pct  = (cnt / max * 100).toFixed(1);
      const fill = document.getElementById(`db-sbar-fill-${s.key}`);
      const num  = document.getElementById(`db-sbar-cnt-${s.key}`);
      if (fill) fill.style.width = pct + '%';
      if (num)  num.textContent  = cnt.toLocaleString();
    });
  },

  _renderHBars(id, items, color) {
    const el = document.getElementById(id);
    if (!el) return;
    if (!items.length) {
      el.innerHTML = '<div style="color:var(--fg-muted);font-size:12px;padding:8px 0">No data yet</div>';
      el.dataset.seeded = '';
      return;
    }
    const max = items[0]?.count || 1;
    const TOP = items.slice(0, 10);
    const keys = TOP.map(i => i.name);

    // Re-seed if item list changed
    const prevKeys = el.dataset.seededKeys || '';
    if (prevKeys !== keys.join('|')) {
      el.dataset.seededKeys = keys.join('|');
      el.innerHTML = TOP.map(item => `
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:9px">
          <span style="width:120px;flex-shrink:0;font-size:11px;color:var(--fg-primary);
            white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${item.name}">${item.name}</span>
          <div style="flex:1;height:6px;background:var(--bg-elevated,#1c2330);border-radius:3px;overflow:hidden;min-width:0">
            <div id="hbar-fill-${id}-${item.name.replace(/\W/g,'_')}" style="height:100%;border-radius:3px;
              background:${color};width:0%;transition:width .4s cubic-bezier(.4,0,.2,1);max-width:100%"></div>
          </div>
          <span id="hbar-cnt-${id}-${item.name.replace(/\W/g,'_')}" style="width:44px;flex-shrink:0;text-align:right;
            font-variant-numeric:tabular-nums;color:var(--fg-muted);font-size:11px">0</span>
        </div>`).join('');
    }

    // Update values in place
    TOP.forEach(item => {
      const key  = item.name.replace(/\W/g,'_');
      const pct  = (item.count / max * 100).toFixed(1);
      const fill = document.getElementById(`hbar-fill-${id}-${key}`);
      const num  = document.getElementById(`hbar-cnt-${id}-${key}`);
      if (fill) fill.style.width = pct + '%';
      if (num)  num.textContent  = item.count.toLocaleString();
    });
  },

  // ── MITRE ATT&CK Tactics ───────────────────────────────────────────────────
  _renderMitreTactics(alerts) {
    const el = document.getElementById('db-mitre-tactics');
    if (!el) return;
    const COLORS = {
      'Initial Access':       '#ee3124',
      'Execution':            '#fb923c',
      'Persistence':          '#fbbf24',
      'Privilege Escalation': '#f87171',
      'Defense Evasion':      '#a78bfa',
      'Credential Access':    '#f472b6',
      'Discovery':            '#60a5fa',
      'Lateral Movement':     '#34d399',
      'Collection':           '#2dd4bf',
      'Command and Control':  '#00c8ff',
      'Exfiltration':         '#38bdf8',
      'Impact':               '#ef4444',
    };
    const tacticCount = {};
    (alerts || []).forEach(a => {
      const t = a.mitre_tactic || a.tactic || '';
      if (t) tacticCount[t] = (tacticCount[t] || 0) + 1;
    });
    const entries = Object.entries(tacticCount).sort((a,b) => b[1]-a[1]).slice(0, 8);

    if (!entries.length) {
      el.innerHTML = '<div style="color:var(--fg-muted);font-size:12px;padding:8px 0">No MITRE events detected ✅</div>';
      el.dataset.seededKeys = '';
      return;
    }

    const keys = entries.map(([t]) => t);
    const max  = entries[0][1] || 1;

    // Re-seed when tactic list changes
    if (el.dataset.seededKeys !== keys.join('|')) {
      el.dataset.seededKeys = keys.join('|');
      el.innerHTML = entries.map(([tactic]) => {
        const col = COLORS[tactic] || '#8899b8';
        return `
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:9px">
          <span style="width:124px;flex-shrink:0;font-size:11px;font-weight:600;color:${col};
            white-space:nowrap;overflow:hidden;text-overflow:ellipsis" title="${tactic}">${tactic}</span>
          <div style="flex:1;height:6px;background:var(--bg-elevated,#1c2330);border-radius:3px;overflow:hidden;min-width:0">
            <div id="mitre-fill-${tactic.replace(/\W/g,'_')}" style="height:100%;border-radius:3px;
              background:${col};width:0%;transition:width .4s cubic-bezier(.4,0,.2,1);max-width:100%"></div>
          </div>
          <span id="mitre-cnt-${tactic.replace(/\W/g,'_')}" style="width:36px;flex-shrink:0;text-align:right;
            font-variant-numeric:tabular-nums;color:var(--fg-muted);font-size:11px">0</span>
        </div>`;
      }).join('');
    }

    // Update in place
    entries.forEach(([tactic, count]) => {
      const key  = tactic.replace(/\W/g,'_');
      const pct  = (count / max * 100).toFixed(1);
      const fill = document.getElementById(`mitre-fill-${key}`);
      const num  = document.getElementById(`mitre-cnt-${key}`);
      if (fill) fill.style.width = pct + '%';
      if (num)  num.textContent  = count;
    });
  },

  // ── Collector health strip ──────────────────────────────────────────────────
  _renderCollectorStrip(stats) {
    const el = document.getElementById('db-collector-strip');
    if (!el) return;
    const online  = stats?.onlineAgents  || 0;
    const total   = stats?.agentCount    || 0;
    const offline = Math.max(0, total - online);
    el.innerHTML = `
      <span style="font-size:11px;color:var(--fg-muted)">Collectors:</span>
      <span style="display:flex;align-items:center;gap:4px;font-size:11px">
        <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--low)"></span>
        <span style="color:var(--low);font-weight:600">${online} online</span>
      </span>
      ${offline ? `<span style="display:flex;align-items:center;gap:4px;font-size:11px">
        <span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:var(--critical)"></span>
        <span style="color:var(--critical);font-weight:600">${offline} offline</span>
      </span>` : ''}
    `;
  },

  // ── Alerts panel ────────────────────────────────────────────────────────────
  _renderAlerts(alerts) {
    const el = document.getElementById('db-alerts');
    if (!el) return;
    if (!alerts.length) {
      el.innerHTML = '<div style="padding:20px;text-align:center;color:var(--fg-muted);font-size:12px">No unacknowledged alerts ✅</div>';
      return;
    }
    this._alerts = alerts;
    el.innerHTML = alerts.map(a => this._alertRow(a)).join('');
  },

  _prependAlert(alert) {
    const el = document.getElementById('db-alerts');
    if (!el) return;
    const div = document.createElement('div');
    div.innerHTML = this._alertRow(alert);
    el.insertBefore(div.firstChild, el.firstChild);
    while (el.children.length > 10) el.removeChild(el.lastChild);
  },

  _alertRow(a) {
    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)' };
    const col = sevColor[a.severity] || 'var(--fg-muted)';
    const ts  = a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : '';
    return `<div class="alert-row" style="border-left:3px solid ${col};cursor:pointer"
              onclick="App.nav('alerts')">
      <div style="flex:1;min-width:0">
        <div style="font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${a.rule_name||'Alert'}</div>
        <div style="color:var(--fg-muted);font-size:11px;margin-top:1px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${a.description||''}</div>
        <div style="color:var(--fg-muted);font-size:10px;margin-top:2px">${ts}${a.host?' — '+a.host:''}</div>
      </div>
      <span style="font-size:10px;color:${col};font-weight:700;flex-shrink:0">${(a.severity||'').toUpperCase()}</span>
    </div>`;
  },

  // ── Live event stream ────────────────────────────────────────────────────────
  toggleStreamPause(v) { this._streamPaused = v; },

  _seedStream(events) {
    const feed = document.getElementById('db-stream');
    if (!feed || !events.length) return;
    [...events].reverse().forEach(ev => this._appendStreamRow(feed, ev));
  },

  _appendStream(event) {
    if (this._streamPaused) return;
    const feed = document.getElementById('db-stream');
    if (!feed) return;
    this._appendStreamRow(feed, event);
    while (feed.children.length > 200) feed.removeChild(feed.lastChild);
  },

  _appendStreamRow(feed, ev) {
    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', info:'var(--fg-muted)' };
    const col = sevColor[ev.severity] || 'var(--fg-muted)';
    const ts  = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : '';
    const row = document.createElement('div');
    row.style.cssText = 'border-bottom:1px solid rgba(35,43,58,0.7);padding:3px 0;line-height:1.6';
    row.innerHTML =
      `<span style="color:var(--fg-muted)">${ts}</span> ` +
      `<span style="color:${col};display:inline-block;width:70px">[${(ev.severity||'info').toUpperCase()}]</span>` +
      `<span style="color:var(--accent)">${ev.host||ev.process||'system'}</span> ` +
      `<span style="color:var(--fg-secondary)">${ev.event_type||'Event'}</span> — ` +
      `<span style="color:var(--fg-primary)">${(ev.message||'').slice(0,130)}</span>`;
    feed.insertBefore(row, feed.firstChild);
  },
};
