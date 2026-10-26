/* FortiSIEM Pro — Monitoring View
   Tabs: Overview | Grafana | Prometheus | Loki | Alertmanager | Setup
*/
const MonitoringView = {
  _tab: 'overview',
  _status: { grafana:null, prometheus:null, loki:null, alertmanager:null, blackbox:null },
  _stats:  { targets:0, targetsUp:0, dashboards:0, datasources:0, lokiLabels:0 },
  _fsStats: { eps:null, today:null, critical:null, high:null, discord_webhook:'', discord_min_sev:'high' },
  _serverHealth: [],   // [{instance, cpu, mem, disk, load1, uptime}]
  _promTargets:  [],   // [{target, host, environment, cloud}]  from hosts.yml
  _selectedDevice: 'all', // 'all' or instance string
  _URLS: {
    grafana:      'http://localhost:3000',
    prometheus:   'http://localhost:9090',
    loki:         'http://localhost:3100',
    alertmanager: 'http://localhost:9093',
    blackbox:     'http://localhost:9115',
  },

  // ── Active Grafana dashboard sub-selection ─────────────────────────────────
  _gfDash: 'hybrid-infra-overview',

  // ── TABS definition ────────────────────────────────────────────────────────
  _TABS: [
    { id:'overview',      icon:'⬡',  label:'Overview'      },
    { id:'grafana',       icon:'📈', label:'Grafana'       },
    { id:'prometheus',    icon:'🔥', label:'Prometheus'    },
    { id:'loki',          icon:'📋', label:'Loki'          },
    { id:'alertmanager',  icon:'🔔', label:'Alertmanager'  },
    { id:'setup',         icon:'⚙',  label:'Setup'         },
  ],

  // Grafana dashboard list (uid → display name)
  _DASHBOARDS: [
    { uid:'hybrid-infra-overview', label:'🗂 Infrastructure Overview', desc:'All hosts — uptime, CPU, memory, network, errors' },
    { uid:'ec2-metrics',           label:'📊 EC2 System Metrics',      desc:'CPU, memory, disk, I/O, network per instance' },
    { uid:'ec2-security',          label:'🔐 EC2 Security & Logs',     desc:'SSH failures, sudo, auth log stream, audit' },
    { uid:'loki-logs',             label:'📋 Loki Log Explorer',        desc:'Log volume, error rates, all log streams' },
    { uid:'prom-health',           label:'🔥 Prometheus Health',        desc:'Scrape targets, alert rules, TSDB stats' },
  ],

  render() {
    return `
    <div id="mon-root" style="display:flex;flex-direction:column;height:100%;overflow:hidden">

      <!-- Top header -->
      <div style="padding:10px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;align-items:center;gap:12px;flex-shrink:0">
        <div>
          <div class="view-title" style="margin:0">Infrastructure Monitoring</div>
          <div class="view-subtitle" style="margin:0">Grafana · Prometheus · Loki · Alertmanager</div>
        </div>
        <div style="margin-left:auto;display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <div id="mon-hdr-status" style="display:flex;gap:10px;font-size:11px;align-items:center"></div>
          <!-- Device switcher -->
          <div style="display:flex;align-items:center;gap:6px;background:var(--bg-card);border:1px solid var(--border);border-radius:6px;padding:4px 8px">
            <span style="font-size:11px;color:var(--muted);white-space:nowrap">🖥 Device:</span>
            <select id="mon-device-sel" onchange="MonitoringView._switchDevice(this.value)"
              style="font-size:11px;background:transparent;border:none;color:var(--fg);cursor:pointer;outline:none;max-width:160px">
              <option value="all">All Hosts</option>
            </select>
          </div>
          <button class="btn btn-ghost btn-sm" onclick="MonitoringView._showAddDevice()" title="Add server to monitoring">+ Add Device</button>
          <button class="btn btn-secondary btn-sm" onclick="MonitoringView._refresh()">↻ Refresh</button>
        </div>
      </div>

      <!-- Tab strip -->
      <div style="display:flex;border-bottom:2px solid var(--border);background:var(--bg-surface);flex-shrink:0;overflow-x:auto">
        ${this._TABS.map(t => `
          <button id="mon-tab-${t.id}"
            onclick="MonitoringView._switch('${t.id}')"
            style="padding:10px 18px;border:none;background:none;cursor:pointer;font-size:12px;font-weight:600;
                   border-bottom:2px solid ${this._tab===t.id?'var(--accent,#f57c00)':'transparent'};
                   color:${this._tab===t.id?'var(--fg)':'var(--muted)'};
                   margin-bottom:-2px;white-space:nowrap;transition:color .15s">
            ${t.icon} ${t.label}
          </button>`).join('')}
      </div>

      <!-- Content -->
      <div id="mon-content" style="flex:1;overflow:hidden;display:flex;flex-direction:column;min-height:0">
        ${this._renderTab()}
      </div>
    </div>

    <style>
      #mon-root iframe { width:100%;height:100%;border:none;display:block }
      .mon-svc-grid { display:grid;grid-template-columns:repeat(5,1fr);gap:12px;padding:16px 20px;flex-shrink:0 }
      .mon-svc-card { background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:14px 12px;text-align:center;cursor:pointer;transition:border-color .15s }
      .mon-svc-card:hover { border-color:var(--accent,#f57c00) }
      .mon-svc-icon { font-size:22px;margin-bottom:6px }
      .mon-svc-name { font-size:11px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;margin-bottom:4px }
      .mon-svc-port { font-size:10px;color:var(--muted);font-family:var(--font-mono) }
      .mon-svc-badge { display:inline-block;padding:2px 8px;border-radius:10px;font-size:10px;font-weight:700;margin-top:6px }
      .badge-up   { background:rgba(63,185,80,.15);color:#3fb950 }
      .badge-down { background:rgba(248,81,73,.15);color:#f85149 }
      .badge-unk  { background:rgba(139,148,158,.1);color:#8b949e }
      .mon-stat-row { display:grid;grid-template-columns:repeat(4,1fr);gap:12px;padding:0 20px 16px }
      .mon-stat { background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:12px 14px }
      .mon-stat-val { font-size:22px;font-weight:700;font-variant-numeric:tabular-nums }
      .mon-stat-lbl { font-size:11px;color:var(--muted);margin-top:2px }
      .setup-grid { display:grid;grid-template-columns:1fr 1fr;gap:14px;padding:16px 20px }
      .setup-card { background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:16px }
      .setup-card h3 { margin:0 0 8px;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--muted) }
      .code-step  { background:var(--bg-base);border:1px solid var(--border);border-radius:4px;padding:10px 12px;font-family:var(--font-mono);font-size:10.5px;line-height:1.8;margin:8px 0;overflow-x:auto;white-space:pre }
      @media(max-width:900px){ .mon-svc-grid{grid-template-columns:repeat(3,1fr)} .setup-grid{grid-template-columns:1fr} }
      @media(max-width:600px){ .mon-svc-grid{grid-template-columns:1fr 1fr} .mon-stat-row{grid-template-columns:1fr 1fr} }
    </style>`;
  },

  mount() {
    this._refresh();
    // Auto-refresh status every 30 seconds
    this._pollTimer = setInterval(() => this._refresh(), 30000);
  },
  unmount() { clearInterval(this._pollTimer); },

  // ── Tab switching ──────────────────────────────────────────────────────────
  _switch(id) {
    this._tab = id;
    // Update tab highlight
    this._TABS.forEach(t => {
      const btn = document.getElementById(`mon-tab-${t.id}`);
      if (!btn) return;
      btn.style.borderBottomColor = t.id===id ? 'var(--accent,#f57c00)' : 'transparent';
      btn.style.color             = t.id===id ? 'var(--fg)' : 'var(--muted)';
    });
    const content = document.getElementById('mon-content');
    if (content) content.innerHTML = this._renderTab();
    // Apply device filter to Grafana iframe if needed
    if (id === 'grafana') this._updateGrafanaFilter();
  },

  // ── Render the active tab ─────────────────────────────────────────────────
  _renderTab() {
    switch (this._tab) {
      case 'overview':     return this._tabOverview();
      case 'grafana':      return this._tabGrafana();
      case 'prometheus':   return this._tabIframe(this._URLS.prometheus,   'prometheus');
      case 'loki':         return this._tabIframe(
        `${this._URLS.grafana}/explore?orgId=1&left=` +
        encodeURIComponent(JSON.stringify({
          datasource:'loki',
          queries:[{refId:'A',expr:'{job=~"systemd-journal|auth|syslog|kernel|nginx|apache|audit"}'}],
          range:{from:'now-1h',to:'now'}
        })), 'grafana');
      case 'alertmanager': return this._tabIframe(this._URLS.alertmanager, 'alertmanager');
      case 'setup':        return this._tabSetup();
      default:             return '';
    }
  },

  // ── Tab: Overview (unified command center) ────────────────────────────────
  _tabOverview() {
    const s  = this._status;
    const st = this._stats;
    const fs = this._fsStats;   // FortiSIEM stats

    const svcCard = (key, icon, name, port, sub, onClick) => {
      const up = s[key];
      const col = up===null ? '#8b949e' : up ? '#3fb950' : '#f85149';
      const label = up===null ? 'Checking…' : up ? 'UP' : 'DOWN';
      return `<div class="mon-svc-card" onclick="${onClick||`window.open('${this._URLS[key]||'#'}','_blank')`}">
        <div class="mon-svc-icon">${icon}</div>
        <div class="mon-svc-name">${name}</div>
        <div class="mon-svc-port">:${port}</div>
        <div style="margin-top:6px;font-size:11px;font-weight:700;color:${col}">● ${label}</div>
        <div style="font-size:10px;color:var(--muted);margin-top:3px">${sub}</div>
      </div>`;
    };

    const kpi = (val, lbl, color='var(--fg)') =>
      `<div class="mon-stat"><div class="mon-stat-val" style="color:${color}">${val}</div><div class="mon-stat-lbl">${lbl}</div></div>`;

    const discordSet = (SIEM_DATA.serverUrl && fs.discord_webhook && !fs.discord_webhook.includes('REPLACE'));

    return `
    <div style="flex:1;display:flex;flex-direction:column;overflow-y:auto">

      <!-- Row 1: Service health strip -->
      <div style="padding:12px 20px 0;flex-shrink:0">
        <div style="font-size:10px;font-weight:700;letter-spacing:1px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">Stack Health</div>
        <div class="mon-svc-grid" style="padding:0">
          ${svcCard('grafana',     '📈','Grafana',      3000, `${st.dashboards} dashboards`)}
          ${svcCard('prometheus',  '🔥','Prometheus',   9090, `${st.targetsUp}/${st.targets} targets up`)}
          ${svcCard('loki',        '📋','Loki',         3100, `${st.lokiLabels} log streams`)}
          ${svcCard('alertmanager','🔔','Alertmanager', 9093, 'alert routing')}
          ${svcCard('blackbox',    '🌐','Blackbox',     9115, 'HTTP probes',
            `MonitoringView._switch('setup')`)}
        </div>
      </div>

      <!-- Row 2: Server Health (from Prometheus node_exporter) -->
      <div style="padding:12px 20px 0;flex-shrink:0">
        <div style="font-size:10px;font-weight:700;letter-spacing:1px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">
          Server Health
          <span style="font-weight:400;margin-left:6px;color:var(--muted);font-size:10px;text-transform:none">via Prometheus node_exporter</span>
        </div>
        ${this._renderServerHealth()}
      </div>

      <!-- Row 3: FortiSIEM + Infra KPIs side by side -->
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:0;padding:12px 20px;flex-shrink:0">

        <!-- FortiSIEM KPIs -->
        <div style="padding-right:12px;border-right:1px solid var(--border)">
          <div style="font-size:10px;font-weight:700;letter-spacing:1px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">FortiSIEM — Security Events</div>
          <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px">
            ${kpi(fs.eps??'—',      'Events/sec',     'var(--info,#58a6ff)')}
            ${kpi(fs.today??'—',    'Events today',   'var(--fg)')}
            ${kpi(fs.critical??'—', 'Critical alerts','#f85149')}
            ${kpi(fs.high??'—',     'High alerts',    '#ffa657')}
          </div>
          <div style="margin-top:8px;display:flex;gap:6px;align-items:center">
            <span style="font-size:11px;color:var(--muted)">Discord alerts:</span>
            <span style="font-size:11px;font-weight:700;color:${discordSet?'#3fb950':'#f85149'}">
              ${discordSet ? '✅ Configured' : '❌ Not set — add webhook below'}
            </span>
          </div>
        </div>

        <!-- Infra KPIs -->
        <div style="padding-left:12px">
          <div style="font-size:10px;font-weight:700;letter-spacing:1px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">Infrastructure — Metrics</div>
          <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px">
            ${kpi(`${st.targetsUp}/${st.targets}`, 'Hosts up',
                  st.targetsUp===st.targets&&st.targets>0?'#3fb950':'#ffa657')}
            ${kpi(st.dashboards,  'Dashboards',    'var(--fg)')}
            ${kpi(st.datasources, 'Datasources',   'var(--fg)')}
            ${kpi(st.lokiLabels,  'Log streams',   'var(--fg)')}
          </div>
          <div style="margin-top:8px;font-size:11px;color:var(--muted)">
            Alertmanager Discord: ${s.alertmanager
              ? '<span style="color:#3fb950;font-weight:700">✅ Running</span>'
              : '<span style="color:#f85149;font-weight:700">❌ Down</span>'}
          </div>
        </div>
      </div>

      <!-- Row 3: On-prem SSH server + Docker status -->
      <div style="padding:0 20px 12px;flex-shrink:0" id="mon-ssh-panel">
        <div style="font-size:10px;font-weight:700;letter-spacing:1px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">On-Prem Servers &amp; Containers</div>
        <div id="mon-ssh-cards" style="display:flex;flex-direction:column;gap:8px">
          <div style="color:var(--muted);font-size:12px;padding:16px;background:var(--bg-card);border:1px solid var(--border);border-radius:8px;text-align:center">
            Loading SSH sources… <a href="#" onclick="App.nav('agents');return false" style="color:var(--accent)">Add SSH Source</a>
          </div>
        </div>
      </div>

      <!-- Row 4: Discord webhook quick-config -->
      <div style="padding:0 20px 12px;flex-shrink:0">
        <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:12px 16px">
          <div style="font-size:11px;font-weight:700;letter-spacing:.5px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">🔔 Discord Notifications</div>
          <div style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap">
            <div style="flex:1;min-width:280px">
              <label style="font-size:11px;color:var(--muted);display:block;margin-bottom:4px">Webhook URL (paste from Discord → Channel Settings → Integrations → Webhooks)</label>
              <input id="mon-discord-url" class="form-control" style="font-family:var(--font-mono);font-size:11px"
                placeholder="https://discord.com/api/webhooks/..."
                value="${fs.discord_webhook||''}">
            </div>
            <div>
              <label style="font-size:11px;color:var(--muted);display:block;margin-bottom:4px">Min severity</label>
              <select id="mon-discord-sev" class="filter-input">
                <option value="critical" ${fs.discord_min_sev==='critical'?'selected':''}>Critical only</option>
                <option value="high" ${!fs.discord_min_sev||fs.discord_min_sev==='high'?'selected':''}>High + Critical</option>
              </select>
            </div>
            <button class="btn btn-primary btn-sm" onclick="MonitoringView._saveDiscord()">Save &amp; Test</button>
          </div>
          <div id="mon-discord-status" style="font-size:11px;color:var(--muted);margin-top:6px"></div>
        </div>
      </div>

      <!-- Row 4: Embedded Grafana overview (fills remaining height) -->
      <div style="flex:1;padding:0 20px 16px;min-height:300px;display:flex;flex-direction:column">
        <div style="font-size:10px;font-weight:700;letter-spacing:1px;color:var(--muted);text-transform:uppercase;margin-bottom:8px">
          Infrastructure Overview — Live
          <a href="${this._URLS.grafana}/d/hybrid-infra-overview" target="_blank"
             style="margin-left:8px;color:var(--info,#58a6ff);font-weight:400;text-decoration:none">open full ↗</a>
        </div>
        ${s.grafana===false
          ? `<div style="flex:1;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:12px;background:var(--bg-card);border:1px solid var(--border);border-radius:8px">
              <div style="font-size:36px">⚠</div>
              <div style="font-weight:600">Grafana is not running</div>
              <div style="font-size:12px;color:var(--muted)">cd ~/Desktop/Tools/monitoring &amp;&amp; docker compose up -d</div>
              <button class="btn btn-primary btn-sm" onclick="MonitoringView._switch('setup')">View Setup</button>
            </div>`
          : `<iframe src="${this._URLS.grafana}/d/hybrid-infra-overview?orgId=1&kiosk=tv&theme=dark"
               style="flex:1;border:1px solid var(--border);border-radius:8px;min-height:300px;width:100%" allow="fullscreen"></iframe>`
        }
      </div>
    </div>`;
  },

  // ── Render server health cards ────────────────────────────────────────────
  _renderServerHealth() {
    if (!this._status.prometheus) {
      return `<div style="padding:12px 16px;background:var(--bg-card);border:1px solid var(--border);border-radius:8px;color:var(--muted);font-size:12px">
        Prometheus is not running — start the monitoring stack to see server health.
      </div>`;
    }
    if (!this._serverHealth.length) {
      return `<div style="padding:12px 16px;background:var(--bg-card);border:1px solid var(--border);border-radius:8px;color:var(--muted);font-size:12px">
        No node_exporter targets found. Install <code>node_exporter</code> on monitored servers and add them to Prometheus.
      </div>`;
    }

    const bar = (pct, col) => {
      const p = pct == null ? 0 : Math.min(100, Math.max(0, pct));
      return `<div style="height:5px;background:var(--border);border-radius:3px;overflow:hidden;margin-top:3px">
        <div style="width:${p.toFixed(1)}%;height:100%;background:${col};border-radius:3px;transition:width .4s"></div>
      </div>`;
    };
    const col = pct => pct == null ? '#8b949e' : pct > 90 ? '#f85149' : pct > 75 ? '#ffa657' : '#3fb950';
    const pctLabel = pct => pct == null ? '—' : pct.toFixed(1) + '%';
    const fmtUptime = d => {
      if (d == null) return '—';
      if (d >= 1) return d.toFixed(1) + 'd';
      return (d * 24).toFixed(1) + 'h';
    };
    const shortHost = inst => inst.replace(/:\d+$/, '').replace(/^.*@/, '');

    // Filter by selected device
    const filtered = this._selectedDevice === 'all'
      ? this._serverHealth
      : this._serverHealth.filter(s => s.instance === this._selectedDevice);

    // Show "down" targets (in hosts.yml but no metrics)
    const activeInstances = new Set(this._serverHealth.map(s => s.instance));
    const downTargets = this._promTargets.filter(t => !activeInstances.has(t.target) &&
      (this._selectedDevice === 'all' || t.target === this._selectedDevice));

    return `<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:10px">

      ${filtered.map(srv => `
        <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:12px 14px;position:relative">
          <!-- remove button -->
          <button onclick="MonitoringView._removeDevice('${srv.instance}')"
            title="Remove from monitoring"
            style="position:absolute;top:8px;right:8px;background:none;border:none;cursor:pointer;color:var(--muted);font-size:14px;line-height:1;padding:2px 4px;border-radius:3px;opacity:.5"
            onmouseover="this.style.opacity=1;this.style.color='#f85149'"
            onmouseout="this.style.opacity=.5;this.style.color='var(--muted)'">✕</button>

          <div style="display:flex;align-items:center;gap:6px;margin-bottom:10px;padding-right:20px">
            <span style="font-size:15px">🖥</span>
            <span style="font-size:11px;font-weight:700;font-family:var(--font-mono);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${srv.instance}">${shortHost(srv.instance)}</span>
            <span style="font-size:10px;color:var(--muted)">up ${fmtUptime(srv.updays)}</span>
          </div>

          <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;font-size:11px">
            <div>
              <div style="display:flex;justify-content:space-between;color:var(--muted)">
                <span>CPU</span><span style="font-weight:700;color:${col(srv.cpu)}">${pctLabel(srv.cpu)}</span>
              </div>${bar(srv.cpu, col(srv.cpu))}
            </div>
            <div>
              <div style="display:flex;justify-content:space-between;color:var(--muted)">
                <span>Memory</span><span style="font-weight:700;color:${col(srv.mem)}">${pctLabel(srv.mem)}</span>
              </div>${bar(srv.mem, col(srv.mem))}
            </div>
            <div>
              <div style="display:flex;justify-content:space-between;color:var(--muted)">
                <span>Disk /</span><span style="font-weight:700;color:${col(srv.disk)}">${pctLabel(srv.disk)}</span>
              </div>${bar(srv.disk, col(srv.disk))}
            </div>
            <div>
              <div style="display:flex;justify-content:space-between;color:var(--muted)">
                <span>Load 1m</span><span style="font-weight:700;color:var(--fg)">${srv.load1==null?'—':srv.load1.toFixed(2)}</span>
              </div><div style="height:5px;margin-top:3px"></div>
            </div>
          </div>

          <div style="margin-top:8px;text-align:right">
            <button onclick="MonitoringView._switchDevice('${srv.instance}');MonitoringView._switch('grafana')"
              style="font-size:10px;color:var(--accent,#f57c00);background:none;border:none;cursor:pointer;padding:0">
              View in Grafana →
            </button>
          </div>
        </div>
      `).join('')}

      ${downTargets.map(t => `
        <div style="background:var(--bg-card);border:1px solid #f8514940;border-radius:8px;padding:12px 14px;position:relative">
          <button onclick="MonitoringView._removeDevice('${t.target}')"
            title="Remove from monitoring"
            style="position:absolute;top:8px;right:8px;background:none;border:none;cursor:pointer;color:var(--muted);font-size:14px;line-height:1;padding:2px 4px;border-radius:3px;opacity:.5"
            onmouseover="this.style.opacity=1;this.style.color='#f85149'"
            onmouseout="this.style.opacity=.5;this.style.color='var(--muted)'">✕</button>
          <div style="display:flex;align-items:center;gap:6px;margin-bottom:8px;padding-right:20px">
            <span style="font-size:15px">🖥</span>
            <span style="font-size:11px;font-weight:700;font-family:var(--font-mono);flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${t.target}">${t.host}</span>
            <span style="font-size:10px;font-weight:700;color:#f85149">● DOWN</span>
          </div>
          <div style="font-size:11px;color:var(--muted)">${t.target}</div>
          <div style="font-size:11px;color:#ffa657;margin-top:6px">node_exporter unreachable</div>
          <div style="font-size:10px;color:var(--muted);margin-top:4px">
            Install node_exporter on the server or set up an SSH tunnel.
          </div>
        </div>
      `).join('')}

      <div onclick="MonitoringView._showAddDevice()"
        style="background:var(--bg-card);border:1px dashed var(--border);border-radius:8px;padding:12px 14px;
               display:flex;align-items:center;justify-content:center;cursor:pointer;gap:8px;
               color:var(--muted);font-size:12px;transition:border-color .15s;min-height:100px"
        onmouseover="this.style.borderColor='var(--accent,#f57c00)';this.style.color='var(--fg)'"
        onmouseout="this.style.borderColor='var(--border)';this.style.color='var(--muted)'">
        <span style="font-size:20px">＋</span> Add Server
      </div>
    </div>`;
  },

  // ── Save Discord webhook to FortiSIEM server ─────────────────────────────
  async _saveDiscord() {
    const url = document.getElementById('mon-discord-url')?.value?.trim();
    const sev = document.getElementById('mon-discord-sev')?.value || 'high';
    const status = document.getElementById('mon-discord-status');
    if (!url) { if (status) status.textContent = '⚠ Enter a webhook URL first.'; return; }
    try {
      await SIEM_DATA.updateConfig({ discord_webhook: url, discord_min_sev: sev });
      // Also save to Alertmanager secrets file hint
      if (status) status.innerHTML = '✅ Saved. FortiSIEM will now send <strong>' + sev + '+critical</strong> alerts to Discord. <br>Also paste the same URL in <code>monitoring/secrets/discord_webhook_url</code> for infrastructure alerts.';
      this._fsStats.discord_webhook = url;
      this._fsStats.discord_min_sev = sev;
    } catch(e) {
      if (status) status.textContent = '❌ Could not save: ' + e.message + ' — Is the FortiSIEM server running?';
    }
  },

  // ── Tab: Grafana — dashboard picker + embed ───────────────────────────────
  _tabGrafana() {
    if (this._status.grafana === false) {
      return this._tabIframe(this._URLS.grafana, 'grafana');
    }
    const instanceFilter = (this._selectedDevice && this._selectedDevice !== 'all')
      ? '&var-instance=' + encodeURIComponent(this._selectedDevice) : '';
    const dashUrl = `${this._URLS.grafana}/d/${this._gfDash}?orgId=1&kiosk=tv&theme=dark${instanceFilter}`;
    return `
      <div style="display:flex;flex-direction:column;height:100%;min-height:0">
        <!-- Dashboard selector bar -->
        <div style="display:flex;gap:6px;padding:8px 12px;background:var(--bg-surface);border-bottom:1px solid var(--border);overflow-x:auto;flex-shrink:0;align-items:stretch">
          ${this._DASHBOARDS.map(d => `
            <button onclick="MonitoringView._selectDash('${d.uid}')"
              title="${d.desc}"
              style="padding:6px 12px;border-radius:5px;border:1px solid ${this._gfDash===d.uid?'var(--accent,#f57c00)':'var(--border)'};
                     background:${this._gfDash===d.uid?'rgba(245,124,0,.12)':'var(--bg-card)'};
                     color:${this._gfDash===d.uid?'var(--fg)':'var(--muted)'};
                     font-size:11px;font-weight:${this._gfDash===d.uid?'700':'500'};
                     cursor:pointer;white-space:nowrap;transition:all .15s">
              ${d.label}
            </button>`).join('')}
          <a href="${this._URLS.grafana}/d/${this._gfDash}" target="_blank"
             style="margin-left:auto;padding:6px 10px;font-size:11px;color:var(--muted);text-decoration:none;flex-shrink:0;align-self:center">
            Open full ↗
          </a>
        </div>
        <!-- Embedded dashboard -->
        <div style="flex:1;min-height:0;position:relative">
          <iframe id="gf-main-frame" src="${dashUrl}"
            style="position:absolute;inset:0;width:100%;height:100%;border:none"
            allow="fullscreen"></iframe>
        </div>
      </div>`;
  },

  _selectDash(uid) {
    this._gfDash = uid;
    // Swap iframe src instead of full re-render to avoid flicker
    const frame = document.getElementById('gf-main-frame');
    if (frame) {
      frame.src = `${this._URLS.grafana}/d/${uid}?orgId=1&kiosk=tv&theme=dark`;
    }
    // Update button highlight
    document.querySelectorAll('[onclick^="MonitoringView._selectDash"]').forEach(btn => {
      const btnUid = btn.getAttribute('onclick').match(/'([^']+)'/)?.[1];
      const active = btnUid === uid;
      btn.style.borderColor  = active ? 'var(--accent,#f57c00)' : 'var(--border)';
      btn.style.background   = active ? 'rgba(245,124,0,.12)' : 'var(--bg-card)';
      btn.style.color        = active ? 'var(--fg)' : 'var(--muted)';
      btn.style.fontWeight   = active ? '700' : '500';
    });
    // Update "Open full" link
    const link = document.querySelector('a[href*="/d/"]');
    if (link) link.href = `${this._URLS.grafana}/d/${uid}`;
  },

  // ── Tab: iframe wrapper ───────────────────────────────────────────────────
  _tabIframe(url, svcKey) {
    const up = this._status[svcKey];
    if (up === false) {
      return `<div style="flex:1;display:flex;align-items:center;justify-content:center;flex-direction:column;gap:14px;color:var(--muted)">
        <div style="font-size:48px">🔌</div>
        <div style="font-size:15px;font-weight:600">${svcKey.charAt(0).toUpperCase()+svcKey.slice(1)} is not reachable</div>
        <div style="font-size:12px">Make sure the monitoring stack is running.</div>
        <button class="btn btn-primary btn-sm" onclick="MonitoringView._switch('setup')">Setup Guide</button>
      </div>`;
    }
    // Show loading shimmer while status is unknown
    const loading = up === null
      ? `<div style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;background:var(--bg-base);z-index:1">
           <div style="color:var(--muted);font-size:13px">Connecting…</div>
         </div>` : '';
    return `<div style="flex:1;position:relative;min-height:0">
      ${loading}
      <iframe src="${url}" style="position:absolute;inset:0;width:100%;height:100%;border:none"
        allow="fullscreen" onload="this.previousElementSibling&&(this.previousElementSibling.style.display='none')"></iframe>
    </div>`;
  },

  // ── Tab: Setup ────────────────────────────────────────────────────────────
  _tabSetup() {
    const s = this._status;
    const badge = up => up===null
      ? '<span class="mon-svc-badge badge-unk">?</span>'
      : up ? '<span class="mon-svc-badge badge-up">UP</span>'
           : '<span class="mon-svc-badge badge-down">DOWN</span>';

    return `<div style="flex:1;overflow-y:auto">
    <div class="setup-grid">

      <!-- Stack status -->
      <div class="setup-card" style="grid-column:1/-1">
        <h3>Stack Status</h3>
        <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:10px;margin-top:8px">
          ${[
            ['grafana',     '📈','Grafana',      3000],
            ['prometheus',  '🔥','Prometheus',   9090],
            ['loki',        '📋','Loki',         3100],
            ['alertmanager','🔔','Alertmanager', 9093],
            ['blackbox',    '🌐','Blackbox',     9115],
          ].map(([k,ic,n,p]) => `
            <div style="text-align:center;padding:10px;background:var(--bg-base);border-radius:6px">
              <div style="font-size:18px">${ic}</div>
              <div style="font-size:11px;font-weight:600;margin:4px 0 2px">${n}</div>
              <div style="font-size:10px;color:var(--muted);font-family:var(--font-mono)">:${p}</div>
              ${badge(s[k])}
            </div>`).join('')}
        </div>
        <div style="margin-top:12px;display:flex;gap:8px">
          <button class="btn btn-primary btn-sm" onclick="MonitoringView._refresh()">↻ Re-check Status</button>
          <a href="http://localhost:3000" target="_blank" class="btn btn-secondary btn-sm">Open Grafana ↗</a>
          <a href="http://localhost:9090" target="_blank" class="btn btn-secondary btn-sm">Open Prometheus ↗</a>
        </div>
      </div>

      <!-- Step 1 -->
      <div class="setup-card">
        <h3>① Start Monitoring Stack</h3>
        <p style="font-size:12px;color:var(--muted);margin:0 0 8px">Run on this machine. Starts Grafana, Prometheus, Loki, Alertmanager, Blackbox.</p>
        <div class="code-step">cd ~/Desktop/Tools/monitoring
docker compose up -d
docker compose ps   # verify all running</div>
        <div style="font-size:11px;color:var(--muted);margin-top:8px;display:flex;flex-direction:column;gap:3px">
          <span>Grafana login: <code>admin</code> / <code>MonitorTest#26</code></span>
          <span>Edit credentials in <code>monitoring/.env</code></span>
        </div>
      </div>

      <!-- Step 2 -->
      <div class="setup-card">
        <h3>② Deploy Agent on EC2</h3>
        <p style="font-size:12px;color:var(--muted);margin:0 0 8px">Runs node_exporter (metrics) + Alloy (logs) on your EC2 instance.</p>
        <div class="code-step"># Copy agent to EC2
scp -r ~/Desktop/Tools/monitoring/agents/ec2/ \
  ec2-user@YOUR_EC2_IP:~/ec2-agent/

# SSH into EC2 and configure
ssh ec2-user@YOUR_EC2_IP
nano ~/ec2-agent/alloy-config.alloy
# Set:  MONITOR_IP      → your local IP
#       EC2_HOSTNAME    → e.g. prod-web-01
#       EC2_ENVIRONMENT → production

# Start agent
cd ~/ec2-agent && docker compose up -d</div>
      </div>

      <!-- Step 3 -->
      <div class="setup-card">
        <h3>③ Add EC2 to Prometheus</h3>
        <p style="font-size:12px;color:var(--muted);margin:0 0 8px">Edit the targets file then hot-reload — no restart needed.</p>
        <div class="code-step"># Edit on this machine:
nano ~/Desktop/Tools/monitoring/prometheus/targets/hosts.yml
# Replace EC2_PRIVATE_IP with your EC2's private IP

# Hot-reload Prometheus (no restart):
curl -X POST http://localhost:9090/-/reload

# Verify target is up:
open http://localhost:9090/targets</div>
        <p style="font-size:11px;color:var(--muted);margin-top:6px">⚠ EC2 Security Group: allow inbound TCP <code>9100</code> from your IP only.</p>
      </div>

      <!-- Step 4 -->
      <div class="setup-card">
        <h3>④ SSH Tunnel (optional)</h3>
        <p style="font-size:12px;color:var(--muted);margin:0 0 8px">Use this if EC2 has no public IP or you want to avoid opening the SG.</p>
        <div class="code-step"># Tunnel EC2 node_exporter → local port 9101
ssh -fN -L 9101:localhost:9100 \
  ec2-user@YOUR_EC2_PUBLIC_IP

# Then in hosts.yml use:
# - targets: ["localhost:9101"]
#   labels:
#     host: "ec2-instance-1"

# Note: Loki receives PUSH from EC2 (port 3100)
# so no tunnel needed for logs.</div>
      </div>

      <!-- What's monitored -->
      <div class="setup-card" style="grid-column:1/-1">
        <h3>What Gets Monitored</h3>
        <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:10px;font-size:12px">
          <div>
            <div style="font-weight:600;margin-bottom:6px;color:var(--fg)">📊 Prometheus Metrics</div>
            <ul style="margin:0;padding:0 0 0 16px;color:var(--muted);line-height:1.9">
              <li>CPU usage per core</li>
              <li>Memory / swap usage</li>
              <li>Disk I/O &amp; filesystem</li>
              <li>Network traffic</li>
              <li>System load &amp; processes</li>
              <li>HTTP endpoint probes</li>
            </ul>
          </div>
          <div>
            <div style="font-weight:600;margin-bottom:6px;color:var(--fg)">📋 Loki Log Sources</div>
            <ul style="margin:0;padding:0 0 0 16px;color:var(--muted);line-height:1.9">
              <li>systemd journal (all services)</li>
              <li>/var/log/auth.log (SSH/sudo)</li>
              <li>/var/log/syslog + kern.log</li>
              <li>nginx / apache access+error</li>
              <li>/var/log/audit/audit.log</li>
              <li>Docker container logs</li>
              <li>AWS SSM + cloud-init logs</li>
            </ul>
          </div>
          <div>
            <div style="font-weight:600;margin-bottom:6px;color:var(--fg)">🔔 Alerts (Alertmanager)</div>
            <ul style="margin:0;padding:0 0 0 16px;color:var(--muted);line-height:1.9">
              <li>Host unreachable &gt; 2 min</li>
              <li>CPU &gt; 90% for 10 min</li>
              <li>Disk &lt; 10% free</li>
              <li>High memory usage</li>
              <li>HTTP probe failure</li>
            </ul>
            <div style="margin-top:8px;font-size:11px;color:var(--muted)">Configure webhook in<br><code>monitoring/alertmanager/alertmanager.yml</code></div>
          </div>
        </div>
      </div>

    </div></div>`;
  },

  // ── Data refresh ──────────────────────────────────────────────────────────
  async _refresh() {
    await Promise.all([
      this._checkStatus(),
      this._fetchStats(),
      this._fetchFortiSIEM(),
      this._fetchServerHealth(),
    ]);
    // Re-render current tab so cards update
    const content = document.getElementById('mon-content');
    if (content) content.innerHTML = this._renderTab();
    // Load SSH server panel separately (may be slow)
    this._loadSSHPanel();
  },

  async _loadSSHPanel() {
    if (!SIEM_DATA.serverUrl) return;
    let collectors = [];
    try {
      const r = await SIEM_DATA.apiFetch('/api/ssh-collectors');
      collectors = r.collectors || [];
    } catch { return; }

    const el = document.getElementById('mon-ssh-cards');
    if (!el) return;

    if (!collectors.length) {
      el.innerHTML = `<div style="color:var(--muted);font-size:12px;padding:16px;background:var(--bg-card);border:1px solid var(--border);border-radius:8px;text-align:center">
        No on-prem servers added yet.
        <a href="#" onclick="App.nav('agents');setTimeout(()=>AgentsView.switchTab('ssh-tab',null),200);return false"
           style="color:var(--accent);margin-left:6px">+ Add SSH Source</a>
      </div>`;
      return;
    }

    const h = { 'X-API-Key': SIEM_DATA.apiKey };
    const bar = (pct, col) => {
      const p = pct == null ? 0 : Math.min(100, Math.max(0, pct));
      return `<div style="height:4px;background:var(--border);border-radius:2px;overflow:hidden;margin-top:2px">
        <div style="width:${p.toFixed(1)}%;height:100%;background:${col};border-radius:2px"></div></div>`;
    };
    const col  = p => p == null ? '#8b949e' : p > 90 ? '#f85149' : p > 75 ? '#ffa657' : '#3fb950';
    const pct  = p => p == null ? '—' : p.toFixed(1) + '%';
    const fmtB = b => b >= 1073741824 ? (b/1073741824).toFixed(1)+'G' : b >= 1048576 ? (b/1048576).toFixed(0)+'M' : (b/1024).toFixed(0)+'K';
    const fmtUp = d => d == null ? '—' : d >= 1 ? d.toFixed(1)+'d' : (d*24).toFixed(1)+'h';

    // Fetch metrics + containers in parallel per collector
    const cards = await Promise.all(collectors.map(async c => {
      const stColor = c.status === 'connected' ? '#3fb950' : c.status === 'connecting' ? '#ffa657' : '#f85149';
      const linesIn = (c.lines_in || 0).toLocaleString();
      const lastEv  = c.last_event ? new Date(c.last_event).toLocaleTimeString() : '—';

      // Fetch SSH metrics (read-only: /proc/*, df, uptime — zero changes on remote)
      let m = null;
      if (c.status === 'connected') {
        try {
          const mr = await fetch(`${SIEM_DATA.serverUrl}/api/ssh-collectors/${c.id}/metrics`, { headers: h });
          if (mr.ok) { const md = await mr.json(); if (md.ok) m = md; }
        } catch {}
      }

      // Fetch containers
      let containers = [];
      if (c.status === 'connected' && c.docker_enabled !== false) {
        try {
          const r = await fetch(`${SIEM_DATA.serverUrl}/api/ssh-collectors/${c.id}/containers`, { headers: h });
          if (r.ok) containers = (await r.json()).containers || [];
        } catch {}
      }

      const metricsHTML = m ? `
        <div style="margin:10px 0 2px;font-size:10px;font-weight:700;letter-spacing:.8px;text-transform:uppercase;color:var(--muted)">
          System Resources <span style="font-weight:400;text-transform:none">· read-only SSH</span>
        </div>
        <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-bottom:10px">
          <div style="background:var(--bg-base);border-radius:6px;padding:8px 10px">
            <div style="font-size:10px;color:var(--muted)">CPU</div>
            <div style="font-size:16px;font-weight:700;color:${col(m.cpu)}">${pct(m.cpu)}</div>
            ${bar(m.cpu, col(m.cpu))}
            <div style="font-size:10px;color:var(--muted);margin-top:3px">load ${m.load1?.toFixed(2)??'—'}</div>
          </div>
          <div style="background:var(--bg-base);border-radius:6px;padding:8px 10px">
            <div style="font-size:10px;color:var(--muted)">Memory</div>
            <div style="font-size:16px;font-weight:700;color:${col(m.mem)}">${pct(m.mem)}</div>
            ${bar(m.mem, col(m.mem))}
            <div style="font-size:10px;color:var(--muted);margin-top:3px">${m.memUsedMB??'—'}/${m.memTotalMB??'—'} MB</div>
          </div>
          <div style="background:var(--bg-base);border-radius:6px;padding:8px 10px">
            <div style="font-size:10px;color:var(--muted)">Disk /</div>
            <div style="font-size:16px;font-weight:700;color:${col(m.disk)}">${m.disk!=null?m.disk+'%':'—'}</div>
            ${bar(m.disk, col(m.disk))}
            <div style="font-size:10px;color:var(--muted);margin-top:3px">${m.diskAvail??'—'} free</div>
          </div>
          <div style="background:var(--bg-base);border-radius:6px;padding:8px 10px">
            <div style="font-size:10px;color:var(--muted)">Uptime</div>
            <div style="font-size:16px;font-weight:700;color:var(--fg)">${fmtUp(m.uptimeDays)}</div>
            <div style="height:4px;margin-top:2px"></div>
            <div style="font-size:10px;color:var(--muted);margin-top:3px">${m.procs??'—'} procs · ${m.users??'—'} users</div>
          </div>
        </div>
        ${m.netIfaces?.length ? `
          <div style="font-size:10px;font-weight:700;letter-spacing:.8px;text-transform:uppercase;color:var(--muted);margin-bottom:4px">Network Interfaces</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px">
            ${m.netIfaces.map(n => `
              <div style="background:var(--bg-base);border-radius:5px;padding:5px 9px;font-size:11px;display:flex;gap:8px">
                <span style="font-weight:700;font-family:monospace">${n.iface}</span>
                <span style="color:var(--muted)">↓ ${fmtB(n.rxBytes)}</span>
                <span style="color:var(--muted)">↑ ${fmtB(n.txBytes)}</span>
              </div>`).join('')}
          </div>` : ''}
        <div style="font-size:10px;color:var(--muted)">OS: ${m.os||'—'} &nbsp;·&nbsp; collected ${new Date(m.collectedAt).toLocaleTimeString()}</div>
      ` : c.status === 'connected' ? `
        <div style="font-size:11px;color:var(--muted);padding:8px 0">Collecting metrics<span class="ti-dots">…</span></div>
      ` : '';

      const containerRows = containers.map(ct => {
        const up = /^Up/i.test(ct.status||'');
        const cc = up ? '#3fb950' : '#f85149';
        return `<div style="display:flex;align-items:center;gap:8px;padding:5px 8px;background:var(--bg-base);border-radius:4px;font-size:11px">
          <span style="width:7px;height:7px;border-radius:50%;background:${cc};flex-shrink:0"></span>
          <span style="font-weight:600;font-family:monospace;color:var(--fg)">${ct.name}</span>
          <span style="color:var(--muted);flex:1">${ct.image||''}</span>
          <span style="color:${cc}">${ct.status||'unknown'}</span>
        </div>`;
      }).join('');

      return `<div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:14px 16px">
        <div style="display:flex;align-items:center;gap:10px">
          <span style="font-size:20px">🖥</span>
          <div style="flex:1">
            <div style="font-weight:700;font-size:13px">${c.hostname || c.host}</div>
            <div style="font-size:11px;font-family:monospace;color:var(--muted)">${c.user}@${c.host}</div>
          </div>
          <div style="text-align:right">
            <div style="font-size:11px;font-weight:700;color:${stColor}">● ${c.status || 'unknown'}</div>
            <div style="font-size:10px;color:var(--muted)">${linesIn} log lines · last ${lastEv}</div>
          </div>
        </div>

        ${metricsHTML}

        ${containers.length ? `
          <div style="font-size:10px;font-weight:700;letter-spacing:.5px;text-transform:uppercase;color:var(--muted);margin-bottom:6px">
            Docker Containers (${containers.length})</div>
          <div style="display:flex;flex-direction:column;gap:3px">${containerRows}</div>`
        : c.status === 'connected' && !m
          ? ''
          : c.status === 'connected'
            ? '<div style="font-size:11px;color:var(--muted);margin-top:6px">No containers running (or docker not available)</div>'
            : ''}

        ${c.error ? `<div style="font-size:11px;color:var(--critical);margin-top:8px;font-family:monospace">${c.error.slice(0,120)}</div>` : ''}
      </div>`;
    }));

    el.innerHTML = cards.join('');
  },

  async _fetchFortiSIEM() {
    if (!SIEM_DATA.serverUrl) return;
    try {
      const [statsR, cfgR] = await Promise.all([
        fetch(SIEM_DATA.serverUrl + '/api/stats', {
          headers: { 'X-API-Key': SIEM_DATA.apiKey },
          signal: AbortSignal.timeout(3000),
        }),
        fetch(SIEM_DATA.serverUrl + '/api/config', {
          headers: { 'X-API-Key': SIEM_DATA.apiKey },
          signal: AbortSignal.timeout(3000),
        }),
      ]);
      if (statsR.ok) {
        const d = await statsR.json();
        this._fsStats.eps      = d.eps   ?? null;
        this._fsStats.today    = d.today ?? null;
        this._fsStats.critical = d.bySeverity?.critical ?? null;
        this._fsStats.high     = d.bySeverity?.high     ?? null;
      }
      if (cfgR.ok) {
        const c = await cfgR.json();
        this._fsStats.discord_webhook  = c.discord_webhook  || '';
        this._fsStats.discord_min_sev  = c.discord_min_sev  || 'high';
      }
    } catch {}
  },

  // ── Server health via Prometheus node_exporter ────────────────────────────
  async _fetchServerHealth() {
    if (!SIEM_DATA.serverUrl) return;
    try {
      const h = { 'X-API-Key': SIEM_DATA.apiKey };
      const q = expr => fetch(
        this._proxyUrl('prometheus', '/api/v1/query?query=' + encodeURIComponent(expr)),
        { headers: h, signal: AbortSignal.timeout(5000) }
      ).then(r => r.json()).catch(() => ({ data: { result: [] } }));

      const [cpuRes, memRes, diskRes, loadRes, uptRes] = await Promise.all([
        q('100 - (avg by(instance)(rate(node_cpu_seconds_total{mode="idle"}[5m])) * 100)'),
        q('100 * (1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes)'),
        q('100 * (1 - node_filesystem_avail_bytes{mountpoint="/",fstype!~"tmpfs|rootfs|overlay"} / node_filesystem_size_bytes{mountpoint="/",fstype!~"tmpfs|rootfs|overlay"})'),
        q('node_load1'),
        q('(node_time_seconds - node_boot_time_seconds) / 86400'),
      ]);

      const map = {};
      const merge = (res, key) => {
        for (const r of (res?.data?.result || [])) {
          const inst = r.metric.instance || r.metric.job || 'unknown';
          if (!map[inst]) map[inst] = { instance: inst };
          const v = parseFloat(r.value?.[1]);
          map[inst][key] = isNaN(v) ? null : v;
        }
      };
      merge(cpuRes,  'cpu');
      merge(memRes,  'mem');
      merge(diskRes, 'disk');
      merge(loadRes, 'load1');
      merge(uptRes,  'updays');
      this._serverHealth = Object.values(map);

      // Also load Prometheus targets list for the device switcher
      try {
        const tr = await fetch(SIEM_DATA.serverUrl + '/api/monitoring/targets',
          { headers: { 'X-API-Key': SIEM_DATA.apiKey } });
        if (tr.ok) {
          this._promTargets = (await tr.json()).targets || [];
          this._populateDeviceSwitcher();
        }
      } catch {}
    } catch {
      this._serverHealth = [];
    }
  },

  _populateDeviceSwitcher() {
    const sel = document.getElementById('mon-device-sel');
    if (!sel) return;
    const prev = sel.value;
    sel.innerHTML = '<option value="all">All Hosts</option>';
    // Add from node_exporter data (active metrics)
    const seen = new Set();
    for (const srv of this._serverHealth) {
      if (!seen.has(srv.instance)) {
        seen.add(srv.instance);
        const label = srv.instance.replace(/:\d+$/, '');
        const opt = document.createElement('option');
        opt.value = srv.instance;
        opt.textContent = `🟢 ${label}`;
        sel.appendChild(opt);
      }
    }
    // Add from targets list (may include down servers)
    for (const t of this._promTargets) {
      if (!seen.has(t.target)) {
        seen.add(t.target);
        const opt = document.createElement('option');
        opt.value = t.target;
        opt.textContent = `⚫ ${t.host} (${t.target})`;
        sel.appendChild(opt);
      }
    }
    // Restore selection if still valid
    if ([...sel.options].some(o => o.value === prev)) sel.value = prev;
  },

  _switchDevice(value) {
    this._selectedDevice = value;
    // Re-render Server Health cards with filter
    const content = document.getElementById('mon-content');
    if (content) content.innerHTML = this._renderTab();
    // If Grafana tab is active, update the iframe src
    this._updateGrafanaFilter();
  },

  _updateGrafanaFilter() {
    const iframe = document.querySelector('#mon-content iframe');
    if (!iframe) return;
    const base = `${this._URLS.grafana}/d/${this._gfDash}?orgId=1&kiosk=tv&theme=dark`;
    if (this._selectedDevice && this._selectedDevice !== 'all') {
      iframe.src = base + '&var-instance=' + encodeURIComponent(this._selectedDevice);
    } else {
      iframe.src = base;
    }
  },

  async _showAddDevice() {
    // Load existing SSH collectors as suggestions
    let sshHosts = [];
    try {
      const r = await fetch(SIEM_DATA.serverUrl + '/api/ssh-collectors',
        { headers: { 'X-API-Key': SIEM_DATA.apiKey } });
      if (r.ok) sshHosts = (await r.json()).collectors || [];
    } catch {}

    const existing = new Set(this._promTargets.map(t => t.target));
    const suggestions = sshHosts
      .filter(s => s.host && !existing.has(s.host + ':9100'))
      .map(s => `<button class="btn btn-ghost btn-sm" style="font-size:11px"
           onclick="document.getElementById('mon-add-target').value='${s.host}:9100';
                    document.getElementById('mon-add-host').value='${s.label||s.host}'">
         ${s.label || s.host} → ${s.host}:9100
       </button>`).join('');

    App.showModal('Add Server to Monitoring', `
      <div style="display:flex;flex-direction:column;gap:14px;font-size:13px">
        <p style="margin:0;color:var(--muted);font-size:12px">
          The server must have <strong>node_exporter</strong> running on port 9100 and reachable from this machine.
        </p>

        ${suggestions ? `<div>
          <div style="font-size:11px;color:var(--muted);margin-bottom:6px">SSH-connected servers (click to fill):</div>
          <div style="display:flex;flex-wrap:wrap;gap:6px">${suggestions}</div>
        </div>` : ''}

        <div class="form-group" style="margin:0">
          <label class="form-label">Target (host:port)</label>
          <input id="mon-add-target" class="form-input" placeholder="100.84.100.79:9100 or 10.0.1.5:9100">
          <div style="font-size:11px;color:var(--muted);margin-top:4px">
            💡 For servers behind NAT: create SSH tunnel first:<br>
            <code style="font-size:10px">ssh -L 9101:localhost:9100 user@HOST -N &amp;</code><br>
            then use <code style="font-size:10px">172.18.0.1:9101</code> as the target.
          </div>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
          <div class="form-group" style="margin:0">
            <label class="form-label">Display Name</label>
            <input id="mon-add-host" class="form-input" placeholder="my-server">
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">Environment</label>
            <select id="mon-add-env" class="filter-input">
              <option value="production">Production</option>
              <option value="staging">Staging</option>
              <option value="local" selected>Local / Dev</option>
            </select>
          </div>
        </div>
        <div id="mon-add-status" style="font-size:12px;min-height:18px"></div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="MonitoringView._addDevice()">Add to Monitoring</button>
        </div>
      </div>
    `, { wide: false });
  },

  async _addDevice() {
    const target = document.getElementById('mon-add-target')?.value?.trim();
    const host   = document.getElementById('mon-add-host')?.value?.trim() || target?.split(':')[0];
    const env    = document.getElementById('mon-add-env')?.value || 'production';
    const status = document.getElementById('mon-add-status');
    if (!target) { if (status) status.textContent = '⚠ Enter a target address.'; return; }

    if (status) status.innerHTML = '<span style="color:var(--muted)">Checking connectivity…</span>';

    // Test reachability first via proxy attempt
    try {
      const r = await fetch(SIEM_DATA.serverUrl + '/api/monitoring/targets', {
        method: 'POST',
        headers: { 'X-API-Key': SIEM_DATA.apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({ target, host, environment: env, cloud: 'remote' }),
      });
      if (r.status === 409) {
        if (status) status.innerHTML = '<span style="color:#ffa657">⚠ Already in monitoring.</span>'; return;
      }
      if (!r.ok) {
        const e = await r.json().catch(() => ({}));
        if (status) status.innerHTML = '<span style="color:#f85149">❌ ' + (e.error || 'Failed') + '</span>'; return;
      }
      if (status) status.innerHTML = '<span style="color:#3fb950">✅ Added! Prometheus will scrape it within 60s.</span>';
      // Refresh targets list
      await this._fetchServerHealth();
      setTimeout(() => App.closeModal(), 1500);
    } catch(e) {
      if (status) status.innerHTML = '<span style="color:#f85149">❌ ' + e.message + '</span>';
    }
  },

  async _removeDevice(target) {
    if (!confirm(`Remove "${target}" from monitoring?`)) return;
    try {
      await fetch(SIEM_DATA.serverUrl + '/api/monitoring/targets/' + encodeURIComponent(target), {
        method: 'DELETE',
        headers: { 'X-API-Key': SIEM_DATA.apiKey },
      });
      await this._fetchServerHealth();
      const content = document.getElementById('mon-content');
      if (content) content.innerHTML = this._renderTab();
    } catch(e) { App.toast('Remove failed: ' + e.message, 'error'); }
  },

  // All monitoring service calls go through the SIEM server proxy to avoid browser CORS
  _proxyUrl(svc, path) {
    return `${SIEM_DATA.serverUrl}/api/proxy/${svc}${path}`;
  },

  async _checkStatus() {
    if (!SIEM_DATA.serverUrl) return;
    const ping = async (svc, path) => {
      try {
        const r = await fetch(this._proxyUrl(svc, path), {
          headers: { 'X-API-Key': SIEM_DATA.apiKey },
          signal: AbortSignal.timeout(4000),
        });
        return r.ok || r.status < 500;
      } catch { return false; }
    };
    const [g, p, l, a, b] = await Promise.all([
      ping('grafana',      '/api/health'),
      ping('prometheus',   '/-/healthy'),
      ping('loki',         '/ready'),
      ping('alertmanager', '/-/healthy'),
      ping('blackbox',     '/-/healthy'),
    ]);
    this._status = { grafana:g, prometheus:p, loki:l, alertmanager:a, blackbox:b };
    this._updateHeaderStatus();
  },

  async _fetchStats() {
    if (!SIEM_DATA.serverUrl) return;
    const h = { 'X-API-Key': SIEM_DATA.apiKey };

    // Prometheus targets
    try {
      const r = await fetch(this._proxyUrl('prometheus', '/api/v1/targets'), { headers: h });
      const d = await r.json();
      const all = (d.data?.activeTargets || []);
      this._stats.targets   = all.length;
      this._stats.targetsUp = all.filter(t => t.health === 'up').length;
    } catch {}

    // Grafana dashboards + datasources
    try {
      const [db, ds] = await Promise.all([
        fetch(this._proxyUrl('grafana', '/api/search?type=dash-db'), { headers: h }).then(r=>r.json()),
        fetch(this._proxyUrl('grafana', '/api/datasources'), { headers: h }).then(r=>r.json()),
      ]);
      this._stats.dashboards  = Array.isArray(db) ? db.length : 0;
      this._stats.datasources = Array.isArray(ds) ? ds.length : 0;
    } catch {}

    // Loki labels
    try {
      const r = await fetch(this._proxyUrl('loki', '/loki/api/v1/labels'), { headers: h });
      const d = await r.json();
      this._stats.lokiLabels = (d.data || []).length;
    } catch {}
  },

  _updateHeaderStatus() {
    const s = this._status;
    const dot = (up) => `<span style="width:7px;height:7px;border-radius:50%;background:${up===null?'#8b949e':up?'#3fb950':'#f85149'};display:inline-block;margin-right:4px"></span>`;
    const el = document.getElementById('mon-hdr-status');
    if (!el) return;
    el.innerHTML = [
      ['grafana','Grafana'], ['prometheus','Prometheus'],
      ['loki','Loki'], ['alertmanager','Alertmanager'],
    ].map(([k,n]) => `<span style="display:flex;align-items:center;gap:2px;font-size:11px">${dot(s[k])}<span style="color:var(--muted)">${n}</span></span>`)
     .join('<span style="color:var(--border);margin:0 2px">·</span>');
  },
};
