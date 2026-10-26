/* ── Agent Management View ────────────────────────────── */
const AgentsView = (() => {
  let _parent, _agents = [], _wsClient = null, _interval = null, _sshInterval = null;

  /* ── WS Client ──────────────────────────────────────── */
  const WSClient = (() => {
    let ws, url, listeners = [], reconnTimer = null;
    let serverUrl = '';

    function connect(u) {
      url = u.replace(/^http/, 'ws') + '/ws';
      serverUrl = u;
      _tryConnect();
    }

    function _tryConnect() {
      try {
        ws = new WebSocket(url);
        ws.onopen = () => {
          console.log('[FortiSIEM WS] Connected to', url);
          _emit('connected');
        };
        ws.onmessage = e => {
          try { _emit('message', JSON.parse(e.data)); } catch {}
        };
        ws.onclose = () => {
          _emit('disconnected');
          reconnTimer = setTimeout(_tryConnect, 5000);
        };
        ws.onerror = () => ws.close();
      } catch(e) {
        console.warn('[FortiSIEM WS] Cannot connect:', e.message);
        reconnTimer = setTimeout(_tryConnect, 8000);
      }
    }

    function _emit(ev, data) {
      listeners.forEach(l => { if (l.ev === ev) l.fn(data); });
    }

    function on(ev, fn) { listeners.push({ev, fn}); }
    function off(fn)    { listeners = listeners.filter(l => l.fn !== fn); }
    function disconnect() {
      clearTimeout(reconnTimer);
      if (ws) { ws.onclose = null; ws.close(); }
    }
    function getUrl() { return serverUrl; }

    return { connect, on, off, disconnect, getUrl };
  })();

  /* ── Helpers ─────────────────────────────────────────── */
  function _sev(s) {
    return { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)',
             low:'var(--low)', info:'var(--accent)' }[s] || 'var(--muted)';
  }

  function _ago(ts) {
    if (!ts) return 'never';
    const d = Math.floor((Date.now() - new Date(ts).getTime()) / 1000);
    if (d < 60)    return `${d}s ago`;
    if (d < 3600)  return `${Math.floor(d/60)}m ago`;
    if (d < 86400) return `${Math.floor(d/3600)}h ago`;
    return `${Math.floor(d/86400)}d ago`;
  }

  function _statusDot(status) {
    const col = status === 'online' ? 'var(--low)' : status === 'stale' ? 'var(--medium)' : 'var(--muted)';
    return `<span class="status-dot" style="background:${col}"></span>`;
  }

  /* ── Fetch agents from server ────────────────────────── */
  async function _fetchAgents() {
    const cfg = _loadConfig();
    if (!cfg.url) return;
    try {
      const r = await fetch(`${cfg.url}/api/agents`, {
        headers: { 'X-API-Key': cfg.apiKey }
      });
      if (r.ok) {
        const data = await r.json();
        _agents = data.agents || [];
        _renderAgentTable();
      }
    } catch(e) {
      console.warn('Could not fetch agents:', e.message);
    }
  }

  async function _fetchStats() {
    const cfg = _loadConfig();
    if (!cfg.url) return null;
    try {
      const r = await fetch(`${cfg.url}/api/stats`, {
        headers: { 'X-API-Key': cfg.apiKey }
      });
      if (r.ok) return await r.json();
    } catch {}
    return null;
  }

  /* ── Config persistence ──────────────────────────────── */
  function _loadConfig() {
    try {
      const saved = JSON.parse(localStorage.getItem('fortisiem_agent_config') || '{}');
      // Fall back to SIEM_DATA auto-config (set from window.location.origin)
      if (!saved.url && SIEM_DATA.serverUrl) {
        saved.url    = SIEM_DATA.serverUrl;
        saved.apiKey = SIEM_DATA.apiKey;
      }
      return saved;
    } catch { return { url: SIEM_DATA.serverUrl, apiKey: SIEM_DATA.apiKey }; }
  }
  function _saveConfig(cfg) {
    localStorage.setItem('fortisiem_agent_config', JSON.stringify(cfg));
  }

  /* ── Render ──────────────────────────────────────────── */
  function render() {
    const cfg = _loadConfig();
    return `
      <div class="view-header">
        <div>
          <h1 class="view-title">Agent Management</h1>
          <p class="view-sub">Deploy and monitor log collection agents across your infrastructure</p>
        </div>
        <div style="display:flex;gap:8px;align-items:center">
          <span id="ws-badge" class="badge badge-offline">Disconnected</span>
          <button class="btn btn-primary" onclick="AgentsView.showServerModal()">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14M5 12h14"/></svg>
            Configure Server
          </button>
        </div>
      </div>

      <!-- Server connection banner -->
      <div id="server-banner" class="server-banner" style="${cfg.url ? 'display:none' : ''}">
        <div class="banner-icon">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5">
            <rect x="2" y="2" width="20" height="8" rx="2"/><rect x="2" y="14" width="20" height="8" rx="2"/>
            <line x1="6" y1="6" x2="6.01" y2="6"/><line x1="6" y1="18" x2="6.01" y2="18"/>
          </svg>
        </div>
        <div>
          <strong>Connect to Collector Server</strong>
          <p>Configure the collector server URL to see live agent data and real logs.</p>
        </div>
        <button class="btn btn-primary" onclick="AgentsView.showServerModal()">Connect Now</button>
      </div>

      <!-- Stats row -->
      <div class="agents-stats" id="agents-stats">
        <div class="stat-card"><div class="stat-val" id="stat-total">—</div><div class="stat-lbl">Total Agents</div></div>
        <div class="stat-card"><div class="stat-val" id="stat-online" style="color:var(--low)">—</div><div class="stat-lbl">Online</div></div>
        <div class="stat-card"><div class="stat-val" id="stat-offline" style="color:var(--muted)">—</div><div class="stat-lbl">Offline</div></div>
        <div class="stat-card"><div class="stat-val" id="stat-eps">—</div><div class="stat-lbl">Current EPS</div></div>
        <div class="stat-card"><div class="stat-val" id="stat-events">—</div><div class="stat-lbl">Events (ring)</div></div>
      </div>

      <!-- Tabs -->
      <div class="tab-bar" style="margin-bottom:16px">
        <button class="tab-btn active" data-tab="agents-tab" onclick="AgentsView.switchTab('agents-tab',this)">Agents</button>
        <button class="tab-btn" data-tab="live-tab" onclick="AgentsView.switchTab('live-tab',this)">Live Stream</button>
        <button class="tab-btn" data-tab="deploy-tab" onclick="AgentsView.switchTab('deploy-tab',this)">Deploy Guide</button>
        <button class="tab-btn" data-tab="settings-tab" onclick="AgentsView.switchTab('settings-tab',this)">Server Settings</button>
        <button class="tab-btn" data-tab="ssh-tab" onclick="AgentsView.switchTab('ssh-tab',this)">SSH Sources</button>
      </div>

      <!-- Agents tab -->
      <div id="agents-tab" class="tab-content">
        <div class="table-toolbar">
          <input class="search-input" id="agent-search" placeholder="Search agents..." oninput="AgentsView.filterTable(this.value)">
          <button class="btn btn-sm btn-ghost" onclick="AgentsView.refresh()">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="23 4 23 10 17 10"/><path d="M20.49 15a9 9 0 1 1-.09-4.9"/></svg>
            Refresh
          </button>
        </div>
        <div class="table-wrap">
          <table class="data-table" id="agents-table">
            <thead>
              <tr>
                <th>Status</th><th>Agent Name</th><th>Hostname</th><th>IP</th>
                <th>OS</th><th>EPS</th><th>Sources</th><th>Last Seen</th><th>Actions</th>
              </tr>
            </thead>
            <tbody id="agents-tbody">
              <tr><td colspan="9" style="text-align:center;color:var(--muted);padding:32px">Loading agents…</td></tr>
            </tbody>
          </table>
        </div>
      </div>

      <!-- Live stream tab -->
      <div id="live-tab" class="tab-content" style="display:none">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:12px">
          <span id="live-status" style="color:var(--muted);font-size:12px">Not connected</span>
          <span style="flex:1"></span>
          <label style="font-size:12px;color:var(--muted)">
            <input type="checkbox" id="live-pause" onchange="AgentsView.togglePause(this.checked)"> Pause
          </label>
          <button class="btn btn-sm btn-ghost" onclick="AgentsView.clearLive()">Clear</button>
        </div>
        <div id="live-feed" style="
          background:var(--bg-card); border:1px solid var(--border); border-radius:6px;
          height:480px; overflow-y:auto; font-family:'JetBrains Mono',monospace; font-size:11px;
          padding:10px; display:flex; flex-direction:column-reverse;
        "></div>
      </div>

      <!-- Deploy guide tab -->
      <div id="deploy-tab" class="tab-content" style="display:none">
        ${_deployGuideHtml()}
      </div>

      <!-- Server settings tab -->
      <div id="settings-tab" class="tab-content" style="display:none">
        <div style="max-width:520px">
          <h3 style="color:var(--accent);margin:0 0 16px">Collector Server Settings</h3>
          <div class="form-group" style="margin-bottom:14px">
            <label class="form-label">Server URL</label>
            <input class="form-input" id="set-url" type="url"
              placeholder="http://localhost:8765" value="${cfg.url||''}">
          </div>
          <div class="form-group" style="margin-bottom:14px">
            <label class="form-label">API Key</label>
            <input class="form-input" id="set-key" type="text"
              value="${cfg.apiKey||'fortisiem-changeme'}">
          </div>
          <hr style="border:none;border-top:1px solid var(--border);margin:20px 0">
          <div class="form-group" style="margin-bottom:14px">
            <label class="form-label">Log Retention (days)</label>
            <div style="display:flex;align-items:center;gap:10px">
              <input type="range" id="set-retention" min="1" max="90" value="7"
                style="flex:1" oninput="document.getElementById('ret-val').textContent=this.value">
              <span id="ret-val" style="width:40px;text-align:center;font-weight:700">7</span>
              <span style="color:var(--muted);font-size:12px">days</span>
            </div>
            <div style="font-size:11px;color:var(--muted);margin-top:4px">Events older than this are automatically deleted from disk.</div>
          </div>
          <div style="display:flex;gap:10px;margin-top:20px">
            <button class="btn btn-primary" onclick="AgentsView.saveSettings()">Save & Apply</button>
            <button class="btn btn-ghost" onclick="AgentsView.loadSettings()">Refresh from Server</button>
          </div>
          <div id="set-status" style="margin-top:12px;font-size:12px;color:var(--muted)"></div>
        </div>
      </div>

      <!-- SSH Sources tab -->
      <div id="ssh-tab" class="tab-content" style="display:none">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:16px">
          <div>
            <div style="font-size:15px;font-weight:600">SSH Log Sources</div>
            <div style="font-size:12px;color:var(--muted)">Pull logs from on-prem servers via SSH — read-only, zero changes to the remote server</div>
          </div>
          <button class="btn btn-primary" onclick="AgentsView.showAddSSH()">
            <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 5v14M5 12h14"/></svg>
            Add SSH Source
          </button>
        </div>
        <div id="ssh-list">
          <div style="padding:40px;text-align:center;color:var(--muted);font-size:13px">Loading SSH sources…</div>
        </div>
      </div>
    `;
  }

  function _renderAgentTable() {
    const tbody = document.getElementById('agents-tbody');
    if (!tbody) return;
    if (!_agents.length) {
      tbody.innerHTML = '<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:32px">No agents registered yet. Deploy an agent to your servers.</td></tr>';
      return;
    }
    tbody.innerHTML = _agents.map(a => {
      const sources = Array.isArray(a.log_sources) ? a.log_sources.length : 0;
      return `<tr>
        <td>${_statusDot(a.status)} <span style="font-size:11px;color:${a.status==='online'?'var(--low)':'var(--muted)'}">${a.status||'unknown'}</span></td>
        <td><strong>${a.name||a.id}</strong></td>
        <td style="font-family:monospace;font-size:12px">${a.hostname||'—'}</td>
        <td style="font-family:monospace;font-size:12px">${a.ip||'—'}</td>
        <td><span class="badge">${(a.os||'unknown').toUpperCase()}</span></td>
        <td style="font-variant-numeric:tabular-nums">${a.eps||0}</td>
        <td>${sources} source${sources!==1?'s':''}</td>
        <td style="color:var(--muted);font-size:11px">${_ago(a.lastSeen)}</td>
        <td>
          <button class="btn btn-sm btn-ghost" onclick="AgentsView.showAgentDetail('${a.id}')">Details</button>
          <button class="btn btn-sm btn-ghost" style="color:var(--critical)" onclick="AgentsView.removeAgent('${a.id}')">Remove</button>
        </td>
      </tr>`;
    }).join('');
    _updateStats({ agents: _agents });
  }

  function _updateStats(data) {
    if (!data) return;
    const agents  = data.agents || _agents;
    const online  = agents.filter(a => a.status === 'online').length;
    const offline = agents.filter(a => a.status !== 'online').length;
    const eps     = agents.reduce((s, a) => s + (a.eps||0), 0);

    _set('stat-total',  agents.length);
    _set('stat-online', online);
    _set('stat-offline',offline);
    _set('stat-eps',    eps.toFixed(1));
    if (data.eventCount !== undefined) _set('stat-events', _fmt(data.eventCount));
  }

  function _set(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; }
  function _fmt(n) { return n >= 1e6 ? (n/1e6).toFixed(1)+'M' : n >= 1e3 ? (n/1e3).toFixed(1)+'K' : n; }

  /* ── Live stream ─────────────────────────────────────── */
  let _livePaused = false;
  let _liveBuf = [];

  function _appendLive(events) {
    if (_livePaused) return;
    const feed = document.getElementById('live-feed');
    if (!feed) return;
    const frag = document.createDocumentFragment();
    (Array.isArray(events) ? events : [events]).slice(-20).forEach(ev => {
      const row = document.createElement('div');
      row.style.cssText = 'border-bottom:1px solid var(--border);padding:4px 0;line-height:1.5';
      const ts   = ev.timestamp ? new Date(ev.timestamp).toLocaleTimeString() : new Date().toLocaleTimeString();
      const sev  = ev.severity || 'info';
      const col  = _sev(sev);
      row.innerHTML =
        `<span style="color:var(--muted)">${ts}</span> ` +
        `<span style="color:${col};min-width:60px;display:inline-block">[${sev.toUpperCase()}]</span> ` +
        `<span style="color:var(--accent)">${ev.host||'?'}</span> ` +
        `<span style="color:var(--fg-dim)">${ev.event_type||'Event'}</span> — ` +
        `<span>${(ev.message||'').substring(0,120)}</span>`;
      frag.appendChild(row);
    });
    feed.insertBefore(frag, feed.firstChild);
    // Keep at most 200 rows
    while (feed.children.length > 200) feed.removeChild(feed.lastChild);
  }

  /* ── WebSocket ───────────────────────────────────────── */
  function _connectWS(cfg) {
    WSClient.connect(cfg.url);

    WSClient.on('connected', () => {
      const badge = document.getElementById('ws-badge');
      if (badge) { badge.textContent = 'Live'; badge.className = 'badge badge-online'; }
      const st = document.getElementById('live-status');
      if (st) st.textContent = `Connected to ${cfg.url}`;
    });

    WSClient.on('disconnected', () => {
      const badge = document.getElementById('ws-badge');
      if (badge) { badge.textContent = 'Disconnected'; badge.className = 'badge badge-offline'; }
    });

    WSClient.on('message', msg => {
      if (!msg || !msg.type) return;
      switch (msg.type) {
        case 'init':
          if (msg.payload?.agents) {
            _agents = msg.payload.agents;
            _renderAgentTable();
          }
          if (msg.payload?.stats) _updateStats(msg.payload.stats);
          if (msg.payload?.recent) _appendLive(msg.payload.recent.slice(-50));
          break;
        case 'events':
          _appendLive(msg.payload || []);
          break;
        case 'agent_update':
          if (msg.payload) {
            const idx = _agents.findIndex(a => a.id === msg.payload.id);
            if (idx >= 0) _agents[idx] = msg.payload;
            else _agents.push(msg.payload);
            _renderAgentTable();
          }
          break;
        case 'alert':
          if (App?.toast) App.toast(msg.payload?.message || 'Alert received', 'warning');
          break;
      }
    });
  }

  /* ── Server config modal ─────────────────────────────── */
  function showServerModal() {
    const cfg = _loadConfig();
    App.showModal('Configure Collector Server', `
      <div style="display:flex;flex-direction:column;gap:16px">
        <div class="form-group">
          <label class="form-label">Server URL</label>
          <input class="form-input" id="m-server-url" type="url"
            placeholder="http://192.168.1.100:8765"
            value="${cfg.url||''}">
          <div style="font-size:11px;color:var(--muted);margin-top:4px">
            URL of the FortiSIEM collector server (server/server.js)
          </div>
        </div>
        <div class="form-group">
          <label class="form-label">API Key</label>
          <input class="form-input" id="m-server-key" type="text"
            placeholder="fortisiem-changeme"
            value="${cfg.apiKey||'fortisiem-changeme'}">
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="AgentsView.saveServer()">Connect</button>
        </div>
      </div>
    `);
  }

  function saveServer() {
    const url    = document.getElementById('m-server-url')?.value?.trim();
    const apiKey = document.getElementById('m-server-key')?.value?.trim();
    if (!url) { App.toast('Server URL is required', 'error'); return; }
    _saveConfig({ url, apiKey });
    SIEM_DATA.configure(url, apiKey);  // sync global data layer
    App.closeModal();
    document.getElementById('server-banner')?.style.setProperty('display','none');
    WSClient.disconnect();
    _connectWS({ url, apiKey });
    App._connectWS();  // also reconnect App-level WS
    _fetchAgents();
    _fetchStats().then(_updateStats);
    App.toast('Connecting to ' + url, 'success');
  }

  /* ── Agent detail modal ──────────────────────────────── */
  function showAgentDetail(id) {
    const a = _agents.find(x => x.id === id);
    if (!a) return;
    const sources = Array.isArray(a.log_sources) ? a.log_sources.join(', ') : '—';
    App.showModal(`Agent: ${a.name||id}`, `
      <div style="display:grid;grid-template-columns:120px 1fr;gap:8px 16px;font-size:13px">
        <span style="color:var(--muted)">Agent ID</span>    <code>${a.id}</code>
        <span style="color:var(--muted)">Status</span>      <span>${_statusDot(a.status)} ${a.status||'unknown'}</span>
        <span style="color:var(--muted)">Hostname</span>    <span>${a.hostname||'—'}</span>
        <span style="color:var(--muted)">IP Address</span>  <span>${a.ip||'—'}</span>
        <span style="color:var(--muted)">OS</span>          <span>${a.os||'—'} ${a.osVersion||''}</span>
        <span style="color:var(--muted)">Version</span>     <span>${a.version||'—'}</span>
        <span style="color:var(--muted)">Org</span>         <span>${a.org||'Default'}</span>
        <span style="color:var(--muted)">EPS</span>         <span>${a.eps||0}</span>
        <span style="color:var(--muted)">Log Sources</span> <span>${sources}</span>
        <span style="color:var(--muted)">Registered</span>  <span>${a.registeredAt ? new Date(a.registeredAt).toLocaleString() : '—'}</span>
        <span style="color:var(--muted)">Last Seen</span>   <span>${_ago(a.lastSeen)}</span>
      </div>
      <div style="margin-top:16px;display:flex;gap:8px;justify-content:flex-end">
        <button class="btn btn-ghost" onclick="App.closeModal()">Close</button>
        <button class="btn btn-danger" onclick="AgentsView.removeAgent('${id}');App.closeModal()">Remove Agent</button>
      </div>
    `);
  }

  /* ── Remove agent ────────────────────────────────────── */
  async function removeAgent(id) {
    const cfg = _loadConfig();
    if (!cfg.url) return;
    try {
      const r = await fetch(`${cfg.url}/api/agents/${id}`, {
        method: 'DELETE',
        headers: { 'X-API-Key': cfg.apiKey }
      });
      if (r.ok) {
        _agents = _agents.filter(a => a.id !== id);
        _renderAgentTable();
        App.toast('Agent removed', 'success');
      }
    } catch(e) {
      App.toast('Remove failed: ' + e.message, 'error');
    }
  }

  /* ── Filter ──────────────────────────────────────────── */
  function filterTable(q) {
    q = q.toLowerCase();
    document.querySelectorAll('#agents-tbody tr').forEach(tr => {
      tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
  }

  /* ── Tab switch ──────────────────────────────────────── */
  function switchTab(id, btn) {
    document.querySelectorAll('.tab-content').forEach(t => t.style.display = 'none');
    document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
    const el = document.getElementById(id);
    if (el) el.style.display = '';
    if (btn) btn.classList.add('active');
  }

  function togglePause(v) { _livePaused = v; }
  function clearLive() {
    const feed = document.getElementById('live-feed');
    if (feed) feed.innerHTML = '';
  }

  function refresh() { _fetchAgents(); _fetchStats().then(_updateStats); }

  async function saveSettings() {
    const url    = document.getElementById('set-url')?.value?.trim();
    const apiKey = document.getElementById('set-key')?.value?.trim();
    const retDays= parseInt(document.getElementById('set-retention')?.value || '7');
    const status = document.getElementById('set-status');

    if (!url) { if (status) status.textContent = 'Server URL is required'; return; }

    // Save connection config locally
    _saveConfig({ url, apiKey });
    SIEM_DATA.configure(url, apiKey);
    WSClient.disconnect();
    _connectWS({ url, apiKey });
    document.getElementById('server-banner')?.style.setProperty('display','none');

    // Push retention setting to server
    try {
      const r = await fetch(`${url}/api/config`, {
        method: 'PUT',
        headers: { 'Content-Type':'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify({ retention_days: retDays }),
      });
      const data = await r.json();
      if (status) status.textContent = `✓ Saved — retention set to ${data.config?.retention_days || retDays} days`;
      App.toast('Settings saved');
    } catch (e) {
      if (status) status.textContent = 'Connection saved locally. Server unreachable: ' + e.message;
      App.toast('Local config saved (server offline)', 'warning');
    }
  }

  async function loadSettings() {
    const cfg = _loadConfig();
    if (!cfg.url) { App.toast('Configure server URL first', 'warning'); return; }
    try {
      const r = await fetch(`${cfg.url}/api/config`, {
        headers: { 'X-API-Key': cfg.apiKey || 'fortisiem-changeme' }
      });
      const data = await r.json();
      const retEl  = document.getElementById('set-retention');
      const retVal = document.getElementById('ret-val');
      if (retEl && data.retention_days) {
        retEl.value = data.retention_days;
        if (retVal) retVal.textContent = data.retention_days;
      }
      const status = document.getElementById('set-status');
      if (status) status.textContent = `Loaded from server: retention=${data.retention_days}d, syslog port=${data.syslog_port}`;
    } catch (e) {
      App.toast('Could not reach server: ' + e.message, 'error');
    }
  }

  /* ── Deploy guide HTML ───────────────────────────────── */
  function _deployGuideHtml() {
    const cfg = _loadConfig();
    const url = cfg.url || 'http://YOUR_SIEM_SERVER:8765';
    const key = cfg.apiKey || 'fortisiem-changeme';
    return `
      <div style="max-width:740px">
        <h3 style="color:var(--accent);margin:0 0 4px">Step 1 — Start the Collector Server</h3>
        <p style="color:var(--muted);font-size:13px">Run on your SIEM server (Node.js 18+ required):</p>
        <pre class="code-block">cd dashboard/server
npm install
node server.js</pre>

        <h3 style="color:var(--accent);margin:20px 0 4px">Step 2 — Linux Agent</h3>
        <p style="color:var(--muted);font-size:13px">On each Linux host to monitor:</p>
        <pre class="code-block"># Copy agents/linux/ to the target host, then:
sudo bash install.sh \\
  --server ${url} \\
  --api-key ${key}</pre>
        <p style="color:var(--muted);font-size:13px">Or run manually (no install):</p>
        <pre class="code-block">pip3 install --upgrade pip   # no external deps required
# Edit config.json: set server URL and API key
python3 fortisiem-agent.py --test    # verify parsers
python3 fortisiem-agent.py           # run agent</pre>

        <h3 style="color:var(--accent);margin:20px 0 4px">Step 3 — Windows Agent</h3>
        <p style="color:var(--muted);font-size:13px">On each Windows host (PowerShell 5.1+ as Administrator):</p>
        <pre class="code-block"># Copy agents/windows/ to C:\\FortiSIEM-Agent\\ then:
.\\install.ps1 -ServerUrl ${url} -ApiKey ${key}

# Or run manually:
.\\fortisiem-agent.ps1 -Test         # verify
.\\fortisiem-agent.ps1               # run agent</pre>

        <h3 style="color:var(--accent);margin:20px 0 4px">Step 4 — Verify</h3>
        <pre class="code-block"># Check server API (replace URL and key):
curl -H "X-API-Key: ${key}" ${url}/api/agents
curl -H "X-API-Key: ${key}" ${url}/api/stats</pre>

        <div style="background:rgba(224,92,0,0.08);border:1px solid rgba(224,92,0,0.3);
                    border-radius:6px;padding:12px 16px;margin-top:20px;font-size:12px">
          <strong style="color:var(--accent)">Security note:</strong>
          <span style="color:var(--muted)"> Change the default API key in
          <code>server/server.js</code> (CONFIG.apiKey) and update all agent
          config.json files before deploying to production. Enable TLS by
          placing the server behind nginx with a valid certificate.</span>
        </div>
      </div>
    `;
  }

  /* ── Inline styles ───────────────────────────────────── */
  function _applyStyles() {
    if (document.getElementById('agents-view-style')) return;
    const s = document.createElement('style');
    s.id = 'agents-view-style';
    s.textContent = `
      .server-banner {
        display:flex; align-items:center; gap:16px;
        background:rgba(224,92,0,.08); border:1px solid rgba(224,92,0,.3);
        border-radius:8px; padding:16px 20px; margin-bottom:20px;
      }
      .server-banner p { margin:2px 0 0; font-size:12px; color:var(--muted); }
      .banner-icon { color:var(--accent); flex-shrink:0; }
      .agents-stats { display:grid; grid-template-columns:repeat(5,1fr); gap:12px; margin-bottom:20px; }
      .agents-stats .stat-card { background:var(--bg-card); border:1px solid var(--border);
        border-radius:8px; padding:14px 16px; text-align:center; }
      .agents-stats .stat-val { font-size:24px; font-weight:700; font-variant-numeric:tabular-nums; }
      .agents-stats .stat-lbl { font-size:11px; color:var(--muted); margin-top:2px; }
      .status-dot { display:inline-block; width:8px; height:8px; border-radius:50%;
        vertical-align:middle; margin-right:4px; }
      .badge-online  { background:rgba(0,212,160,.15); color:var(--low); }
      .badge-offline { background:rgba(120,120,120,.15); color:var(--muted); }
      .code-block { background:var(--bg-base); border:1px solid var(--border); border-radius:6px;
        padding:12px 14px; font-family:'JetBrains Mono',monospace; font-size:12px;
        line-height:1.6; overflow-x:auto; white-space:pre; color:var(--fg); }
      @media (max-width:700px) { .agents-stats { grid-template-columns:repeat(2,1fr); } }
    `;
    document.head.appendChild(s);
  }

  /* ── SSH Sources ─────────────────────────────────────── */
  let _sshCollectors = [];

  async function _fetchSSH() {
    try {
      const r = await SIEM_DATA.apiFetch('/api/ssh-collectors');
      _sshCollectors = r.collectors || [];
    } catch { _sshCollectors = []; }
    _renderSSH();
  }

  function _renderSSH() {
    const el = document.getElementById('ssh-list');
    if (!el) return;

    if (!_sshCollectors.length) {
      el.innerHTML = `
        <div style="padding:48px;text-align:center;border:1px dashed var(--border);border-radius:8px">
          <div style="font-size:32px;margin-bottom:12px">🖥</div>
          <div style="font-weight:600;margin-bottom:6px">No SSH sources yet</div>
          <div style="color:var(--muted);font-size:13px;margin-bottom:16px">Add your on-prem server to stream its logs here.</div>
          <button class="btn btn-primary" onclick="AgentsView.showAddSSH()">Add SSH Source</button>
        </div>`;
      return;
    }

    el.innerHTML = _sshCollectors.map(c => {
      const statusColor = c.status === 'connected' ? 'var(--low)' : c.status === 'connecting' ? 'var(--medium)' : 'var(--muted)';
      const statusDot   = `<span style="display:inline-block;width:8px;height:8px;border-radius:50%;background:${statusColor};margin-right:6px"></span>`;
      const linesIn     = (c.lines_in || 0).toLocaleString();
      const lastEv      = c.last_event ? new Date(c.last_event).toLocaleTimeString() : '—';
      const errMsg      = c.error ? `<div style="font-size:11px;color:var(--critical);margin-top:4px;font-family:monospace">${c.error.slice(0,120)}</div>` : '';
      return `
        <div style="background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:12px;display:flex;align-items:center;gap:16px">
          <div style="width:40px;height:40px;border-radius:8px;background:var(--bg-base);display:flex;align-items:center;justify-content:center;flex-shrink:0">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="var(--accent)" stroke-width="1.5">
              <rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/>
            </svg>
          </div>
          <div style="flex:1;min-width:0">
            <div style="font-weight:600;font-size:14px">${c.hostname || c.host}</div>
            <div style="font-size:12px;color:var(--muted);font-family:monospace">${c.user}@${c.host}</div>
            <div style="font-size:12px;margin-top:4px">${statusDot}<span style="color:${statusColor}">${c.status || 'unknown'}</span> · ${linesIn} lines · last event: ${lastEv}</div>
            ${errMsg}
          </div>
          <div style="display:flex;gap:8px;flex-shrink:0">
            <button class="btn btn-sm btn-ghost" onclick="AgentsView.toggleSSH('${c.id}',${c.enabled !== false})"
              title="${c.enabled !== false ? 'Pause' : 'Resume'}">
              ${c.enabled !== false ? '⏸ Pause' : '▶ Resume'}
            </button>
            <button class="btn btn-sm btn-ghost" style="color:var(--critical)" onclick="AgentsView.removeSSH('${c.id}')">Remove</button>
          </div>
        </div>`;
    }).join('');
  }

  function showAddSSH() {
    App.showModal('Add SSH Log Source', `
      <div style="display:flex;flex-direction:column;gap:14px">
        <p style="color:var(--muted);font-size:13px;margin:0">
          Logs are collected read-only via SSH — no changes are made to the remote server.
        </p>
        <div class="form-group">
          <label class="form-label">Host / IP <span style="color:var(--critical)">*</span></label>
          <input class="form-input" id="ssh-host" placeholder="100.84.100.79 or hostname" value="">
        </div>
        <div class="form-group">
          <label class="form-label">SSH Username <span style="color:var(--critical)">*</span></label>
          <input class="form-input" id="ssh-user" placeholder="lotus_dev" value="">
        </div>
        <div class="form-group">
          <label class="form-label">Display Name</label>
          <input class="form-input" id="ssh-name" placeholder="lotusdev (optional)">
        </div>
        <div class="form-group">
          <label style="display:flex;align-items:center;gap:10px;cursor:pointer;font-size:13px">
            <input type="checkbox" id="ssh-docker" checked style="width:16px;height:16px">
            <span>Collect Docker container logs &amp; events</span>
          </label>
          <div style="font-size:11px;color:var(--muted);margin-top:4px;margin-left:26px">
            Streams docker logs + lifecycle events from all running containers. Read-only, no agent installed.
          </div>
        </div>
        <div style="font-size:12px;color:var(--muted)">
          Requires your public key already authorised on the remote server.<br>
          System logs: journalctl + syslog, auth.log, kern.log, fail2ban.log
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="AgentsView.saveSSH()">Add Source</button>
        </div>
      </div>
    `);
  }

  async function saveSSH() {
    const host   = document.getElementById('ssh-host')?.value?.trim();
    const user   = document.getElementById('ssh-user')?.value?.trim();
    const name   = document.getElementById('ssh-name')?.value?.trim();
    const docker = document.getElementById('ssh-docker')?.checked !== false;
    if (!host || !user) { App.toast('Host and username are required', 'error'); return; }
    try {
      await SIEM_DATA.apiFetch('/api/ssh-collectors', {
        method: 'POST',
        body: JSON.stringify({ host, user, hostname: name || host, docker_enabled: docker }),
      });
      App.closeModal();
      App.toast(`SSH source ${host} added — connecting…`, 'success');
      await _fetchSSH();
    } catch (e) {
      App.toast('Failed to add SSH source: ' + e.message, 'error');
    }
  }

  async function toggleSSH(id, currentlyEnabled) {
    try {
      await SIEM_DATA.apiFetch(`/api/ssh-collectors/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled: !currentlyEnabled }),
      });
      await _fetchSSH();
    } catch (e) {
      App.toast('Failed to update SSH source', 'error');
    }
  }

  async function removeSSH(id) {
    if (!confirm('Remove this SSH log source?')) return;
    try {
      await SIEM_DATA.apiFetch(`/api/ssh-collectors/${id}`, { method: 'DELETE' });
      App.toast('SSH source removed', 'success');
      await _fetchSSH();
    } catch (e) {
      App.toast('Failed to remove SSH source', 'error');
    }
  }

  /* ── Mount / unmount ─────────────────────────────────── */
  function mount(parent) {
    _parent = parent;
    _applyStyles();

    const cfg = _loadConfig();
    if (cfg.url) _connectWS(cfg);

    // Hide banner if already configured
    if (cfg.url) {
      const banner = document.getElementById('server-banner');
      if (banner) banner.style.display = 'none';
    }

    // Initial data load
    _fetchAgents();
    _fetchStats().then(_updateStats);

    // Periodic refresh
    clearInterval(_interval);
    _interval = setInterval(() => { _fetchAgents(); _fetchStats().then(_updateStats); }, 15000);

    // SSH sources
    clearInterval(_sshInterval);
    _fetchSSH();
    _sshInterval = setInterval(_fetchSSH, 10000);
  }

  function unmount() {
    clearInterval(_interval);
    clearInterval(_sshInterval);
    WSClient.disconnect();
  }

  return {
    render, mount, unmount,
    showServerModal, saveServer,
    showAgentDetail, removeAgent,
    filterTable, switchTab,
    togglePause, clearLive, refresh,
    saveSettings, loadSettings,
    showAddSSH, saveSSH, toggleSSH, removeSSH,
    WSClient,
  };
})();
