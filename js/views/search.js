/* =============================================
   FortiSIEM Pro — Log Search View
   ============================================= */

const SearchView = {
  results: [],
  _totalResults: 0,
  _elapsed: '0',
  _offset: 0,
  _pageSize: 200,
  query: '',
  selected: null,
  _sources: [],        // loaded from /api/sources
  _hostFilter: '',     // '' = all hosts
  _activeParams: null, // last executed query params — live events checked against this
  savedSearches: [
    // Auth
    { name: 'Auth Failures',          query: 'event_type="Authentication Failure"',          icon: '🔑', group: 'AUTH' },
    { name: 'Auth Success',           query: 'event_type="Authentication Success"',           icon: '✅', group: 'AUTH' },
    { name: 'Privilege Escalation',   query: 'event_type="Privilege Use (sudo)"',             icon: '⬆️', group: 'AUTH' },
    // Docker
    { name: 'Docker All Events',      query: 'process="dockerd"',                            icon: '🐳', group: 'DOCKER' },
    { name: 'Container Restarts',     query: 'event_type="Docker Container Restart"',         icon: '🔄', group: 'DOCKER' },
    { name: 'Container Crashes',      query: 'event_type="Docker Container Crash"',           icon: '💥', group: 'DOCKER' },
    { name: 'Docker Errors',          query: 'event_type="Docker Error"',                     icon: '❌', group: 'DOCKER' },
    { name: 'Containerd Events',      query: 'process="containerd"',                         icon: '📦', group: 'DOCKER' },
    // Abnormal
    { name: 'All Critical',           query: 'severity="critical"',                           icon: '🔴', group: 'ABNORMAL' },
    { name: 'All High Severity',      query: 'severity="high"',                               icon: '🟠', group: 'ABNORMAL' },
    { name: 'AppArmor Denials',       query: 'event_type="AppArmor Denial"',                  icon: '🛡️', group: 'ABNORMAL' },
    { name: 'Kernel Events',          query: 'event_type="Kernel Event"',                     icon: '⚙️', group: 'ABNORMAL' },
    { name: 'System Errors',          query: 'event_type="System Error"',                     icon: '⚠️', group: 'ABNORMAL' },
    { name: 'OOM / Segfault',         query: 'event_type="OOM Kill" severity="critical"',     icon: '💀', group: 'ABNORMAL' },
    // Network
    { name: 'SSH Events',             query: 'event_type="SSH Event"',                        icon: '🔌', group: 'NETWORK' },
    { name: 'IP Banned',              query: 'event_type="IP Banned"',                        icon: '🚫', group: 'NETWORK' },
    { name: 'Network Events',         query: 'event_type="Network Event"',                    icon: '🌐', group: 'NETWORK' },
  ],

  render() {
    return `
    <div class="view" style="padding:0;display:flex;flex-direction:column;height:100%">
      <!-- Header -->
      <div style="padding:12px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;align-items:center;gap:12px;flex-wrap:wrap">
        <div style="flex:1;min-width:0">
          <div class="view-title" style="margin:0">Log Search</div>
          <div class="view-subtitle" style="margin:0">Real-time and historical query across all data sources</div>
        </div>
        <span class="badge-pill" id="searchStats" style="font-size:11px;color:var(--fg-muted)"></span>
      </div>

      <!-- Query Bar -->
      <div style="padding:10px 16px;background:var(--bg-elevated);border-bottom:1px solid var(--border)">
        <div style="display:flex;gap:8px;margin-bottom:8px">
          <textarea id="searchQuery" rows="2" style="
            flex:1;min-width:0;font-family:var(--font-mono);font-size:12px;
            background:var(--bg-base);border:1px solid var(--border);border-radius:6px;
            color:var(--fg-primary);padding:8px 12px;resize:vertical;
            outline:none;line-height:1.5;transition:border 0.15s
          " placeholder='event_type="Authentication Failure" AND severity="high"
host="lotusdev" AND user="root"'
          onfocus="this.style.borderColor='var(--accent)'"
          onblur="this.style.borderColor='var(--border)'"
          onkeydown="if(e.ctrlKey&&e.key==='Enter'){SearchView.runQuery()}">${this.query}</textarea>
        </div>
        <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap">
          <button id="runQueryBtn" onclick="SearchView.runQuery()" style="
            background:rgba(0,200,255,0.12);color:var(--accent);border:1px solid rgba(0,200,255,0.4);
            border-radius:5px;padding:6px 14px;font-size:12px;font-weight:600;cursor:pointer;
            display:flex;align-items:center;gap:6px;white-space:nowrap
          ">▶ Run Query</button>
          <button onclick="SearchView.saveCurrentSearch()" style="
            background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
            border-radius:5px;padding:6px 12px;font-size:12px;cursor:pointer
          ">💾 Save</button>
          <button onclick="SearchView.clearQuery()" style="
            background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
            border-radius:5px;padding:6px 12px;font-size:12px;cursor:pointer
          ">✕ Clear</button>

          <!-- Host selector -->
          <div style="position:relative">
            <select id="hostFilter" onchange="SearchView._onHostChange(this.value)" style="
              background:var(--bg-base);color:var(--fg-primary);border:1px solid var(--border);
              border-radius:5px;padding:5px 28px 5px 8px;font-size:12px;cursor:pointer;
              appearance:none;min-width:120px
            ">
              <option value="">🌐 All Hosts</option>
              ${this._sources.map(s => {
                const dot = s.status === 'connected' || s.status === 'online' ? '🟢' : '🔴';
                return `<option value="${_esc(s.hostnames[0]||s.label)}" ${this._hostFilter === (s.hostnames[0]||s.label) ? 'selected' : ''}>
                  ${dot} ${_esc(s.label)}
                </option>`;
              }).join('')}
            </select>
            <span style="position:absolute;right:8px;top:50%;transform:translateY(-50%);pointer-events:none;font-size:10px;color:var(--fg-muted)">▾</span>
          </div>

          <select id="timeRangeSearch" style="
            background:var(--bg-base);color:var(--fg-primary);border:1px solid var(--border);
            border-radius:5px;padding:5px 8px;font-size:12px;cursor:pointer
          ">
            <option value="15m">Last 15 Min</option>
            <option value="1h">Last 1 Hour</option>
            <option value="6h">Last 6 Hours</option>
            <option value="24h" selected>Last 24 Hours</option>
            <option value="7d">Last 7 Days</option>
          </select>

          <span style="font-size:11px;color:var(--fg-muted);margin-left:auto" id="queryHint">Ctrl+Enter to run</span>
        </div>
        <!-- Quick field tokens -->
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
          ${['event_type','severity','host','user','src_ip','process','source_ip'].map(f => `
            <span onclick="SearchView.insertField('${f}')" style="
              font-family:var(--font-mono);font-size:10px;color:var(--accent);
              background:var(--accent-dim);border:1px solid rgba(0,200,255,0.2);
              border-radius:3px;padding:2px 7px;cursor:pointer;user-select:none
            " title="Insert field">${f}</span>`).join('')}
        </div>
      </div>

      <div style="display:flex;flex:1;overflow:hidden;min-height:0">
        <!-- Sidebar: saved searches -->
        <div id="searchSidebar" style="
          width:200px;flex-shrink:0;border-right:1px solid var(--border);
          overflow-y:auto;background:var(--bg-surface);display:flex;flex-direction:column
        ">
          ${this._renderSidebar()}
        </div>

        <!-- Results panel -->
        <div style="flex:1;display:flex;flex-direction:column;overflow:hidden;min-width:0">
          <div style="flex:1;overflow-y:auto" id="searchResultsWrap">
            ${this._renderResults()}
          </div>
        </div>
      </div>

      <!-- Modal backdrop (save search) -->
      <div id="srchModalBg" style="display:none;position:fixed;inset:0;background:rgba(0,0,0,0.6);z-index:200;align-items:center;justify-content:center" onclick="if(event.target===this)SearchView._closeSaveModal()">
        <div style="background:var(--bg-elevated);border:1px solid var(--border);border-radius:10px;padding:20px;width:360px;max-width:90vw" onclick="event.stopPropagation()">
          <div style="font-weight:600;font-size:14px;margin-bottom:12px">Save Search</div>
          <div style="margin-bottom:10px">
            <label style="font-size:11px;color:var(--fg-muted);display:block;margin-bottom:4px">Name</label>
            <input id="srchSaveName" style="
              width:100%;box-sizing:border-box;background:var(--bg-base);
              border:1px solid var(--border);border-radius:5px;color:var(--fg-primary);
              padding:7px 10px;font-size:12px;outline:none
            " placeholder="My Search">
          </div>
          <div style="margin-bottom:14px">
            <label style="font-size:11px;color:var(--fg-muted);display:block;margin-bottom:4px">Query</label>
            <div id="srchSaveQuery" style="
              font-family:var(--font-mono);font-size:11px;color:var(--fg-secondary);
              background:var(--bg-base);border:1px solid var(--border);border-radius:5px;
              padding:6px 10px;word-break:break-all;max-height:80px;overflow-y:auto
            "></div>
          </div>
          <div style="display:flex;gap:8px;justify-content:flex-end">
            <button onclick="SearchView._closeSaveModal()" style="
              background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
              border-radius:5px;padding:6px 14px;font-size:12px;cursor:pointer
            ">Cancel</button>
            <button onclick="SearchView._doSave()" style="
              background:rgba(0,200,255,0.12);color:var(--accent);border:1px solid rgba(0,200,255,0.4);
              border-radius:5px;padding:6px 14px;font-size:12px;font-weight:600;cursor:pointer
            ">Save</button>
          </div>
        </div>
      </div>
    </div>`;
  },

  async mount() {
    if (!SIEM_DATA.serverUrl) {
      const el = document.getElementById('searchResultsWrap');
      if (el) el.innerHTML = this._emptyState('📡', 'No Server Connected', '<button onclick="App._showSetupBanner()" style="background:var(--accent);color:#fff;border:none;border-radius:5px;padding:5px 14px;font-size:12px;cursor:pointer;margin-top:8px">Connect Server</button>');
      return;
    }
    // Load sources for host selector
    await this._loadSources();
    // If there's an active query from a previous visit, re-run it
    if (this.query) {
      this.runQuery();
    } else {
      // Show prompt instead of loading all events
      const wrap = document.getElementById('searchResultsWrap');
      if (wrap) wrap.innerHTML = this._emptyState('🔍', 'Run a Query', 'Enter a query above or click a saved search on the left to filter logs');
    }
  },

  async _loadSources() {
    try {
      const resp = await SIEM_DATA.apiFetch('/api/sources');
      this._sources = resp.sources || [];
      // Rebuild host dropdown with live data
      const sel = document.getElementById('hostFilter');
      if (sel) {
        const opts = this._sources.map(s => {
          const dot = s.status === 'connected' || s.status === 'online' ? '🟢' : '🔴';
          return `<option value="${_esc(s.hostnames[0]||s.label)}" ${this._hostFilter === (s.hostnames[0]||s.label) ? 'selected' : ''}>${dot} ${_esc(s.label)}</option>`;
        }).join('');
        sel.innerHTML = `<option value="">🌐 All Hosts</option>${opts}`;
      }
    } catch {}
  },

  _onHostChange(val) {
    this._hostFilter = val;
    this.selected = null;
    // Show which host is active
    const hint = document.getElementById('queryHint');
    if (hint) hint.textContent = val ? `Scoped to: ${val}` : 'Ctrl+Enter to run';
    // Re-run current query scoped to new host
    this.runQuery();
  },

  // ── Time range helper ────────────────────────────────────────
  _timeRange() {
    const sel = document.getElementById('timeRangeSearch')?.value || '24h';
    const now = Date.now();
    const map = { '15m': 15*60*1000, '1h': 3600*1000, '6h': 6*3600*1000, '24h': 24*3600*1000, '7d': 7*24*3600*1000 };
    const ms  = map[sel] || 24*3600*1000;
    return {
      from: new Date(now - ms).toISOString(),
      to:   new Date(now).toISOString(),
    };
  },

  // ── Query parser ─────────────────────────────────────────────
  _parseQuery(q) {
    const params = {};

    // Extract all key="value" or key=value tokens robustly
    const fieldMap = {};
    // Quoted values: key="multi word value" or key='value'
    q.replace(/(\w+)\s*=\s*"([^"]*)"/gi, (_, k, v) => { fieldMap[k.toLowerCase()] = v; });
    q.replace(/(\w+)\s*=\s*'([^']*)'/gi, (_, k, v) => { fieldMap[k.toLowerCase()] = v; });
    // Unquoted values: key=word (no spaces)
    q.replace(/(\w+)\s*=\s*([^\s"'][^\s]*)/gi, (_, k, v) => {
      if (!fieldMap[k.toLowerCase()]) fieldMap[k.toLowerCase()] = v;
    });

    if (fieldMap.event_type)  params.event_type = fieldMap.event_type;
    if (fieldMap.severity)    params.severity   = fieldMap.severity.toLowerCase();
    if (fieldMap.host)        params.host       = fieldMap.host;
    if (fieldMap.process)     params.search     = fieldMap.process; // process → search field
    if (fieldMap.user)        params.search     = params.search || fieldMap.user;
    if (fieldMap.source_ip)   params.search     = params.search || fieldMap.source_ip;
    if (fieldMap.src_ip)      params.search     = params.search || fieldMap.src_ip;

    // Free-text: strip all field=value tokens, use leftover words
    const freeText = q
      .replace(/\w+\s*=\s*"[^"]*"/gi, '')
      .replace(/\w+\s*=\s*'[^']*'/gi, '')
      .replace(/\w+\s*=\s*\S+/gi, '')
      .replace(/\b(AND|OR|NOT)\b/gi, '')
      .replace(/\s+/g, ' ').trim();
    if (freeText && !params.search) params.search = freeText;

    return params;
  },

  // ── Fetch ───────────────────────────────────────────────────
  async _execFetch(extraParams = {}) {
    if (!SIEM_DATA.serverUrl) return;
    const wrap = document.getElementById('searchResultsWrap');
    if (wrap) wrap.innerHTML = this._emptyState('⏳', 'Running Query…', '');

    // Remember what we're filtering by so live events can be checked
    this._activeParams = extraParams;

    const t0 = performance.now();
    try {
      const resp = await SIEM_DATA.fetchEvents({ limit: this._pageSize, ...extraParams });
      this.results       = resp.events || [];
      this._totalResults = resp.total  || 0;
      this._elapsed      = ((performance.now() - t0) / 1000).toFixed(3);
      this._offset       = 0;
      if (wrap) wrap.innerHTML = this._renderResults();
      this._updateStats();
    } catch (e) {
      if (wrap) wrap.innerHTML = this._emptyState('⚠️', 'Query Failed', `<span style="font-size:11px;color:var(--critical)">${_esc(e.message)}</span>`);
    }
  },

  async runQuery() {
    const q   = document.getElementById('searchQuery')?.value?.trim();
    this.selected = null;

    const btn = document.getElementById('runQueryBtn');
    if (btn) { btn.disabled = true; btn.textContent = '⏳ Running…'; }

    const timeParams  = this._timeRange();
    const queryParams = q ? this._parseQuery(q) : {};
    if (q) this.query = q;

    // Host filter: query string host= takes priority over dropdown
    const hostFromQuery = queryParams.host;
    const hostParam     = hostFromQuery || this._hostFilter || '';
    if (hostParam) queryParams.host = hostParam;

    await this._execFetch({ ...queryParams, ...timeParams });

    if (btn) { btn.disabled = false; btn.innerHTML = '▶ Run Query'; }

    const total = this._totalResults;
    App.toast(`${total.toLocaleString()} result${total !== 1 ? 's' : ''} returned`, total > 0 ? 'success' : 'info');
  },

  // ── Sidebar ──────────────────────────────────────────────────
  _renderSidebar() {
    const groups = {};
    this.savedSearches.forEach((s, i) => {
      const g = s.group || 'OTHER';
      if (!groups[g]) groups[g] = [];
      groups[g].push({ ...s, i });
    });
    const groupColors = { AUTH:'var(--info)', DOCKER:'var(--accent)', ABNORMAL:'var(--critical)', NETWORK:'var(--low)', OTHER:'var(--fg-muted)' };
    return Object.entries(groups).map(([grp, items]) => `
      <div style="padding:5px 12px 3px;font-size:9px;font-weight:700;letter-spacing:1px;color:${groupColors[grp]||'var(--fg-muted)'};text-transform:uppercase;border-bottom:1px solid var(--border);margin-top:4px">${grp}</div>
      ${items.map(s => `
        <div onclick="SearchView.loadSaved(${s.i})" style="
          padding:6px 12px;border-bottom:1px solid rgba(35,43,58,0.4);cursor:pointer;transition:background 0.1s
        " onmouseover="this.style.background='var(--bg-hover)'" onmouseout="this.style.background=''">
          <div style="font-size:11px;font-weight:500;color:var(--fg-primary)">${s.icon} ${_esc(s.name)}</div>
          <div style="font-size:9px;font-family:var(--font-mono);color:var(--fg-muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;margin-top:1px">${_esc(s.query.slice(0,35))}${s.query.length > 35 ? '…' : ''}</div>
        </div>`).join('')}
    `).join('');
  },

  // ── Render results ───────────────────────────────────────────
  _renderResults() {
    if (!this.results.length) {
      return this._emptyState('🔍', 'No Results', 'Modify your query or expand the time range');
    }

    // Severity breakdown bar
    const sevCounts = {};
    this.results.forEach(e => { sevCounts[e.severity] = (sevCounts[e.severity] || 0) + 1; });
    const sevOrder = ['critical','high','medium','low','info'];
    const sevBadges = sevOrder.filter(s => sevCounts[s]).map(s =>
      `<span style="
        display:inline-flex;align-items:center;gap:4px;font-size:10px;font-weight:600;
        padding:2px 8px;border-radius:3px;border:1px solid;
        color:var(--${s});border-color:var(--${s});background:rgba(0,0,0,0.2)
      ">${s.toUpperCase()} <span style="font-weight:400">${sevCounts[s]}</span></span>`
    ).join('');

    const showing = this.results.length;
    const hasMore = this._totalResults > showing;

    return `
      <!-- Summary bar -->
      <div style="
        padding:7px 16px;border-bottom:1px solid var(--border);
        background:var(--bg-surface);display:flex;gap:10px;align-items:center;flex-wrap:wrap
      ">
        ${sevBadges}
        <span style="margin-left:auto;font-size:11px;color:var(--fg-muted)">
          Showing ${showing.toLocaleString()} of ${this._totalResults.toLocaleString()} &nbsp;·&nbsp; ${this._elapsed}s
        </span>
        <button onclick="SearchView._exportCSV()" style="
          background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
          border-radius:4px;padding:3px 10px;font-size:10px;cursor:pointer
        ">⬇ Export CSV</button>
      </div>

      <!-- Table -->
      <div style="overflow-x:auto">
        <table style="width:100%;border-collapse:collapse;font-size:12px;min-width:600px">
          <thead>
            <tr style="background:var(--bg-elevated);border-bottom:2px solid var(--border)">
              <th style="padding:7px 10px;text-align:left;font-size:10px;font-weight:700;letter-spacing:0.5px;color:var(--fg-muted);width:155px;white-space:nowrap">TIMESTAMP</th>
              <th style="padding:7px 10px;text-align:left;font-size:10px;font-weight:700;letter-spacing:0.5px;color:var(--fg-muted);width:75px">SEV</th>
              <th style="padding:7px 10px;text-align:left;font-size:10px;font-weight:700;letter-spacing:0.5px;color:var(--fg-muted)">EVENT TYPE</th>
              <th style="padding:7px 10px;text-align:left;font-size:10px;font-weight:700;letter-spacing:0.5px;color:var(--fg-muted);width:120px">SOURCE IP</th>
              <th style="padding:7px 10px;text-align:left;font-size:10px;font-weight:700;letter-spacing:0.5px;color:var(--fg-muted);width:100px">HOST</th>
              <th style="padding:7px 10px;text-align:left;font-size:10px;font-weight:700;letter-spacing:0.5px;color:var(--fg-muted)">MESSAGE</th>
            </tr>
          </thead>
          <tbody id="searchTbody">
            ${this.results.map(e => this._row(e)).join('')}
          </tbody>
        </table>
      </div>

      ${hasMore ? `
        <div style="padding:12px 16px;text-align:center;border-top:1px solid var(--border);background:var(--bg-surface)">
          <button onclick="SearchView.loadMore()" style="
            background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
            border-radius:5px;padding:6px 20px;font-size:12px;cursor:pointer
          ">Load More (${(this._totalResults - showing).toLocaleString()} remaining)</button>
        </div>` : ''}

      <!-- Event detail panel (injected here when a row is selected) -->
      <div id="searchDetail"></div>
    `;
  },

  _row(e) {
    const isSelected = this.selected === e.id;
    const ts = e.timestamp ? new Date(e.timestamp).toLocaleString('en-GB', { hour12: false }) : '—';
    return `
      <tr id="row-${_esc(e.id)}" onclick="SearchView.selectEvent('${_esc(e.id)}')" style="
        border-bottom:1px solid rgba(35,43,58,0.6);cursor:pointer;transition:background 0.1s;
        background:${isSelected ? 'var(--bg-selected)' : 'transparent'}
      " onmouseover="if('${_esc(e.id)}' !== SearchView.selected) this.style.background='var(--bg-hover)'"
         onmouseout="if('${_esc(e.id)}' !== SearchView.selected) this.style.background=''">
        <td style="padding:5px 10px;font-family:var(--font-mono);font-size:11px;color:var(--fg-muted);white-space:nowrap">${ts}</td>
        <td style="padding:5px 10px"><span class="sev sev-${e.severity||'info'}" style="font-size:10px">${e.severity||'info'}</span></td>
        <td style="padding:5px 10px;font-size:11px;color:var(--fg-secondary);white-space:nowrap">${_esc(e.event_type||'—')}</td>
        <td style="padding:5px 10px;font-family:var(--font-mono);font-size:11px;color:var(--info)">${_esc(e.source_ip||'—')}</td>
        <td style="padding:5px 10px;font-size:11px;color:var(--fg-muted)">${_esc(e.host||'—')}</td>
        <td style="padding:5px 10px;font-size:11px;color:var(--fg-primary);max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${_esc(e.message||'—')}</td>
      </tr>
      ${isSelected ? `<tr style="background:var(--bg-elevated)">
        <td colspan="6" style="padding:0">
          ${this._detail(e)}
        </td>
      </tr>` : ''}
    `;
  },

  _detail(e) {
    const fields = [
      ['Event ID',    e.id],
      ['Timestamp',   e.timestamp ? new Date(e.timestamp).toISOString() : '—'],
      ['Host',        e.host],
      ['Source IP',   e.source_ip],
      ['User',        e.user],
      ['Process',     e.process],
      ['PID',         e.pid],
      ['Log Source',  e.log_source],
      ['Event Type',  e.event_type],
      ['Severity',    e.severity],
      ['MITRE',       e.mitre],
      ['Country',     e.country],
    ].filter(([,v]) => v);

    return `
      <div style="padding:12px 16px;border-top:1px solid var(--border)">
        <div style="display:flex;gap:8px;margin-bottom:8px;flex-wrap:wrap">
          <button onclick="SearchView._raiseTicket('${_esc(e.id)}','${_esc(e.event_type||'')}');event.stopPropagation()" style="
            background:var(--accent);color:#fff;border:none;border-radius:4px;
            padding:4px 12px;font-size:11px;cursor:pointer
          ">🎫 Raise Ticket</button>
          <button onclick="SearchView._addWatchlist('${_esc(e.source_ip||'')}');event.stopPropagation()" style="
            background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
            border-radius:4px;padding:4px 12px;font-size:11px;cursor:pointer
          ">👁 Watchlist IP</button>
          <button onclick="SearchView._filterByHost('${_esc(e.host||'')}');event.stopPropagation()" style="
            background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
            border-radius:4px;padding:4px 12px;font-size:11px;cursor:pointer
          ">🔍 Filter by Host</button>
          <button onclick="SearchView._filterByType('${_esc(e.event_type||'')}');event.stopPropagation()" style="
            background:var(--bg-hover);color:var(--fg-secondary);border:1px solid var(--border);
            border-radius:4px;padding:4px 12px;font-size:11px;cursor:pointer
          ">🔍 Filter by Type</button>
          <button onclick="SearchView.selectEvent('${_esc(e.id)}');event.stopPropagation()" style="
            background:var(--bg-hover);color:var(--fg-muted);border:1px solid var(--border);
            border-radius:4px;padding:4px 12px;font-size:11px;cursor:pointer;margin-left:auto
          ">✕ Collapse</button>
        </div>
        <!-- Message -->
        ${e.message ? `<div style="
          font-size:12px;color:var(--fg-secondary);margin-bottom:8px;
          background:var(--bg-base);padding:8px 10px;border-radius:5px;
          border-left:3px solid var(--accent);line-height:1.5
        ">${_esc(e.message)}</div>` : ''}
        <!-- Fields -->
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:4px 12px;margin-bottom:8px">
          ${fields.map(([k,v]) => `
            <div style="display:flex;gap:6px;font-size:11px;padding:2px 0">
              <span style="color:var(--fg-muted);min-width:80px;flex-shrink:0">${_esc(k)}</span>
              <span style="color:var(--fg-primary);font-family:var(--font-mono);word-break:break-all">${_esc(String(v))}</span>
            </div>`).join('')}
        </div>
        <!-- Raw log -->
        ${e.raw_log ? `<div style="
          font-family:var(--font-mono);font-size:10px;color:var(--fg-muted);
          background:var(--bg-base);padding:8px 10px;border-radius:5px;
          word-break:break-all;max-height:80px;overflow-y:auto;line-height:1.4
        ">${_esc(e.raw_log)}</div>` : ''}
      </div>`;
  },

  _emptyState(icon, title, sub) {
    return `<div style="display:flex;flex-direction:column;align-items:center;justify-content:center;height:200px;gap:8px">
      <div style="font-size:32px">${icon}</div>
      <div style="font-size:14px;font-weight:600;color:var(--fg-secondary)">${title}</div>
      <div style="font-size:12px;color:var(--fg-muted);text-align:center">${sub}</div>
    </div>`;
  },

  // ── Actions ──────────────────────────────────────────────────
  selectEvent(id) {
    this.selected = this.selected === id ? null : id;
    const tbody = document.getElementById('searchTbody');
    if (tbody) {
      tbody.querySelectorAll('tr').forEach(tr => {
        const rowId = tr.id?.replace('row-', '');
        if (rowId) tr.style.background = rowId === this.selected ? 'var(--bg-selected)' : '';
      });
      const wrap = document.getElementById('searchResultsWrap');
      if (wrap) wrap.innerHTML = this._renderResults();
    }
  },

  async loadMore() {
    if (!SIEM_DATA.serverUrl || !this._activeParams) return;
    this._offset += this._pageSize;
    try {
      const resp = await SIEM_DATA.fetchEvents({
        ...this._activeParams,
        limit: this._pageSize,
        offset: this._offset,
      });
      this.results = this.results.concat(resp.events || []);
      const wrap = document.getElementById('searchResultsWrap');
      if (wrap) wrap.innerHTML = this._renderResults();
    } catch {}
  },

  loadSaved(i) {
    const s = this.savedSearches[i];
    const el = document.getElementById('searchQuery');
    if (el) el.value = s.query;
    this.query = s.query;
    this.runQuery();
  },

  insertField(f) {
    const el = document.getElementById('searchQuery');
    if (!el) return;
    const pos  = el.selectionStart;
    const cur  = el.value;
    const ins  = (cur.length && !cur.slice(0, pos).endsWith(' ')) ? ` ${f}=""` : `${f}=""`;
    el.value   = cur.slice(0, pos) + ins + cur.slice(pos);
    const newPos = pos + ins.length - 1;
    el.setSelectionRange(newPos, newPos);
    el.focus();
  },

  clearQuery() {
    const el = document.getElementById('searchQuery');
    if (el) el.value = '';
    this.query        = '';
    this.selected     = null;
    this._activeParams = null;
    this.results      = [];
    this._totalResults = 0;
    const wrap = document.getElementById('searchResultsWrap');
    if (wrap) wrap.innerHTML = this._emptyState('🔍', 'Run a Query', 'Enter a query above or click a saved search on the left to filter logs');
    this._updateStats();
  },

  saveCurrentSearch() {
    const q = document.getElementById('searchQuery')?.value?.trim();
    if (!q) { App.toast('Enter a query first', 'warning'); return; }
    const bg = document.getElementById('srchModalBg');
    if (bg) {
      bg.style.display = 'flex';
      document.getElementById('srchSaveQuery').textContent = q;
      document.getElementById('srchSaveName').value = '';
      document.getElementById('srchSaveName').focus();
    }
  },

  _closeSaveModal() {
    const bg = document.getElementById('srchModalBg');
    if (bg) bg.style.display = 'none';
  },

  _doSave() {
    const name = document.getElementById('srchSaveName')?.value?.trim() || 'Untitled';
    const q    = document.getElementById('srchSaveQuery')?.textContent || '';
    this.savedSearches.push({ name, query: q, icon: '📌' });
    this._closeSaveModal();
    App.toast(`Search "${name}" saved`);
    const sb = document.getElementById('searchSidebar');
    if (sb) sb.innerHTML = this._renderSidebar();
  },

  _updateStats() {
    const el = document.getElementById('searchStats');
    if (el) el.textContent = `${this._totalResults.toLocaleString()} events · ${this._elapsed}s`;
  },

  _raiseTicket(eventId, eventType) {
    App.nav('tickets');
    setTimeout(() => TicketsView._openCreate(eventId, eventType), 150);
  },

  _addWatchlist(ip) {
    if (ip && ip !== '—') App.toast(`${ip} added to watchlist`);
  },

  _filterByHost(host) {
    if (!host) return;
    const el = document.getElementById('searchQuery');
    if (el) el.value = `host="${host}"`;
    this.query = `host="${host}"`;
    this.runQuery();
  },

  _filterByType(type) {
    if (!type) return;
    const el = document.getElementById('searchQuery');
    if (el) el.value = `event_type="${type}"`;
    this.query = `event_type="${type}"`;
    this.runQuery();
  },

  _exportCSV() {
    if (!this.results.length) return;
    const cols = ['timestamp','severity','event_type','source_ip','host','user','process','message'];
    const rows = [cols.join(',')].concat(this.results.map(e =>
      cols.map(c => `"${String(e[c]||'').replace(/"/g,'""')}"`).join(',')
    ));
    const blob = new Blob([rows.join('\n')], { type: 'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `siem-search-${new Date().toISOString().slice(0,19).replace(/:/g,'-')}.csv`;
    a.click();
  },

  // ── Check if a live event matches the active query params ────
  _matchesActiveQuery(evt) {
    const p = this._activeParams;
    if (!p) return false; // no query has been run yet
    // event_type filter
    if (p.event_type && !(evt.event_type||'').toLowerCase().includes(p.event_type.toLowerCase())) return false;
    // severity filter
    if (p.severity && (evt.severity||'').toLowerCase() !== p.severity.toLowerCase()) return false;
    // host filter
    if (p.host && !(evt.host||'').toLowerCase().includes(p.host.toLowerCase())) return false;
    // generic search (process / user / source_ip / free-text in message)
    if (p.search) {
      const needle = p.search.toLowerCase();
      const haystack = [evt.process, evt.user, evt.source_ip, evt.message, evt.event_type]
        .map(v => (v||'').toLowerCase()).join(' ');
      if (!haystack.includes(needle)) return false;
    }
    return true;
  },

  onLive(event, data) {
    if (event === 'ws_event') {
      // Only show this live event if a query is active AND the event matches it
      if (!this._activeParams || !this._matchesActiveQuery(data)) return;

      this.results.unshift(data);
      if (this.results.length > this._pageSize) this.results.pop();
      this._totalResults++;
      this._updateStats();
      // Re-render table body only to avoid flicker
      const tbody = document.getElementById('searchTbody');
      if (tbody) tbody.innerHTML = this.results.map(e => this._row(e)).join('');
    }
  },
};
