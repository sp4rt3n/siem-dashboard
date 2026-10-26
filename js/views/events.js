/* FortiSIEM Pro — Events View (real data) */
const EventsView = {
  page:     0,
  pageSize: 50,
  total:    0,
  filters:  { search:'', severity:'', source:'', host:'' },
  _events:  [],
  _selected: null,
  _loading:  false,
  _liveBuffer: [],
  _livePaused: false,

  render() {
    return `
    <div class="view" style="padding:0;position:relative">
      <div style="padding:12px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;align-items:center;gap:12px">
        <div>
          <div class="view-title">Events</div>
          <div class="view-subtitle" id="evt-sub">Loading real-time events...</div>
        </div>
        <div class="view-actions" style="margin-left:auto">
          <button class="btn btn-secondary btn-sm" onclick="EventsView.exportCSV()">↓ Export CSV</button>
          <button class="btn btn-primary btn-sm" onclick="App.nav('search')">🔍 Search</button>
        </div>
      </div>

      <div class="filter-bar">
        <div class="search-input-wrap" style="flex:1;max-width:280px">
          <span class="search-icon">🔍</span>
          <input type="text" id="evt-search" placeholder="IP, user, host, message..."
            value="${this.filters.search}"
            oninput="EventsView._onSearch(this.value)">
        </div>
        <select class="filter-input" id="evt-sev" onchange="EventsView._onFilter('severity',this.value)">
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select class="filter-input" id="evt-src" onchange="EventsView._onFilter('source',this.value)">
          <option value="">All Sources</option>
          ${['sshd','sudo','systemd','kernel','cron','CRON','rsyslogd','NetworkManager','PAM'].map(s=>`<option>${s}</option>`).join('')}
        </select>
        <select class="filter-input" id="evt-host" onchange="EventsView._onFilter('host',this.value)">
          <option value="">All Hosts</option>
          ${(SIEM_DATA.knownHosts||[]).map(h=>`<option value="${h}" ${this.filters.host===h?'selected':''}>${h}</option>`).join('')}
        </select>
        <label style="font-size:11px;color:var(--muted);display:flex;align-items:center;gap:4px;cursor:pointer">
          <input type="checkbox" id="evt-live" checked onchange="EventsView._toggleLive(this.checked)"> Live
        </label>
        <span id="evt-count" style="font-size:11px;color:var(--muted)"></span>
      </div>

      <div style="display:grid;grid-template-columns:1fr ${this._selected?'400px':'0'};height:calc(100vh - 192px)">
        <div style="overflow-y:auto" id="evt-table-wrap">
          <table id="evtTable" style="width:100%;border-collapse:collapse">
            <thead>
              <tr>
                <th style="width:140px">Timestamp</th>
                <th style="width:80px">Severity</th>
                <th>Event Type</th>
                <th style="width:140px">Source IP</th>
                <th style="width:80px">Process</th>
                <th>User</th>
                <th style="width:110px">Host</th>
              </tr>
            </thead>
            <tbody id="evtTbody">
              <tr><td colspan="7" style="text-align:center;padding:40px;color:var(--muted)">
                ${SIEM_DATA.serverUrl ? '<span id="evt-loading">Loading events…</span>' : 'Connect a server first → Admin → Agents'}
              </td></tr>
            </tbody>
          </table>
          <div class="pagination" id="evtPag" style="padding:10px 16px"></div>
        </div>

        <div id="evtDetail" style="overflow-y:auto;background:var(--bg-surface);border-left:1px solid var(--border)">
          ${this._selected ? this._detail(this._selected) : ''}
        </div>
      </div>
    </div>`;
  },

  mount(container) {
    this._selected = null;
    this._liveBuffer = [];
    this._fetch();
    // Restore filter UI state
    const sevEl = document.getElementById('evt-sev');
    if (sevEl && this.filters.severity) sevEl.value = this.filters.severity;
    const srcEl = document.getElementById('evt-src');
    if (srcEl && this.filters.source) srcEl.value = this.filters.source;
    // Sync host filter from shared state if local isn't set
    if (!this.filters.host && SIEM_DATA.hostFilter.host) this.filters.host = SIEM_DATA.hostFilter.host;
    const hostEl = document.getElementById('evt-host');
    if (hostEl && this.filters.host) hostEl.value = this.filters.host;
  },

  unmount() {
    this._liveBuffer = [];
  },

  // Called by App for real-time events
  onLive(eventName, data) {
    if (eventName === 'ws_event' && !this._livePaused) {
      // Check if event matches current filters
      if (this.filters.severity && data.severity !== this.filters.severity) return;
      if (this.filters.source   && data.process  !== this.filters.source)   return;
      const _lh = this.filters.host || SIEM_DATA.hostFilter.host;
      if (_lh && !(data.host||'').toLowerCase().includes(_lh.toLowerCase())) return;
      if (this.filters.search) {
        const q = this.filters.search.toLowerCase();
        const match = (data.message||'').toLowerCase().includes(q) ||
                      (data.host||'').toLowerCase().includes(q)    ||
                      (data.source_ip||'').includes(q)             ||
                      (data.user||'').toLowerCase().includes(q);
        if (!match) return;
      }
      this._prependRow(data);
    }
  },

  _toggleLive(on) {
    this._livePaused = !on;
  },

  async _fetch() {
    if (!SIEM_DATA.serverUrl) return;
    this._loading = true;
    const { from, to } = TimeRange.rangeISO();
    const params = {
      limit:  this.pageSize,
      offset: this.page * this.pageSize,
      from,
      to,
    };
    if (this.filters.severity) params.severity = this.filters.severity;
    if (this.filters.source)   params.source   = this.filters.source;
    if (this.filters.search)   params.search   = this.filters.search;
    const h = this.filters.host || SIEM_DATA.hostFilter.host;
    if (h) params.host = h;

    try {
      const resp = await SIEM_DATA.fetchEvents(params);
      this._events = resp.events || [];
      this.total   = resp.total  || 0;
      this._renderTable();
      this._renderPagination();
      const sub = document.getElementById('evt-sub');
      if (sub) sub.textContent = `${this.total.toLocaleString()} total events`;
      document.getElementById('evt-count').textContent = `${this.total.toLocaleString()} events`;
    } catch (e) {
      const tbody = document.getElementById('evtTbody');
      if (tbody) tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:32px;color:var(--muted)">${e.message === 'no_server' ? 'Connect a server first' : 'Error: ' + e.message}</td></tr>`;
    } finally {
      this._loading = false;
    }
  },

  _renderTable() {
    const tbody = document.getElementById('evtTbody');
    if (!tbody) return;
    if (!this._events.length) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:40px;color:var(--muted)">No events match the current filters</td></tr>';
      return;
    }
    tbody.innerHTML = this._events.map(e => this._row(e)).join('');
  },

  _row(e) {
    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', info:'var(--muted)' };
    const col = sevColor[e.severity] || 'var(--muted)';
    const ts  = e.timestamp ? new Date(e.timestamp).toLocaleString() : '—';
    const sel = this._selected?.id === e.id;
    return `<tr class="${sel?'selected':''}" onclick="EventsView.select(${JSON.stringify(JSON.stringify(e))})" style="cursor:pointer">
      <td class="table-mono" style="font-size:11px;white-space:nowrap">${ts}</td>
      <td><span class="sev sev-${e.severity}" style="color:${col}">${e.severity}</span></td>
      <td style="font-size:11px">${e.event_type||'—'}</td>
      <td class="table-mono" style="font-size:11px">${e.source_ip||'—'}</td>
      <td style="font-size:11px;color:var(--muted)">${e.process||'—'}</td>
      <td style="font-size:11px">${e.user||'—'}</td>
      <td class="table-mono" style="font-size:11px">${e.host||'—'}</td>
    </tr>`;
  },

  _prependRow(ev) {
    const tbody = document.getElementById('evtTbody');
    if (!tbody) return;
    // Remove "no events" placeholder if present
    if (tbody.firstChild?.tagName === 'TR' && tbody.children.length === 1 &&
        tbody.firstChild.textContent.trim().startsWith('No events')) {
      tbody.innerHTML = '';
    }
    const row = document.createElement('tbody');
    row.innerHTML = this._row(ev);
    tbody.insertBefore(row.firstChild, tbody.firstChild);
    // Keep table from growing too large
    if (tbody.children.length > 200) tbody.removeChild(tbody.lastChild);
    // Update count
    this.total++;
    const sub = document.getElementById('evt-sub');
    if (sub) sub.textContent = `${this.total.toLocaleString()} total events`;
    document.getElementById('evt-count').textContent = `${this.total.toLocaleString()} events`;
  },

  _renderPagination() {
    const pag = document.getElementById('evtPag');
    if (!pag) return;
    const totalPages = Math.ceil(this.total / this.pageSize);
    if (totalPages <= 1) { pag.innerHTML = ''; return; }
    const maxPages = Math.min(totalPages, 8);
    let btns = '';
    for (let p = 0; p < maxPages; p++) {
      btns += `<button class="page-btn${p===this.page?' active':''}" onclick="EventsView.goPage(${p})">${p+1}</button>`;
    }
    if (totalPages > maxPages) btns += `<span style="color:var(--muted);font-size:11px"> … ${totalPages} pages</span>`;
    const start = this.page * this.pageSize + 1;
    const end   = Math.min(start + this.pageSize - 1, this.total);
    pag.innerHTML = `<div style="display:flex;align-items:center;gap:6px">${btns}<span style="font-size:11px;color:var(--muted);margin-left:8px">${start}–${end} of ${this.total.toLocaleString()}</span></div>`;
  },

  _detail(ev) {
    if (!ev) return '';
    const tags = (ev.tags||[]).join(', ') || '—';
    return `<div class="detail-panel" style="padding:16px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px">
        <span class="sev sev-${ev.severity}">${ev.severity}</span>
        <button onclick="EventsView.closeDetail()" style="background:none;border:none;color:var(--muted);cursor:pointer;font-size:18px">✕</button>
      </div>
      <div style="font-size:14px;font-weight:600;margin-bottom:12px">${ev.event_type||'Event'}</div>
      <div class="detail-section">
        <div class="detail-section-title">Identifiers</div>
        <div class="detail-row"><span class="detail-key">Event ID</span><span class="detail-val mono" style="font-size:10px">${ev.id}</span></div>
        <div class="detail-row"><span class="detail-key">Timestamp</span><span class="detail-val mono">${ev.timestamp ? new Date(ev.timestamp).toLocaleString() : '—'}</span></div>
        <div class="detail-row"><span class="detail-key">Host</span><span class="detail-val mono">${ev.host||'—'}</span></div>
        <div class="detail-row"><span class="detail-key">Process</span><span class="detail-val">${ev.process||'—'}${ev.pid?' ['+ev.pid+']':''}</span></div>
        <div class="detail-row"><span class="detail-key">User</span><span class="detail-val">${ev.user||'—'}</span></div>
        <div class="detail-row"><span class="detail-key">Source IP</span><span class="detail-val mono">${ev.source_ip||'—'}</span></div>
        <div class="detail-row"><span class="detail-key">Log Source</span><span class="detail-val">${ev.log_source||'—'}</span></div>
        <div class="detail-row"><span class="detail-key">Agent</span><span class="detail-val">${ev.agent_id||'—'}</span></div>
        <div class="detail-row"><span class="detail-key">Tags / MITRE</span><span class="detail-val">${tags}</span></div>
      </div>
      <div class="detail-section">
        <div class="detail-section-title">Message</div>
        <div style="background:var(--bg-base);border:1px solid var(--border);border-radius:4px;padding:10px;font-family:monospace;font-size:11px;word-break:break-all;line-height:1.5;color:var(--fg)">${ev.message||'—'}</div>
      </div>
      <div class="detail-section">
        <div class="detail-section-title">Raw Log</div>
        <div class="code-block" style="font-size:10px;word-break:break-all;color:var(--muted)">${ev.raw_log||'—'}</div>
      </div>
      <div style="margin-top:12px;display:flex;gap:8px">
        <button class="btn btn-secondary btn-sm" onclick="App.toast('Added to investigation')">Investigate</button>
        <button class="btn btn-secondary btn-sm" onclick="App.toast('IP added to watchlist')">Watchlist</button>
      </div>
    </div>`;
  },

  select(jsonStr) {
    try { this._selected = JSON.parse(jsonStr); } catch { return; }
    const grid = document.querySelector('#evtTbody')?.closest('div[style*="grid"]');
    if (grid) grid.style.gridTemplateColumns = '1fr 400px';
    const dp = document.getElementById('evtDetail');
    if (dp) dp.innerHTML = this._detail(this._selected);
    this._renderTable();
  },

  closeDetail() {
    this._selected = null;
    const grid = document.querySelector('#evtTbody')?.closest('div[style*="grid"]');
    if (grid) grid.style.gridTemplateColumns = '1fr 0';
    const dp = document.getElementById('evtDetail');
    if (dp) dp.innerHTML = '';
  },

  _searchTimer: null,
  _onSearch(val) {
    this.filters.search = val;
    clearTimeout(this._searchTimer);
    this._searchTimer = setTimeout(() => { this.page = 0; this._fetch(); }, 500);
  },

  _onFilter(key, val) {
    this.filters[key] = val;
    if (key === 'host') SIEM_DATA.hostFilter.host = val; // share with other tabs
    this.page = 0;
    this._fetch();
  },

  goPage(p) { this.page = p; this._fetch(); },

  exportCSV() {
    if (!this._events.length) { App.toast('No events to export', 'warning'); return; }
    const header = 'timestamp,severity,event_type,host,process,user,source_ip,message';
    const rows   = this._events.map(e =>
      [e.timestamp, e.severity, e.event_type, e.host, e.process, e.user, e.source_ip, (e.message||'').replace(/,/g,';')]
        .map(v => `"${(v||'').replace(/"/g,'""')}"`)
        .join(',')
    );
    const blob = new Blob([header + '\n' + rows.join('\n')], { type:'text/csv' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `fortisiem-events-${new Date().toISOString().slice(0,10)}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  },
};
