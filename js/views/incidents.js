/* FortiSIEM Pro — Incidents View (real API) */

function _esc(s) {
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

const IncidentsView = {
  _incidents: [],
  _total: 0,
  _rules: [],
  _suppressions: [],
  page: 0,
  pageSize: 25,
  selected: null,
  _detailTab: 'summary',
  _topTab: 'incidents',    // 'incidents' | 'triggered_rules'
  _mainTab: 'active',      // 'active' | 'false_positive'
  _timeRange: '24h',       // '1h' | '6h' | '24h' | '7d' | '30d' | 'custom'
  _customFrom: '',
  _customTo: '',
  filters: { search:'', severity:'', status:'', category:'', host:'' },
  sortCol: 'created_at', sortDir: -1,
  _interval: null,

  _timeRangeMs() {
    const map = { '1h':3600000, '6h':21600000, '24h':86400000, '7d':604800000, '30d':2592000000 };
    return map[this._timeRange] || 86400000;
  },

  render() {
    const isFP   = this._mainTab === 'false_positive';
    const isTR   = this._topTab  === 'triggered_rules';
    const TR_RANGES = ['1h','6h','24h','7d','30d'];

    return `
    <div style="display:flex;flex-direction:column;height:100%;overflow:hidden">
      <!-- Header -->
      <div style="padding:6px 20px 0;border-bottom:1px solid var(--border);background:var(--bg-surface);flex-shrink:0">
        <div style="display:flex;align-items:center;gap:12px;margin-bottom:5px">
          <div>
            <div class="view-title" style="margin:0">Incidents</div>
            <div class="view-subtitle" style="margin:0" id="inc-subtitle">Loading…</div>
          </div>
          <div style="margin-left:auto;display:flex;gap:8px">
            <button class="btn btn-sm btn-ghost" onclick="IncidentsView._load()">↻ Refresh</button>
            <button class="btn btn-primary btn-sm" onclick="IncidentsView.showCreateModal()">+ New Incident</button>
          </div>
        </div>

        <!-- Top-level tabs: Incidents | Triggered Rules -->
        <div style="display:flex;gap:0;border-bottom:1px solid var(--border)">
          <button onclick="IncidentsView._switchTopTab('incidents')"
            style="padding:4px 18px;background:none;border:none;cursor:pointer;font-size:13px;font-weight:600;
              border-bottom:3px solid ${!isTR?'var(--accent)':'transparent'};
              color:${!isTR?'var(--fg-primary)':'var(--muted)'}">
            Incidents
          </button>
          <button onclick="IncidentsView._switchTopTab('triggered_rules')"
            style="padding:4px 18px;background:none;border:none;cursor:pointer;font-size:13px;font-weight:600;
              border-bottom:3px solid ${isTR?'var(--accent)':'transparent'};
              color:${isTR?'var(--fg-primary)':'var(--muted)'}">
            Triggered Rules
            <span style="margin-left:5px;padding:1px 7px;border-radius:10px;font-size:10px;font-weight:700;
              background:${isTR?'var(--accent)':'var(--high)'};color:#fff" id="tr-badge">
              ${this._rules.filter(r=>r.trigger_count>0).length || '…'}
            </span>
          </button>
        </div>

        ${isTR ? '' : `
        <!-- Sub-tabs under Incidents: Active | False Positives -->
        <div style="display:flex;gap:0;padding-top:4px">
          <button onclick="IncidentsView._switchMainTab('active')"
            style="padding:3px 16px;background:none;border:none;cursor:pointer;font-size:12px;font-weight:600;
              border-bottom:2px solid ${!isFP?'var(--accent)':'transparent'};
              color:${!isFP?'var(--fg-primary)':'var(--muted)'}">
            Active Incidents
          </button>
          <button onclick="IncidentsView._switchMainTab('false_positive')"
            style="padding:3px 16px;background:none;border:none;cursor:pointer;font-size:12px;font-weight:600;
              border-bottom:2px solid ${isFP?'var(--medium)':'transparent'};
              color:${isFP?'var(--medium)':'var(--muted)'}">
            ⊘ False Positives
          </button>
        </div>
        `}
      </div>

      ${!isTR ? `
      <!-- Time range bar -->
      <div style="padding:6px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;align-items:center;gap:4px;flex-shrink:0">
        <span style="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:.8px;color:var(--muted);margin-right:6px">Time Range</span>
        ${TR_RANGES.map(r=>`
          <button onclick="IncidentsView._setTimeRange('${r}')"
            style="padding:3px 10px;font-size:11px;font-weight:600;border-radius:4px;cursor:pointer;
              background:${this._timeRange===r?'var(--accent)':'transparent'};
              color:${this._timeRange===r?'#fff':'var(--muted)'};
              border:1px solid ${this._timeRange===r?'var(--accent)':'var(--border)'}">
            Last ${r}
          </button>`).join('')}
        <button onclick="IncidentsView._setTimeRange('custom')"
          style="padding:3px 10px;font-size:11px;font-weight:600;border-radius:4px;cursor:pointer;
            background:${this._timeRange==='custom'?'var(--accent)':'transparent'};
            color:${this._timeRange==='custom'?'#fff':'var(--muted)'};
            border:1px solid ${this._timeRange==='custom'?'var(--accent)':'var(--border)'}">
          Custom
        </button>
        ${this._timeRange==='custom' ? `
          <input type="datetime-local" id="inc-from" style="font-size:11px;padding:3px 6px;background:var(--bg-base);color:var(--fg-primary);border:1px solid var(--border);border-radius:4px"
            value="${this._customFrom}" onchange="IncidentsView._customFrom=this.value;IncidentsView._load()">
          <span style="color:var(--muted);font-size:11px">→</span>
          <input type="datetime-local" id="inc-to" style="font-size:11px;padding:3px 6px;background:var(--bg-base);color:var(--fg-primary);border:1px solid var(--border);border-radius:4px"
            value="${this._customTo}" onchange="IncidentsView._customTo=this.value;IncidentsView._load()">
        ` : `<span style="margin-left:auto;font-size:11px;color:var(--muted)">Last ${this._timeRange}</span>`}
      </div>` : ''}

      ${(!isTR && !isFP) ? `
      <!-- Filter bar (active incidents only) -->
      <div style="padding:8px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;gap:10px;flex-wrap:wrap;flex-shrink:0">
        <input class="search-input" id="inc-search" placeholder="Search incidents…"
          style="flex:1;min-width:180px;max-width:240px"
          oninput="IncidentsView._setFilter('search',this.value)" value="${this.filters.search}">
        <select class="filter-input" onchange="IncidentsView._setFilter('severity',this.value)">
          <option value="">All Severities</option>
          <option value="critical" ${this.filters.severity==='critical'?'selected':''}>Critical</option>
          <option value="high"     ${this.filters.severity==='high'?'selected':''}>High</option>
          <option value="medium"   ${this.filters.severity==='medium'?'selected':''}>Medium</option>
          <option value="low"      ${this.filters.severity==='low'?'selected':''}>Low</option>
        </select>
        <select class="filter-input" onchange="IncidentsView._setFilter('status',this.value)">
          <option value="">All Status</option>
          <option value="open"          ${this.filters.status==='open'?'selected':''}>Open</option>
          <option value="investigating" ${this.filters.status==='investigating'?'selected':''}>Investigating</option>
          <option value="contained"     ${this.filters.status==='contained'?'selected':''}>Contained</option>
          <option value="resolved"      ${this.filters.status==='resolved'?'selected':''}>Resolved</option>
          <option value="closed"        ${this.filters.status==='closed'?'selected':''}>Closed</option>
        </select>
        <select class="filter-input" onchange="IncidentsView._setFilter('category',this.value)">
          <option value="">All Categories</option>
          <option>Correlation Alert</option><option>Docker / Container</option>
          <option>Web Application</option><option>User Behaviour</option>
          <option>Access Control</option><option>Anomaly</option><option>Manual</option>
        </select>
        <select class="filter-input" id="inc-host" onchange="IncidentsView._setFilter('host',this.value)">
          <option value="">All Hosts</option>
          ${(SIEM_DATA.knownHosts||[]).map(h=>`<option value="${h}" ${this.filters.host===h?'selected':''}>${h}</option>`).join('')}
        </select>
      </div>` : ''}

      <!-- Triggered Rules view -->
      ${isTR ? `
      <div style="flex:1;overflow-y:auto;min-height:0" id="tr-pane">
        <table class="data-table" style="min-width:820px">
          <thead><tr>
            <th style="width:32px">On</th>
            <th>Rule Name</th>
            <th style="width:160px">Category</th>
            <th style="width:80px">Severity</th>
            <th style="width:80px">Triggers</th>
            <th style="width:80px">Recent</th>
            <th style="width:150px">Last Triggered</th>
            <th style="width:90px">MITRE</th>
            <th style="width:100px">Actions</th>
          </tr></thead>
          <tbody id="tr-tbody">
            <tr><td colspan="9" style="text-align:center;padding:40px;color:var(--muted)">Loading…</td></tr>
          </tbody>
        </table>
      </div>` : `
      <!-- Split pane — incident list + detail -->
      <div id="inc-split" style="flex:1;display:grid;grid-template-columns:1fr 0;overflow:hidden;min-height:0">
        <!-- List -->
        <div style="overflow-y:auto;min-height:0" id="inc-list-pane">
          <table class="data-table" style="min-width:${isFP?'860':'800'}px">
            <thead>
              <tr>
                <th style="width:130px">ID</th>
                <th style="width:90px">Severity</th>
                <th>Title</th>
                <th style="width:160px">Category</th>
                <th style="width:${isFP?'200':'100'}px">${isFP?'FP Reason':'Status'}</th>
                <th style="width:120px">Host / Container</th>
                <th style="width:140px">Flagged</th>
                <th style="width:90px">Actions</th>
              </tr>
            </thead>
            <tbody id="inc-tbody">
              <tr><td colspan="8" style="text-align:center;padding:40px;color:var(--muted)">Loading…</td></tr>
            </tbody>
          </table>
          <div id="inc-pagination" style="padding:12px 20px;display:flex;gap:6px;align-items:center;flex-wrap:wrap"></div>
        </div>
        <!-- Detail pane (hidden until row selected) -->
        <div id="inc-detail" style="overflow:hidden;border-left:1px solid var(--border);background:var(--bg-surface)"></div>
      </div>`}
    </div>`;
  },

  mount() {
    if (!this.filters.host && SIEM_DATA.hostFilter.host) this.filters.host = SIEM_DATA.hostFilter.host;
    this._loadSuppressions();
    this._load();
    this._loadRules();
    clearInterval(this._interval);
    this._interval = setInterval(() => this._load(), 30000);
  },

  async _loadRules() {
    try {
      const r = await SIEM_DATA.apiFetch('/api/rules');
      this._rules = Array.isArray(r) ? r : [];
      // Update badge
      const badge = document.getElementById('tr-badge');
      if (badge) badge.textContent = this._rules.filter(r => r.trigger_count > 0).length;
      if (this._topTab === 'triggered_rules') this._renderTriggeredRules();
    } catch { this._rules = []; }
  },

  async _loadSuppressions() {
    try {
      const r = await SIEM_DATA.apiFetch('/api/fp-suppressions');
      this._suppressions = r.suppressions || [];
    } catch { this._suppressions = []; }
  },

  _isSuppressed(inc) {
    return this._suppressions.some(s =>
      s.rule_id === inc.rule_id &&
      (!s.host      || s.host      === (inc.host      || '')) &&
      (!s.container || s.container === (inc.container || ''))
    );
  },

  unmount() {
    clearInterval(this._interval);
  },

  _switchTopTab(tab) {
    this._topTab  = tab;
    this.selected = null;
    this.page     = 0;
    const container = document.getElementById('view-container');
    if (container) { container.innerHTML = this.render(); this.mount(container); }
  },

  _switchMainTab(tab) {
    this._mainTab = tab;
    this.selected = null;
    this.page = 0;
    const container = document.getElementById('view-container');
    if (container) { container.innerHTML = this.render(); this.mount(container); }
  },

  _setTimeRange(range) {
    this._timeRange = range;
    this.page = 0;
    // Re-render header only (time range buttons) then reload data
    const container = document.getElementById('view-container');
    if (container) { container.innerHTML = this.render(); this.mount(container); }
  },

  _investigate(id) {
    // Mark as investigating + open detail pane
    this._updateStatus(id, 'investigating').then(() => {
      this._select(id);
      this._detailTab = 'summary';
      const detail = document.getElementById('inc-detail');
      if (detail) detail.innerHTML = this._renderDetail(id);
    });
  },

  async _load() {
    if (this._topTab === 'triggered_rules') { this._renderTriggeredRules(); return; }
    try {
      const params = new URLSearchParams({ limit: this.pageSize, offset: this.page * this.pageSize });

      // Time range
      if (this._timeRange === 'custom') {
        if (this._customFrom) params.set('from', new Date(this._customFrom).toISOString());
        if (this._customTo)   params.set('to',   new Date(this._customTo).toISOString());
      } else {
        const from = new Date(Date.now() - this._timeRangeMs()).toISOString();
        params.set('from', from);
      }

      if (this._mainTab === 'false_positive') {
        params.set('fp', 'true');
        if (this.filters.search) params.set('search', this.filters.search);
      } else {
        if (this.filters.severity) params.set('severity', this.filters.severity);
        if (this.filters.status)   params.set('status',   this.filters.status);
        if (this.filters.search)   params.set('search',   this.filters.search);
        if (this.filters.category) params.set('category', this.filters.category);
      }
      const h = this.filters.host || SIEM_DATA.hostFilter.host;
      if (h) params.set('host', h);
      const r = await SIEM_DATA.apiFetch(`/api/incidents?${params}`);
      this._incidents = r.incidents || [];
      this._total     = r.total || 0;
    } catch { this._incidents = []; this._total = 0; }
    this._render();
  },

  _renderTriggeredRules() {
    const tbody = document.getElementById('tr-tbody');
    if (!tbody) return;
    const SEV = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', info:'var(--muted)' };
    const rules = [...this._rules].sort((a,b) => (b.trigger_count||0) - (a.trigger_count||0));
    if (!rules.length) {
      tbody.innerHTML = `<tr><td colspan="9" style="text-align:center;padding:40px;color:var(--muted)">Loading rules…</td></tr>`;
      return;
    }
    const sub = document.getElementById('inc-subtitle');
    if (sub) sub.textContent = `${rules.filter(r=>r.trigger_count>0).length} rules triggered | ${rules.length} total rules`;
    tbody.innerHTML = rules.map(r => {
      const sc = SEV[r.severity] || 'var(--muted)';
      const lastTs = r.last_triggered && r.last_triggered !== '—'
        ? new Date(r.last_triggered).toLocaleString() : '—';
      const mitreUrl = r.mitre_technique && r.mitre_technique !== 'T0000'
        ? `https://attack.mitre.org/techniques/${r.mitre_technique.replace('.','/') }` : '';
      return `<tr style="opacity:${r.trigger_count>0?'1':'0.5'}">
        <td onclick="event.stopPropagation()">
          <label class="toggle" title="${r.status}">
            <input type="checkbox" ${r.status==='enabled'?'checked':''}
              onchange="IncidentsView._toggleRule('${r.id}',this.checked)">
            <span class="toggle-slider"></span>
          </label>
        </td>
        <td style="font-size:12px;font-weight:600">${_esc(r.name)}</td>
        <td style="font-size:11px;color:var(--muted)">${_esc(r.category||'')}</td>
        <td><span style="padding:2px 8px;border-radius:4px;font-size:10px;font-weight:700;
          background:${sc}22;color:${sc};text-transform:uppercase">${r.severity}</span></td>
        <td style="font-size:12px;font-weight:700;text-align:center;color:${r.trigger_count>0?'var(--high)':'var(--muted)'}">${r.trigger_count||0}</td>
        <td style="font-size:12px;font-weight:600;text-align:center;color:${r.recent_count>0?'var(--critical)':'var(--muted)'}">${r.recent_count||0}</td>
        <td style="font-size:11px;color:var(--muted)">${lastTs}</td>
        <td>${mitreUrl
          ? `<a href="${mitreUrl}" target="_blank" style="font-size:11px;color:var(--accent);text-decoration:none">${_esc(r.mitre_technique)} ↗</a>`
          : `<span style="font-size:11px;color:var(--muted)">${_esc(r.mitre_technique||'—')}</span>`}</td>
        <td onclick="event.stopPropagation()" style="display:flex;gap:4px">
          <button class="btn btn-sm btn-ghost" style="font-size:10px;padding:2px 7px"
            title="View incidents from this rule"
            onclick="IncidentsView._filterByRule('${_esc(r.id)}')">Incidents</button>
          <button class="btn btn-sm btn-ghost" style="font-size:10px;padding:2px 7px"
            title="Edit rule" onclick="App.nav('rules')">Edit</button>
        </td>
      </tr>`;
    }).join('');
  },

  async _toggleRule(id, enabled) {
    try {
      await SIEM_DATA.apiFetch(`/api/rules/${id}`, { method:'PUT', body: JSON.stringify({ enabled }) });
      App.toast(enabled ? 'Rule enabled' : 'Rule disabled', 'success');
      this._loadRules();
    } catch(e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  _filterByRule(ruleId) {
    this._topTab  = 'incidents';
    this._mainTab = 'active';
    this.filters.search = ruleId;
    this.page = 0;
    const container = document.getElementById('view-container');
    if (container) { container.innerHTML = this.render(); this.mount(container); }
  },

  _render() {
    const isFP = this._mainTab === 'false_positive';
    const sub  = document.getElementById('inc-subtitle');
    if (isFP) {
      if (sub) sub.textContent = `${this._total} false positive${this._total!==1?'s':''} — suppressed from future detection`;
    } else {
      const open = this._incidents.filter(i => i.status === 'open' || i.status === 'investigating').length;
      const label = this._timeRange === 'custom' ? 'custom range' : `last ${this._timeRange}`;
      if (sub) sub.textContent = `${open} active | ${this._total} total (${label})`;
    }

    const SEV_COL = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', info:'var(--muted)' };
    const STATUS_COL = { open:'var(--critical)', investigating:'var(--high)', contained:'var(--medium)', resolved:'var(--low)', closed:'var(--muted)', false_positive:'var(--muted)' };

    const tbody = document.getElementById('inc-tbody');
    if (!tbody) return;

    if (!this._incidents.length) {
      tbody.innerHTML = isFP
        ? `<tr><td colspan="8" style="text-align:center;padding:60px;color:var(--muted)">
            <div style="font-size:28px;margin-bottom:10px">✓</div>
            <div style="font-size:14px;font-weight:600;margin-bottom:4px">No false positives</div>
            <div style="font-size:12px">Mark an incident as False Positive from the detail pane to add it here.</div>
           </td></tr>`
        : `<tr><td colspan="8" style="text-align:center;padding:48px;color:var(--muted)">
            No incidents found — anomaly detection will auto-create them as issues are detected.
           </td></tr>`;
    } else {
      tbody.innerHTML = this._incidents.map(i => {
        const sColor  = SEV_COL[i.severity]  || 'var(--muted)';
        const host    = i.container ? `${i.container}@${i.host}` : i.host || '—';
        const ts      = i.timestamp ? new Date(i.timestamp).toLocaleString() : '—';
        const isSelected = this.selected === i.id;

        if (isFP) {
          return `<tr style="cursor:pointer;opacity:0.75;background:${isSelected?'var(--bg-card)':''}"
                      onclick="IncidentsView._select('${i.id}')">
            <td style="font-family:monospace;font-size:11px;color:var(--muted)">${i.id}</td>
            <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;
              background:${sColor}22;color:${sColor};text-transform:uppercase;opacity:.6">${i.severity}</span></td>
            <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px;text-decoration:line-through;color:var(--muted)"
                title="${i.title}">${i.title}</td>
            <td style="font-size:12px;color:var(--muted)">${i.category}</td>
            <td style="font-size:11px;color:var(--muted);max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap"
                title="${i.fp_reason||''}">${i.fp_reason || '—'}</td>
            <td style="font-size:11px;font-family:monospace;color:var(--muted)">${host}</td>
            <td style="font-size:11px;color:var(--muted)">${ts}</td>
            <td onclick="event.stopPropagation()">
              <button class="btn btn-sm btn-ghost" style="font-size:10px;color:var(--low)"
                onclick="IncidentsView._restoreIncident('${i.id}')">Restore</button>
            </td>
          </tr>`;
        }

        const stColor = STATUS_COL[i.status] || 'var(--muted)';
        return `<tr style="cursor:pointer;background:${isSelected?'var(--bg-card)':''}"
                    onclick="IncidentsView._select('${i.id}')">
          <td style="font-family:monospace;font-size:11px;color:var(--accent)">${i.id}</td>
          <td><span style="display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700;
            background:${sColor}22;color:${sColor};text-transform:uppercase">${i.severity}</span></td>
          <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px"
              title="${i.title}">${i.title}</td>
          <td style="font-size:12px;color:var(--muted)">${i.category}</td>
          <td><span style="font-size:11px;font-weight:600;color:${stColor}">${i.status}</span></td>
          <td style="font-size:11px;font-family:monospace;color:var(--muted)">${host}</td>
          <td style="font-size:11px;color:var(--muted)">${ts}</td>
          <td onclick="event.stopPropagation()" style="display:flex;gap:4px;align-items:center">
            <button class="btn btn-sm btn-ghost" style="font-size:11px;padding:2px 7px;color:var(--accent)"
              title="Investigate — open detail pane" onclick="IncidentsView._investigate('${i.id}')">▶</button>
            <button class="btn btn-sm btn-ghost" style="font-size:11px;padding:2px 7px;color:var(--low)"
              title="Mark Resolved" onclick="IncidentsView._updateStatus('${i.id}','resolved')">✓</button>
            <button class="btn btn-sm btn-ghost" style="font-size:11px;padding:2px 7px;color:var(--medium)"
              title="Mark as False Positive — suppress future occurrences" onclick="IncidentsView._showFPModal('${i.id}')">⊘</button>
          </td>
        </tr>`;
      }).join('');
    }

    // Pagination
    const totalPages = Math.ceil(this._total / this.pageSize);
    const pag = document.getElementById('inc-pagination');
    if (pag) {
      if (totalPages <= 1) { pag.innerHTML = ''; return; }
      let html = '';
      for (let p = 0; p < Math.min(totalPages, 10); p++) {
        html += `<button class="btn btn-sm ${p===this.page?'btn-primary':'btn-ghost'}"
          onclick="IncidentsView._goPage(${p})">${p+1}</button>`;
      }
      html += `<span style="font-size:12px;color:var(--muted);margin-left:8px">${this._total} total</span>`;
      pag.innerHTML = html;
    }
  },

  _select(id) {
    const wasSelected = this.selected;
    this.selected = this.selected === id ? null : id;
    if (this.selected !== wasSelected) this._detailTab = 'summary';
    const split  = document.getElementById('inc-split');
    const detail = document.getElementById('inc-detail');
    if (split)  split.style.gridTemplateColumns = this.selected ? '1fr 460px' : '1fr 0';
    if (detail) detail.innerHTML = this.selected ? this._renderDetail(id) : '';
    document.querySelectorAll('#inc-tbody tr').forEach(tr => {
      tr.style.background = tr.querySelector('td:first-child')?.textContent?.trim() === id
        ? 'var(--bg-card)' : '';
    });
  },

  _renderDetail(id, tab) {
    const i = this._incidents.find(x => x.id === id);
    if (!i) return '';
    tab = tab || this._detailTab || 'summary';
    const SEV_COL = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', info:'var(--info)' };
    const sColor = SEV_COL[i.severity] || 'var(--muted)';

    const row = (k, v, mono) => {
      const empty = v === null || v === undefined || v === '';
      const val = empty
        ? `<span style="color:var(--fg-muted)">—</span>`
        : mono
          ? `<code style="font-size:11px;color:var(--accent)">${_esc(String(v))}</code>`
          : `<span style="word-break:break-all">${v}</span>`;
      return `<div style="display:flex;padding:6px 0;border-bottom:1px solid rgba(37,46,69,0.6);font-size:12px;gap:8px">
        <span style="color:var(--fg-muted);width:130px;flex-shrink:0;font-size:11px">${k}</span>
        ${val}
      </div>`;
    };

    const section = label => `<div style="font-size:10px;font-weight:700;text-transform:uppercase;letter-spacing:1px;
      color:var(--fg-muted);margin:14px 0 6px;padding-bottom:4px;border-bottom:1px solid var(--border)">${label}</div>`;

    const tabs = ['summary','events','json'];
    const tabBar = tabs.map(t => `
      <button onclick="IncidentsView._switchTab('${t}')"
        style="padding:6px 14px;font-size:12px;font-weight:${t===tab?'700':'400'};
          border:none;background:none;cursor:pointer;border-bottom:2px solid ${t===tab?'var(--accent)':'transparent'};
          color:${t===tab?'var(--fg-primary)':'var(--fg-muted)'}">${t.charAt(0).toUpperCase()+t.slice(1)}</button>
    `).join('');

    // ── Summary tab ──────────────────────────────────────────────────────────
    let body = '';
    if (tab === 'summary') {
      const mitreUrl = i.mitre
        ? `https://attack.mitre.org/techniques/${i.mitre.replace('.','/') }`
        : '';
      const tagsHtml = (i.tags||[]).length
        ? (i.tags).map(t=>`<span style="padding:1px 7px;border-radius:10px;background:var(--bg-card);border:1px solid var(--border);font-size:10px;margin-right:3px">${_esc(t)}</span>`).join('')
        : '';
      const assetsHtml = (i.affected_assets||[]).length
        ? (i.affected_assets).map(a=>`<code style="font-size:10px;color:var(--fg-secondary)">${_esc(a)}</code>`).join(', ')
        : '';

      body = `
      <!-- Description -->
      <div style="font-size:12px;color:var(--fg-secondary);margin-bottom:14px;padding:11px 14px;
        background:var(--bg-card);border-radius:6px;border-left:3px solid ${sColor};line-height:1.7">
        ${_esc(i.description || 'No description.')}
      </div>

      <!-- Status + Assignment -->
      ${section('Response')}
      <div style="display:flex;gap:8px;margin-bottom:10px">
        <select id="inc-status-sel-${i.id}" style="flex:1;font-size:12px;background:var(--bg-base);
          color:var(--fg-primary);border:1px solid var(--border);border-radius:5px;padding:5px 8px">
          ${['open','investigating','contained','resolved','closed'].map(s=>
            `<option value="${s}" ${i.status===s?'selected':''}>${s.charAt(0).toUpperCase()+s.slice(1)}</option>`).join('')}
        </select>
        <button class="btn btn-primary btn-sm" onclick="IncidentsView._saveStatus('${i.id}')">Update Status</button>
      </div>
      <div style="margin-bottom:10px">
        <input id="inc-assignee-${i.id}" style="width:100%;box-sizing:border-box;font-size:12px;background:var(--bg-base);
          color:var(--fg-primary);border:1px solid var(--border);border-radius:5px;padding:5px 10px"
          placeholder="Assign to analyst…" value="${_esc(i.assigned_to||'')}">
        <button class="btn btn-sm btn-ghost" style="margin-top:5px" onclick="IncidentsView._saveAssignee('${i.id}')">Assign</button>
      </div>
      <div style="margin-bottom:14px">
        <textarea id="inc-notes-${i.id}" rows="3" style="width:100%;box-sizing:border-box;resize:vertical;font-size:12px;
          background:var(--bg-base);color:var(--fg-primary);border:1px solid var(--border);border-radius:5px;padding:6px 10px"
          placeholder="Add investigation notes…">${_esc(i.notes||'')}</textarea>
        <button class="btn btn-sm btn-ghost" style="margin-top:4px" onclick="IncidentsView._saveNotes('${i.id}')">Save Notes</button>
      </div>

      <!-- Identification -->
      ${section('Identification')}
      ${row('Incident ID',   i.id, true)}
      ${row('Alert ID',      i.alert_id, true)}
      ${row('Event ID',      i.event_id, true)}
      ${row('Rule ID',       i.rule_id, true)}
      ${row('Rule Internal', i.rule_internal, true)}
      ${row('Rule Name',     i.rule_name)}
      ${row('Category',      i.category)}

      <!-- Threat Context -->
      ${section('Threat Context')}
      ${row('Severity',      `<span style="font-weight:700;color:${sColor};text-transform:uppercase">${i.severity}</span>`)}
      ${row('MITRE Technique', i.mitre
          ? `<a href="${mitreUrl}" target="_blank" style="color:var(--accent);text-decoration:none">${_esc(i.mitre)} ↗</a>`
          : '')}
      ${row('MITRE Tactic',  i.mitre_tactic
          ? `<span style="color:var(--high)">${_esc(i.mitre_tactic)}</span>`
          : '')}
      ${row('Event Category',  i.phEventCategory
          ? `<span style="color:var(--fg-primary)">${_esc(i.phEventCategory)}</span>` : '')}
      ${row('Sub Category',    i.phSubCategory
          ? `<span style="color:var(--fg-secondary)">${_esc(i.phSubCategory)}</span>` : '')}
      ${row('Tags',          tagsHtml)}

      <!-- Source -->
      ${section('Source')}
      ${row('Host',          i.host)}
      ${row('Container',     i.container)}
      ${row('Source IP',     i.source_ip
          ? `<span style="font-family:monospace;color:var(--info)">${_esc(i.source_ip)}</span>` : '')}
      ${row('User',          i.user)}
      ${row('Affected Assets', assetsHtml)}

      <!-- Timeline -->
      ${section('Timeline')}
      ${row('Created',       i.timestamp  ? new Date(i.timestamp).toLocaleString()  : '')}
      ${row('Last Updated',  i.updated_at ? new Date(i.updated_at).toLocaleString() : '')}
      ${row('Assigned To',   i.assigned_to)}
      ${row('Status',        `<span style="font-weight:600;color:${
          ({open:'var(--critical)',investigating:'var(--high)',contained:'var(--medium)',resolved:'var(--low)',closed:'var(--fg-muted)'}[i.status]||'var(--fg-muted)')
        }">${i.status}</span>`)}

      <!-- Actions -->
      <div style="margin-top:18px;padding-top:12px;border-top:1px solid var(--border);display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-primary btn-sm"
          onclick="IncidentsView._raiseTicket('${i.id}')">🎫 Raise Ticket</button>
        <button class="btn btn-sm" style="color:var(--high);border:1px solid var(--high);border-radius:5px;padding:4px 10px;font-size:11px;background:transparent;cursor:pointer"
          onclick="IncidentsView._showFPModal('${i.id}')">⚠ False Positive</button>
        <button class="btn btn-sm" style="color:var(--critical);border:1px solid var(--critical);border-radius:5px;padding:4px 10px;font-size:11px;background:transparent;cursor:pointer"
          onclick="if(confirm('Delete this incident?')) IncidentsView._delete('${i.id}')">🗑 Delete</button>
      </div>`;
    }

    // ── Events tab — auto-loads related events ───────────────────────────────
    if (tab === 'events') {
      const rawEvents = i.raw_events || [];
      const rawLog    = i.raw_log    || '';
      let triggerHtml = '';
      if (rawEvents.length) {
        triggerHtml = rawEvents.map(e => `
          <div style="margin-bottom:8px;padding:10px;background:var(--bg-card);border-radius:6px;border-left:3px solid ${sColor}">
            <div style="font-size:10px;color:var(--fg-muted);margin-bottom:4px">${_esc(e.ts||'')} · ${_esc(e.source||'')}</div>
            <pre style="margin:0;font-size:11px;white-space:pre-wrap;word-break:break-all;color:var(--fg-secondary)">${_esc(e.message||'')}</pre>
          </div>`).join('');
      } else if (rawLog) {
        triggerHtml = `<div style="margin-bottom:8px;padding:10px;background:var(--bg-card);border-radius:6px;border-left:3px solid ${sColor}">
          <div style="font-size:10px;color:var(--fg-muted);margin-bottom:4px">${_esc(i.timestamp||'')} · trigger log</div>
          <pre style="margin:0;font-size:11px;white-space:pre-wrap;word-break:break-all;color:var(--fg-secondary)">${_esc(rawLog)}</pre>
        </div>`;
      }

      body = `
      <!-- Incident timeline entry -->
      ${section('Incident Description')}
      <div style="padding:10px 14px;background:var(--bg-card);border-radius:6px;border-left:3px solid ${sColor};margin-bottom:12px;font-size:12px;color:var(--fg-secondary);line-height:1.6">
        ${_esc(i.description||'No description.')}
      </div>

      ${triggerHtml ? `${section('Trigger Log Lines')}${triggerHtml}` : ''}

      ${section('Related Events  (±10 min window around incident)')}
      <div id="inc-related-${i.id}">
        <div style="color:var(--fg-muted);font-size:12px;padding:8px 0">Loading related events…</div>
      </div>`;
    }

    // ── JSON tab ─────────────────────────────────────────────────────────────
    if (tab === 'json') {
      body = `
      ${section('Raw Incident Object')}
      <pre id="inc-json-${i.id}" style="font-size:11px;background:var(--bg-card);padding:14px;border-radius:6px;
        overflow-x:auto;white-space:pre-wrap;word-break:break-all;line-height:1.6;border:1px solid var(--border);color:var(--fg-secondary)">${_esc(JSON.stringify(i, null, 2))}</pre>
      <button class="btn btn-sm btn-ghost" style="margin-top:6px"
        onclick="navigator.clipboard.writeText(document.getElementById('inc-json-${i.id}').textContent).then(()=>App.toast('Copied!','success'))">⎘ Copy JSON</button>`;
    }

    return `
    <div style="display:flex;flex-direction:column;height:100%;min-height:0">
      <!-- Header -->
      <div style="padding:16px 20px 0;flex-shrink:0">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:8px">
          <div style="font-size:11px;font-family:monospace;color:var(--accent)">${i.id}</div>
          <button onclick="IncidentsView._select('${i.id}')" style="background:none;border:none;cursor:pointer;color:var(--muted);font-size:16px">✕</button>
        </div>
        <div style="font-size:15px;font-weight:700;margin-bottom:8px;line-height:1.4">${i.title}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px">
          <span style="padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;background:${sColor}22;color:${sColor};text-transform:uppercase">${i.severity}</span>
          <span style="padding:2px 9px;border-radius:10px;font-size:11px;background:var(--bg-card);border:1px solid var(--border)">${i.status}</span>
          <span style="padding:2px 9px;border-radius:10px;font-size:11px;background:var(--bg-card);border:1px solid var(--border)">${i.category}</span>
          ${i.false_positive ? `<span style="padding:2px 9px;border-radius:10px;font-size:11px;font-weight:700;background:var(--medium)22;color:var(--medium);border:1px solid var(--medium)">⊘ FALSE POSITIVE</span>` : ''}
        </div>
        ${i.false_positive && i.fp_reason ? `<div style="padding:8px 12px;background:var(--medium)11;border:1px solid var(--medium)33;border-radius:6px;font-size:12px;color:var(--medium);margin-bottom:10px">
          <strong>FP Reason:</strong> ${_esc(i.fp_reason)}
        </div>` : ''}
        <!-- Tab bar -->
        <div style="display:flex;border-bottom:1px solid var(--border);margin:0 -20px;padding:0 20px">${tabBar}</div>
      </div>
      <!-- Body -->
      <div style="flex:1;overflow-y:auto;padding:16px 20px">
        ${body}
      </div>
    </div>`;
  },

  _switchTab(tab) {
    this._detailTab = tab;
    const detail = document.getElementById('inc-detail');
    if (detail && this.selected) {
      detail.innerHTML = this._renderDetail(this.selected, tab);
      if (tab === 'events') this._loadRelated(this.selected);
    }
  },

  async _loadRelated(incId) {
    const i = this._incidents.find(x => x.id === incId);
    if (!i) return;
    const el = document.getElementById(`inc-related-${incId}`);
    if (!el) return;
    el.innerHTML = '<span style="color:var(--fg-muted);font-size:12px">Loading related events…</span>';
    try {
      const ts   = new Date(i.timestamp).getTime();
      const from = new Date(ts - 10 * 60 * 1000).toISOString();
      const to   = new Date(ts + 5  * 60 * 1000).toISOString();
      const params = new URLSearchParams({ limit: 100, from, to });
      if (i.host) params.set('host', i.host);
      const r = await SIEM_DATA.apiFetch(`/api/events?${params}`);
      const evs = r.events || [];
      if (!evs.length) {
        el.innerHTML = '<div style="color:var(--fg-muted);font-size:12px;padding:8px 0">No events found in ±10 min window around this incident.</div>';
        return;
      }
      const SEV_C = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)', info:'var(--info)' };
      el.innerHTML = `
        <div style="font-size:11px;color:var(--fg-muted);margin-bottom:6px">${evs.length} events in ±10 min window on ${i.host}</div>
        ${evs.map(e => {
          const sc = SEV_C[e.severity] || 'var(--fg-muted)';
          const ts2 = e.timestamp ? new Date(e.timestamp).toLocaleString('en-GB',{hour12:false}) : '';
          return `<div style="margin-bottom:6px;padding:8px 10px;background:var(--bg-card);border-radius:5px;
            border-left:2px solid ${sc};font-size:11px">
            <div style="display:flex;gap:8px;align-items:center;margin-bottom:3px;flex-wrap:wrap">
              <span style="font-family:monospace;font-size:10px;color:var(--fg-muted)">${ts2}</span>
              <span style="font-size:10px;font-weight:700;color:${sc}">${(e.severity||'info').toUpperCase()}</span>
              <span style="color:var(--fg-secondary)">${_esc(e.event_type||'')}</span>
              ${e.process ? `<span style="color:var(--fg-muted)">[${_esc(e.process)}]</span>` : ''}
              ${e.source_ip ? `<span style="color:var(--info);font-family:monospace">${_esc(e.source_ip)}</span>` : ''}
              ${e.user ? `<span style="color:var(--low)">user:${_esc(e.user)}</span>` : ''}
            </div>
            <div style="color:var(--fg-secondary);word-break:break-all;line-height:1.5">${_esc((e.message||'').slice(0,400))}</div>
          </div>`;
        }).join('')}`;
    } catch (e) { el.innerHTML = `<div style="color:var(--critical);font-size:12px">Error: ${_esc(e.message)}</div>`; }
  },

  async _saveStatus(id) {
    const sel = document.getElementById(`inc-status-sel-${id}`);
    if (!sel) return;
    try {
      await SIEM_DATA.apiFetch(`/api/incidents/${id}`, { method:'PUT', body: JSON.stringify({ status: sel.value }) });
      App.toast('Status updated', 'success');
      await this._load();
      if (this.selected === id) this._select(id); // re-render detail
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  async _saveNotes(id) {
    const el = document.getElementById(`inc-notes-${id}`);
    if (!el) return;
    try {
      await SIEM_DATA.apiFetch(`/api/incidents/${id}`, { method:'PUT', body: JSON.stringify({ notes: el.value }) });
      App.toast('Notes saved', 'success');
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  async _saveAssignee(id) {
    const el = document.getElementById(`inc-assignee-${id}`);
    if (!el) return;
    try {
      await SIEM_DATA.apiFetch(`/api/incidents/${id}`, { method:'PUT', body: JSON.stringify({ assigned_to: el.value }) });
      App.toast('Assigned to ' + (el.value || 'nobody'), 'success');
      await this._load();
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  async _updateStatus(id, status) {
    try {
      await SIEM_DATA.apiFetch(`/api/incidents/${id}`, { method:'PUT', body: JSON.stringify({ status }) });
      await this._load();
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
    return true;
  },

  _raiseTicket(id) {
    const inc = this._incidents.find(x => x.id === id);
    if (!inc) { App.toast('Incident not found', 'error'); return; }
    App.nav('tickets', { fromIncident: inc });
  },

  async _delete(id) {
    try {
      await SIEM_DATA.apiFetch(`/api/incidents/${id}`, { method:'DELETE' });
      this.selected = null;
      const split  = document.getElementById('inc-split');
      const detail = document.getElementById('inc-detail');
      if (split)  split.style.gridTemplateColumns = '1fr 0';
      if (detail) detail.innerHTML = '';
      App.toast('Incident deleted');
      await this._load();
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  _setFilter(key, val) {
    this.filters[key] = val;
    if (key === 'host') SIEM_DATA.hostFilter.host = val;
    this.page = 0;
    this._load();
  },
  _goPage(p) { this.page = p; this._load(); },

  _showFPModal(id) {
    const i = this._incidents.find(x => x.id === id);
    if (!i) return;
    App.showModal('Mark as False Positive', `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div style="padding:10px;background:var(--bg-card);border-radius:6px;border-left:3px solid var(--high);font-size:13px">
          <strong>${i.title}</strong><br>
          <span style="color:var(--muted);font-size:11px">Rule: ${i.rule_id} · Host: ${i.host || '—'} · Container: ${i.container || '—'}</span>
        </div>
        <div class="form-group">
          <label class="form-label">Suppression Scope</label>
          <select class="form-input" id="fp-scope">
            <option value="container">This container only (${i.container || i.host})</option>
            <option value="host">This host only (${i.host})</option>
            <option value="global">Global — suppress this rule everywhere</option>
          </select>
        </div>
        <div class="form-group">
          <label class="form-label">Reason / Notes</label>
          <textarea class="form-input" id="fp-reason" rows="2" placeholder="e.g. dockerd always restarts on this host during deployments…"></textarea>
        </div>
        <div style="padding:10px;background:#ff8c4211;border:1px solid var(--high);border-radius:6px;font-size:12px;color:var(--high)">
          ⚠ Future incidents matching this rule + scope will be <strong>silently suppressed</strong>. You can remove suppressions from the Tuning tab.
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="IncidentsView._suppressFP('${id}')">Create Suppression</button>
        </div>
      </div>
    `);
  },

  async _suppressFP(incId) {
    const i = this._incidents.find(x => x.id === incId);
    if (!i) return;
    const scope  = document.getElementById('fp-scope')?.value  || 'host';
    const reason = document.getElementById('fp-reason')?.value?.trim()
                || 'Marked as false positive by analyst';
    const payload = {
      rule_id:           i.rule_id,
      host:              scope === 'global' ? '' : (i.host || ''),
      container:         scope === 'container' ? (i.container || '') : '',
      reason,
      close_incident_id: incId,
    };
    try {
      const result = await SIEM_DATA.apiFetch('/api/fp-suppressions', { method:'POST', body: JSON.stringify(payload) });
      App.closeModal();

      // Immediately remove ALL matching incidents from the active list without a reload
      const sup = result.suppression || payload;
      this._incidents = this._incidents.filter(inc => {
        if (inc.rule_id !== sup.rule_id) return true;
        if (sup.host      && (inc.host      || '') !== sup.host)      return true;
        if (sup.container && (inc.container || '') !== sup.container) return true;
        return false; // matched → suppress
      });
      if (this.selected === incId) this.selected = null;
      this._render();

      App.toast(`⊘ False positive suppressed — future "${i.rule_id}" alerts on this scope will be auto-cleared`, 'success');
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  async _restoreIncident(id) {
    if (!confirm('Restore this incident to Active? This does NOT remove the suppression rule (manage suppressions in Tuning → Suppressions).')) return;
    try {
      await SIEM_DATA.apiFetch(`/api/incidents/${id}`, {
        method: 'PUT',
        body: JSON.stringify({ status: 'open', false_positive: false, fp_reason: '' }),
      });
      App.toast('Incident restored to Active', 'success');
      await this._load();
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  showCreateModal() {
    App.showModal('Create Incident', `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div class="form-group">
          <label class="form-label">Title <span style="color:var(--critical)">*</span></label>
          <input class="form-input" id="ni-title" placeholder="Incident title…">
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group">
            <label class="form-label">Severity</label>
            <select class="form-input" id="ni-sev">
              <option value="critical">Critical</option><option value="high">High</option>
              <option value="medium" selected>Medium</option><option value="low">Low</option>
            </select>
          </div>
          <div class="form-group">
            <label class="form-label">Category</label>
            <select class="form-input" id="ni-cat">
              <option>Manual</option><option>CTI</option><option>Correlation Alert</option>
              <option>Docker / Container</option><option>Web Application</option>
              <option>User Behaviour</option><option>Access Control</option><option>Network</option>
            </select>
          </div>
        </div>
        <div class="form-group">
          <label class="form-label">Host / Container</label>
          <input class="form-input" id="ni-host" placeholder="hostname or container name">
        </div>
        <div class="form-group">
          <label class="form-label">Description</label>
          <textarea class="form-input" id="ni-desc" rows="3" placeholder="Describe what happened…"></textarea>
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="IncidentsView._create()">Create Incident</button>
        </div>
      </div>
    `);
  },

  async _create() {
    const title = document.getElementById('ni-title')?.value?.trim();
    if (!title) { App.toast('Title is required', 'error'); return; }
    try {
      await SIEM_DATA.apiFetch('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title,
          severity:    document.getElementById('ni-sev')?.value,
          category:    document.getElementById('ni-cat')?.value,
          host:        document.getElementById('ni-host')?.value?.trim(),
          description: document.getElementById('ni-desc')?.value?.trim(),
        }),
      });
      App.closeModal();
      App.toast('Incident created', 'success');
      await this._load();
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },

  onLive(type, data) {
    if (type === 'ws_incident') {
      // If this incident matches a known suppression rule, ignore it silently
      if (data && this._isSuppressed(data)) return;
      // Otherwise reload to pick it up
      this._load();
    }
    if (type === 'ws_incident_update') {
      // Incident status was synced from a ticket action — patch in-place and re-render
      if (!data) return;
      const idx = this._incidents.findIndex(i => i.id === data.id);
      if (idx !== -1) {
        this._incidents[idx] = { ...this._incidents[idx], ...data };
      } else {
        // Not in current list — may need a load if filters would include it
      }
      this._render();
    }
    if (type === 'ws_fp_suppressed') {
      // Server broadcast when a new FP suppression is created by any client
      // Update local suppression cache and strip matching incidents from view
      if (data?.suppression) {
        const sup = data.suppression;
        if (!this._suppressions.find(s => s.id === sup.id))
          this._suppressions.push(sup);
        this._incidents = this._incidents.filter(inc => !this._isSuppressed(inc));
        if (this.selected && !this._incidents.find(i => i.id === this.selected)) this.selected = null;
        this._render();
      }
    }
  },
};
