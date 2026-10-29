/* FortiSIEM Pro — Tickets View */
const TicketsView = {
  _tickets: [],
  _total:   0,
  page:     0,
  pageSize: 25,
  selected: null,
  _detailTab: 'activity',
  filters: { search: '', status: '', priority: '', category: '' },

  // ── Status workflow ──────────────────────────────────────────────────────────
  STATUSES: ['open','in_progress','investigating','escalated','resolved','closed'],
  STATUS_LABEL: {
    open: 'Open', in_progress: 'In Progress', investigating: 'Investigating',
    escalated: 'Escalated', resolved: 'Resolved', closed: 'Closed',
  },
  STATUS_COLOR: {
    open: 'var(--critical)', in_progress: 'var(--info)', investigating: 'var(--high)',
    escalated: 'var(--medium)', resolved: 'var(--low)', closed: 'var(--fg-muted)',
  },
  PRIO_COLOR: {
    critical: 'var(--critical)', high: 'var(--high)',
    medium: 'var(--medium)',    low:  'var(--low)',
  },

  render() {
    const statusOpts = ['','open','in_progress','investigating','escalated','resolved','closed']
      .map(s => `<option value="${s}" ${this.filters.status===s?'selected':''}>${s?this.STATUS_LABEL[s]:'All Statuses'}</option>`).join('');
    const prioOpts = ['','critical','high','medium','low']
      .map(p => `<option value="${p}" ${this.filters.priority===p?'selected':''}>${p||'All Priorities'}</option>`).join('');

    return `
    <div class="view" style="padding:0;position:relative">
      <!-- Header -->
      <div style="padding:12px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);display:flex;align-items:center;gap:12px">
        <div>
          <div class="view-title">Tickets</div>
          <div class="view-subtitle" id="tkt-sub">Incident investigation &amp; escalation tracking</div>
        </div>
        <div class="view-actions" style="margin-left:auto">
          <button class="btn btn-secondary btn-sm" onclick="TicketsView._exportCSV()">↓ Export</button>
          <button class="btn btn-primary btn-sm" onclick="TicketsView._openCreate()">+ New Ticket</button>
        </div>
      </div>

      <!-- Filter Bar -->
      <div class="filter-bar">
        <div class="search-input-wrap" style="flex:1;max-width:280px">
          <span class="search-icon">🔍</span>
          <input type="text" placeholder="Search tickets, ID, assignee..." value="${_esc(this.filters.search)}"
            oninput="TicketsView._onSearch(this.value)">
        </div>
        <select class="filter-input" onchange="TicketsView._onFilter('status',this.value)">${statusOpts}</select>
        <select class="filter-input" onchange="TicketsView._onFilter('priority',this.value)">${prioOpts}</select>
        <select class="filter-input" onchange="TicketsView._onFilter('category',this.value)">
          <option value="">All Categories</option>
          ${['security','availability','performance','compliance','other']
            .map(c=>`<option value="${c}" ${this.filters.category===c?'selected':''}>${c}</option>`).join('')}
        </select>
        <span id="tkt-count" style="font-size:11px;color:var(--fg-muted);margin-left:auto"></span>
      </div>

      <!-- SLA summary strip -->
      <div id="tkt-sla-strip" style="display:flex;gap:0;border-bottom:1px solid var(--border);background:var(--bg-surface)"></div>

      <!-- Split layout -->
      <div style="display:grid;grid-template-columns:1fr ${this.selected?'460px':'0'};height:calc(100vh - 196px)">
        <div style="overflow-y:auto" id="tkt-table-wrap">
          <table style="width:100%;border-collapse:collapse">
            <thead>
              <tr>
                <th style="width:100px">Ticket ID</th>
                <th>Title</th>
                <th style="width:90px">Priority</th>
                <th style="width:110px">Status</th>
                <th style="width:120px">Assignee</th>
                <th style="width:110px">SLA</th>
                <th style="width:110px">Created</th>
              </tr>
            </thead>
            <tbody id="tkt-tbody">
              <tr><td colspan="7" style="text-align:center;padding:40px;color:var(--fg-muted)">
                <span id="tkt-loading">Loading tickets…</span>
              </td></tr>
            </tbody>
          </table>
          <div class="pagination" id="tkt-pag"></div>
        </div>

        <div id="tkt-detail" style="overflow-y:auto;background:var(--bg-surface);border-left:1px solid var(--border)">
          ${this.selected ? this._renderDetail(this.selected) : ''}
        </div>
      </div>
    </div>`;
  },

  mount(container, param) {
    this._load().then(() => {
      if (param?.fromIncident) this._openCreateFromIncident(param.fromIncident);
    });
  },

  onLive(eventName, data) {
    if (eventName === 'ws_ticket' || eventName === 'ws_ticket_update') {
      this._load();
    }
  },

  async _load() {
    if (!SIEM_DATA.serverUrl) return;
    const params = new URLSearchParams({
      limit: this.pageSize, offset: this.page * this.pageSize,
    });
    if (this.filters.status)   params.set('status',   this.filters.status);
    if (this.filters.priority) params.set('priority', this.filters.priority);
    if (this.filters.search)   params.set('search',   this.filters.search);
    if (this.filters.category) params.set('category', this.filters.category);
    try {
      const r = await SIEM_DATA.apiFetch(`/api/tickets?${params}`);
      this._tickets = r.tickets || [];
      this._total   = r.total   || 0;
      this._renderTable();
      this._renderPag();
      this._renderSLA();
      const sub = document.getElementById('tkt-sub');
      if (sub) sub.textContent = `${this._total} ticket${this._total!==1?'s':''}`;
      const cnt = document.getElementById('tkt-count');
      if (cnt) cnt.textContent = `${this._total} total`;
      // refresh detail if open
      if (this.selected) {
        const fresh = this._tickets.find(t => t.id === this.selected.id);
        if (fresh) { this.selected = fresh; this._updateDetail(); }
      }
    } catch {}
  },

  _renderSLA() {
    const strip = document.getElementById('tkt-sla-strip');
    if (!strip) return;
    const now = Date.now();
    const open = this._tickets.filter(t => !['resolved','closed'].includes(t.status));
    const breached  = open.filter(t => t.sla_deadline && now > t.sla_deadline).length;
    const warning   = open.filter(t => t.sla_deadline && now <= t.sla_deadline && (t.sla_deadline - now) < 3600000).length;
    const ok        = open.length - breached - warning;
    const cats = [
      { label: 'SLA Breached', count: breached, color: 'var(--critical)' },
      { label: 'SLA < 1h',     count: warning,  color: 'var(--medium)'  },
      { label: 'SLA OK',       count: ok,        color: 'var(--low)'    },
      { label: 'Total Open',   count: open.length, color: 'var(--info)' },
    ];
    strip.innerHTML = cats.map(c => `
      <div style="padding:7px 18px;border-right:1px solid var(--border);display:flex;align-items:center;gap:8px;flex:1;min-width:0">
        <span style="font-size:18px;font-weight:700;font-variant-numeric:tabular-nums;color:${c.color}">${c.count}</span>
        <span style="font-size:10px;color:var(--fg-muted);text-transform:uppercase;letter-spacing:0.7px">${c.label}</span>
      </div>`).join('');
  },

  _renderTable() {
    const tbody = document.getElementById('tkt-tbody');
    if (!tbody) return;
    if (!this._tickets.length) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:48px;color:var(--fg-muted)">No tickets match the current filters</td></tr>`;
      return;
    }
    tbody.innerHTML = this._tickets.map(t => this._row(t)).join('');
  },

  _row(t) {
    const sel    = this.selected?.id === t.id;
    const closed = t.status === 'closed';
    const now    = Date.now();
    const sla    = this._slaLabel(t, now);
    const statusColor = this.STATUS_COLOR[t.status] || 'var(--fg-muted)';
    const ts  = t.created_at ? new Date(t.created_at).toLocaleDateString() : '—';
    const rowStyle = closed ? 'opacity:0.5;' : '';
    const titleStyle = closed
      ? 'text-decoration:line-through;color:var(--fg-muted);font-weight:400'
      : `font-weight:${t.status==='open'||t.status==='escalated'?'600':'400'}`;
    return `<tr class="${sel?'selected':''}" style="${rowStyle}" onclick="TicketsView.select('${t.id}')">
      <td class="table-mono" style="font-size:11px;color:${closed?'var(--fg-muted)':'var(--accent)'}">${_esc(t.id)}</td>
      <td style="font-size:12px;max-width:260px">
        <div class="truncate" style="${titleStyle}">${_esc(t.title)}</div>
        ${t.incident_id?`<div style="font-size:10px;color:var(--fg-muted)">← ${_esc(t.incident_id)}</div>`:''}
        ${closed&&t.closed_at?`<div style="font-size:10px;color:var(--fg-muted)">Closed ${new Date(t.closed_at).toLocaleDateString()}</div>`:''}
      </td>
      <td><span class="sev sev-${t.priority}" style="${closed?'opacity:0.5':''}}">${t.priority||'—'}</span></td>
      <td><span style="display:inline-flex;align-items:center;gap:4px;font-size:10px;font-weight:600;color:${statusColor}">
        <span style="width:6px;height:6px;border-radius:50%;background:${statusColor};flex-shrink:0"></span>
        ${this.STATUS_LABEL[t.status]||t.status}
      </span></td>
      <td style="font-size:11px;color:var(--fg-secondary)">${_esc(t.assignee||'Unassigned')}</td>
      <td style="font-size:11px">${sla}</td>
      <td style="font-size:11px;color:var(--fg-muted)">${ts}</td>
    </tr>`;
  },

  _slaLabel(t, now) {
    if (['resolved','closed'].includes(t.status)) return `<span style="color:var(--fg-muted)">—</span>`;
    if (!t.sla_deadline) return `<span style="color:var(--fg-muted)">No SLA</span>`;
    const diff = t.sla_deadline - now;
    if (diff < 0) {
      const ago = Math.round(-diff / 3600000);
      return `<span style="color:var(--critical);font-weight:600">⚠ +${ago}h over</span>`;
    }
    if (diff < 3600000) {
      const m = Math.round(diff / 60000);
      return `<span style="color:var(--medium);font-weight:600">${m}m left</span>`;
    }
    const h = Math.round(diff / 3600000);
    return `<span style="color:var(--low)">${h}h left</span>`;
  },

  _renderPag() {
    const pag = document.getElementById('tkt-pag');
    if (!pag) return;
    const total = Math.ceil(this._total / this.pageSize);
    if (total <= 1) { pag.innerHTML = ''; return; }
    let btns = '';
    for (let p = 0; p < Math.min(total, 8); p++) {
      btns += `<button class="page-btn${p===this.page?' active':''}" onclick="TicketsView.goPage(${p})">${p+1}</button>`;
    }
    const s = this.page * this.pageSize + 1;
    const e = Math.min(s + this.pageSize - 1, this._total);
    pag.innerHTML = `<div style="display:flex;align-items:center;gap:5px">${btns}<span style="font-size:11px;color:var(--fg-muted);margin-left:8px">${s}–${e} of ${this._total}</span></div>`;
  },

  select(id) {
    const t = this._tickets.find(x => x.id === id);
    if (!t) return;
    this.selected  = t;
    this._detailTab = 'activity';
    const grid = document.querySelector('#tkt-table-wrap')?.closest('div[style*="grid"]');
    if (grid) grid.style.gridTemplateColumns = '1fr 460px';
    this._updateDetail();
    this._renderTable();
  },

  closeDetail() {
    this.selected = null;
    const grid = document.querySelector('#tkt-table-wrap')?.closest('div[style*="grid"]');
    if (grid) grid.style.gridTemplateColumns = '1fr 0';
    const dp = document.getElementById('tkt-detail');
    if (dp) dp.innerHTML = '';
    this._renderTable();
  },

  _updateDetail() {
    const dp = document.getElementById('tkt-detail');
    if (dp && this.selected) dp.innerHTML = this._renderDetail(this.selected);
  },

  _renderDetail(t) {
    const statusColor = this.STATUS_COLOR[t.status] || 'var(--fg-muted)';
    const now = Date.now();
    const sla = this._slaLabel(t, now);
    const age = t.created_at ? this._age(now - t.created_at) : '—';

    // Build action buttons based on current status
    const actions = this._actionButtons(t);

    const tabs = ['activity','details','json'];
    const tabBar = tabs.map(tb => `
      <button class="tab${this._detailTab===tb?' active':''}"
        onclick="TicketsView._switchDetailTab('${tb}')">${tb.charAt(0).toUpperCase()+tb.slice(1)}</button>`).join('');

    let tabContent = '';
    if (this._detailTab === 'activity') {
      tabContent = this._renderActivity(t);
    } else if (this._detailTab === 'details') {
      tabContent = this._renderDetailFields(t);
    } else {
      tabContent = `<div class="code-block" style="font-size:10px;max-height:400px;overflow:auto">${_esc(JSON.stringify(t,null,2))}</div>
        <button class="btn btn-secondary btn-sm" style="margin-top:8px" onclick="navigator.clipboard.writeText(${JSON.stringify(JSON.stringify(t,null,2))})">Copy JSON</button>`;
    }

    return `<div style="padding:16px">
      <!-- Title row -->
      <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:10px;gap:8px">
        <div style="flex:1;min-width:0">
          <div style="font-size:11px;color:var(--accent);font-family:var(--font-mono);margin-bottom:4px">${_esc(t.id)}</div>
          <div style="font-size:14px;font-weight:700;line-height:1.3">${_esc(t.title)}</div>
        </div>
        <button onclick="TicketsView.closeDetail()" style="background:none;border:none;color:var(--fg-muted);cursor:pointer;font-size:18px;line-height:1;flex-shrink:0">✕</button>
      </div>

      <!-- Status + priority chips -->
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:14px">
        <span style="display:inline-flex;align-items:center;gap:5px;padding:3px 10px;border-radius:10px;font-size:11px;font-weight:700;background:${statusColor}20;color:${statusColor};border:1px solid ${statusColor}40">
          <span style="width:6px;height:6px;border-radius:50%;background:${statusColor}"></span>
          ${this.STATUS_LABEL[t.status]||t.status}
        </span>
        <span class="sev sev-${t.priority}">${t.priority}</span>
        ${t.escalation_tier>0?`<span style="padding:3px 10px;border-radius:10px;font-size:11px;font-weight:700;background:var(--medium-dim);color:var(--medium);border:1px solid rgba(251,191,36,0.25)">Tier ${t.escalation_tier} Escalation</span>`:''}
        ${t.incident_id?`<span class="chip chip-info">↔ ${_esc(t.incident_id)}</span>`:''}
      </div>

      <!-- SLA + age row -->
      <div style="display:flex;gap:16px;margin-bottom:14px;padding:10px 12px;background:var(--bg-elevated);border-radius:var(--radius-sm);border:1px solid var(--border)">
        <div style="flex:1"><div style="font-size:9px;color:var(--fg-muted);text-transform:uppercase;letter-spacing:0.8px;margin-bottom:3px">SLA</div><div style="font-size:12px">${sla}</div></div>
        <div style="flex:1"><div style="font-size:9px;color:var(--fg-muted);text-transform:uppercase;letter-spacing:0.8px;margin-bottom:3px">Age</div><div style="font-size:12px;color:var(--fg-secondary)">${age}</div></div>
        <div style="flex:1"><div style="font-size:9px;color:var(--fg-muted);text-transform:uppercase;letter-spacing:0.8px;margin-bottom:3px">Assignee</div><div style="font-size:12px;color:var(--fg-secondary)">${_esc(t.assignee||'Unassigned')}</div></div>
      </div>

      <!-- Action buttons -->
      <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:16px">${actions}</div>

      <!-- Tabs -->
      <div class="tabs" style="margin-bottom:0">${tabBar}</div>
      <div style="padding:14px 0">${tabContent}</div>
    </div>`;
  },

  _actionButtons(t) {
    const s = t.status;
    const btns = [];

    if (s === 'open') {
      btns.push(`<button class="btn btn-primary btn-sm" onclick="TicketsView._quickStatus('${t.id}','in_progress')">▶ Start Investigation</button>`);
      btns.push(`<button class="btn btn-secondary btn-sm" onclick="TicketsView._openAssign('${t.id}')">👤 Assign</button>`);
    }
    if (s === 'in_progress') {
      btns.push(`<button class="btn btn-primary btn-sm" onclick="TicketsView._quickStatus('${t.id}','investigating')">🔍 Mark Investigating</button>`);
      btns.push(`<button class="btn btn-secondary btn-sm" onclick="TicketsView._openAssign('${t.id}')">👤 Reassign</button>`);
    }
    if (s === 'investigating') {
      btns.push(`<button class="btn btn-success btn-sm" onclick="TicketsView._openResolve('${t.id}')">✓ Resolve</button>`);
    }
    if (!['resolved','closed','escalated'].includes(s)) {
      btns.push(`<button class="btn btn-sm" style="background:var(--medium-dim);color:var(--medium);border-color:rgba(251,191,36,0.3)" onclick="TicketsView._openEscalate('${t.id}')">↑ Escalate</button>`);
    }
    if (s === 'escalated') {
      btns.push(`<button class="btn btn-primary btn-sm" onclick="TicketsView._quickStatus('${t.id}','investigating')">↩ Take Back</button>`);
      btns.push(`<button class="btn btn-success btn-sm" onclick="TicketsView._openResolve('${t.id}')">✓ Resolve</button>`);
    }
    if (s === 'resolved') {
      btns.push(`<button class="btn btn-secondary btn-sm" onclick="TicketsView._quickStatus('${t.id}','open')">↩ Reopen</button>`);
    }
    if (s === 'closed') {
      btns.push(`<button class="btn btn-secondary btn-sm" onclick="TicketsView._quickStatus('${t.id}','open')">↩ Reopen</button>`);
    }

    // Close button available from any non-closed status
    if (s !== 'closed') {
      btns.push(`<button class="btn btn-sm" style="background:#1a1a2e;color:var(--fg-muted);border:1px solid var(--border)" onclick="TicketsView._openClose('${t.id}')">🔒 Close</button>`);
    }

    btns.push(`<button class="btn btn-secondary btn-sm" onclick="TicketsView._openComment('${t.id}')">💬 Comment</button>`);
    btns.push(`<button class="btn btn-danger btn-sm" onclick="TicketsView._delete('${t.id}')">🗑</button>`);

    return btns.join('');
  },

  _renderActivity(t) {
    const comments = [...(t.comments || [])].reverse();
    if (!comments.length) return `<div class="empty-state" style="padding:32px 0"><div class="empty-desc">No activity yet</div></div>`;

    const typeIcon = { created:'🎫', status_change:'🔄', escalation:'⬆', assignment:'👤', comment:'💬', resolution:'✅' };
    const typeColor = {
      created:'var(--info)', status_change:'var(--accent)',
      escalation:'var(--medium)', assignment:'var(--low)',
      comment:'var(--fg-secondary)', resolution:'var(--success)',
    };

    return `<div class="timeline">
      ${comments.map(c => `
        <div class="timeline-item">
          <div class="timeline-dot" style="background:${typeColor[c.type]||'var(--accent)'}"></div>
          <div class="timeline-time">${new Date(c.ts).toLocaleString()} · ${_esc(c.author)}</div>
          <div class="timeline-text" style="font-size:12px">${typeIcon[c.type]||'•'} ${_esc(c.text)}</div>
        </div>`).join('')}
    </div>
    <!-- Add comment inline -->
    <div style="margin-top:16px;padding-top:14px;border-top:1px solid var(--border)">
      <textarea id="inline-comment-${t.id}" class="form-control" rows="2" placeholder="Add a comment..."></textarea>
      <button class="btn btn-primary btn-sm" style="margin-top:6px" onclick="TicketsView._addInlineComment('${t.id}')">Post Comment</button>
    </div>`;
  },

  _renderDetailFields(t) {
    const rows = [
      ['Title',       t.title],
      ['Description', t.description || '—'],
      ['Category',    t.category],
      ['Created By',  t.created_by],
      ['Assignee',    t.assignee || 'Unassigned'],
      ['Incident',    t.incident_id || '—'],
      ['Tags',        (t.tags||[]).join(', ') || '—'],
      ['Created',     t.created_at ? new Date(t.created_at).toLocaleString() : '—'],
      ['Updated',     t.updated_at ? new Date(t.updated_at).toLocaleString() : '—'],
      ['Resolved',    t.resolved_at ? new Date(t.resolved_at).toLocaleString() : '—'],
      ['Closed',      t.closed_at  ? new Date(t.closed_at).toLocaleString()  : '—'],
      ['SLA Deadline',t.sla_deadline ? new Date(t.sla_deadline).toLocaleString() : '—'],
    ];
    if (t.escalation_tier > 0) {
      rows.push(['Escalated To', t.escalated_to]);
      rows.push(['Escalation Reason', t.escalation_reason]);
    }
    if (t.resolution) {
      rows.push(['Resolution', t.resolution]);
      rows.push(['Resolution Notes', t.resolution_notes || '—']);
    }
    return `<div class="detail-section">
      ${rows.map(([k,v])=>`<div class="detail-row"><span class="detail-key">${k}</span><span class="detail-val" style="text-align:right;word-break:break-word">${_esc(String(v))}</span></div>`).join('')}
    </div>`;
  },

  _switchDetailTab(tab) {
    this._detailTab = tab;
    this._updateDetail();
  },

  // ── Quick status change ──────────────────────────────────────────────────────
  async _quickStatus(id, status) {
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ status, actor: 'Analyst' }),
    });
    await this._load();
    App.toast(`Ticket ${status.replace('_',' ')}`, 'success');
  },

  // ── Escalate modal ───────────────────────────────────────────────────────────
  _openEscalate(id) {
    const t = this._tickets.find(x => x.id === id);
    App.showModal(`Escalate Ticket — ${id}`, `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div style="padding:10px 14px;background:var(--medium-dim);border-radius:var(--radius-sm);border:1px solid rgba(251,191,36,0.25);font-size:12px;color:var(--medium)">
          Current tier: ${t?.escalation_tier||0}. Escalating to Tier ${(t?.escalation_tier||0)+1}.
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Escalate To</label>
          <select class="form-control" id="esc-to">
            <option>L2 Security Analyst</option>
            <option>L3 Security Engineer</option>
            <option>SOC Manager</option>
            <option>Incident Response Team</option>
            <option>CISO</option>
          </select>
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Escalation Reason *</label>
          <textarea class="form-control" id="esc-reason" rows="3" placeholder="Why is this being escalated?"></textarea>
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-sm" style="background:var(--medium-dim);color:var(--medium);border-color:rgba(251,191,36,0.3)" onclick="TicketsView._doEscalate('${id}')">↑ Escalate</button>
        </div>
      </div>`, { wide: false });
  },

  async _doEscalate(id) {
    const to     = document.getElementById('esc-to')?.value;
    const reason = document.getElementById('esc-reason')?.value?.trim();
    if (!reason) { App.toast('Escalation reason is required', 'error'); return; }
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ action:'escalate', escalated_to: to, escalation_reason: reason, actor:'Analyst' }),
    });
    App.closeModal();
    await this._load();
    App.toast(`Ticket escalated to ${to}`, 'warning');
  },

  // ── Close modal ──────────────────────────────────────────────────────────────
  _openClose(id) {
    const t = this._tickets.find(x => x.id === id);
    App.showModal(`Close Ticket — ${id}`, `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div style="padding:10px 14px;background:var(--bg-elevated);border-radius:var(--radius-sm);border:1px solid var(--border);font-size:12px;color:var(--fg-secondary)">
          Closing <strong>${_esc(t?.title||id)}</strong>. This will mark the ticket as closed and stop SLA tracking.
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Resolution Type</label>
          <select class="form-control" id="close-res-type">
            <option value="true_positive">True Positive — confirmed threat, handled</option>
            <option value="false_positive">False Positive — not a real threat</option>
            <option value="duplicate">Duplicate — covered by another ticket</option>
            <option value="not_applicable">Not Applicable</option>
            <option value="resolved_by_change">Resolved by Change</option>
            <option value="other">Other</option>
          </select>
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Closing Notes *</label>
          <textarea class="form-control" id="close-notes" rows="4"
            placeholder="Describe what was investigated, what was found, and why this ticket is being closed..."></textarea>
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-sm" style="background:#1a1a2e;color:var(--fg-secondary);border:1px solid var(--border)"
            onclick="TicketsView._doClose('${id}')">🔒 Close Ticket</button>
        </div>
      </div>`, { wide: false });
  },

  async _doClose(id) {
    const resolution       = document.getElementById('close-res-type')?.value;
    const resolution_notes = document.getElementById('close-notes')?.value?.trim();
    if (!resolution_notes) { App.toast('Closing notes are required', 'error'); return; }
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({
        status: 'closed',
        resolution,
        resolution_notes,
        actor: 'Analyst',
      }),
    });
    App.closeModal();
    await this._load();
    App.toast(`Ticket ${id} closed`, 'success');
  },

  // ── Resolve modal ────────────────────────────────────────────────────────────
  _openResolve(id) {
    App.showModal(`Resolve Ticket — ${id}`, `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div class="form-group" style="margin:0">
          <label class="form-label">Resolution Type</label>
          <select class="form-control" id="res-type">
            <option value="true_positive">True Positive</option>
            <option value="false_positive">False Positive</option>
            <option value="duplicate">Duplicate</option>
            <option value="not_applicable">Not Applicable</option>
            <option value="resolved_by_change">Resolved by Change</option>
          </select>
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Resolution Notes *</label>
          <textarea class="form-control" id="res-notes" rows="4" placeholder="Describe what was found and how it was resolved..."></textarea>
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-success btn-sm" onclick="TicketsView._doResolve('${id}')">✓ Mark Resolved</button>
        </div>
      </div>`, { wide: false });
  },

  async _doResolve(id) {
    const resolution       = document.getElementById('res-type')?.value;
    const resolution_notes = document.getElementById('res-notes')?.value?.trim();
    if (!resolution_notes) { App.toast('Resolution notes required', 'error'); return; }
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ status:'resolved', resolution, resolution_notes, actor:'Analyst' }),
    });
    App.closeModal();
    await this._load();
    App.toast('Ticket resolved', 'success');
  },

  // ── Assign modal ─────────────────────────────────────────────────────────────
  _openAssign(id) {
    const t = this._tickets.find(x => x.id === id);
    App.showModal(`Assign Ticket — ${id}`, `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div class="form-group" style="margin:0">
          <label class="form-label">Assign To</label>
          <input class="form-control" id="assign-to" type="text" placeholder="Analyst name" value="${_esc(t?.assignee||'')}">
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary btn-sm" onclick="TicketsView._doAssign('${id}')">Assign</button>
        </div>
      </div>`, { wide: false });
  },

  async _doAssign(id) {
    const assignee = document.getElementById('assign-to')?.value?.trim();
    if (!assignee) { App.toast('Assignee name required', 'error'); return; }
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ action:'assign', assignee, actor:'Analyst' }),
    });
    App.closeModal();
    await this._load();
    App.toast(`Assigned to ${assignee}`, 'success');
  },

  // ── Comment modal ─────────────────────────────────────────────────────────────
  _openComment(id) {
    App.showModal(`Add Comment — ${id}`, `
      <div style="display:flex;flex-direction:column;gap:14px">
        <textarea class="form-control" id="comment-text" rows="4" placeholder="Write your comment..."></textarea>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary btn-sm" onclick="TicketsView._doComment('${id}')">Post Comment</button>
        </div>
      </div>`, { wide: false });
  },

  async _doComment(id) {
    const text = document.getElementById('comment-text')?.value?.trim();
    if (!text) { App.toast('Comment cannot be empty', 'error'); return; }
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ comment: text, actor: 'Analyst' }),
    });
    App.closeModal();
    await this._load();
    App.toast('Comment added', 'success');
  },

  async _addInlineComment(id) {
    const el   = document.getElementById(`inline-comment-${id}`);
    const text = el?.value?.trim();
    if (!text) return;
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, {
      method: 'PUT',
      body: JSON.stringify({ comment: text, actor: 'Analyst' }),
    });
    el.value = '';
    await this._load();
  },

  // ── Create ticket modal ───────────────────────────────────────────────────────
  _openCreateFromIncident(inc) {
    const sevToPrio = { critical:'critical', high:'high', medium:'medium', low:'low' };
    const prio = sevToPrio[inc.severity?.toLowerCase()] || 'high';
    const ts   = inc.timestamp ? new Date(inc.timestamp).toLocaleString() : 'Unknown';
    const desc = [
      `Incident ID : ${inc.id}`,
      `Rule        : ${inc.rule_name || inc.title || '—'}`,
      `Severity    : ${(inc.severity||'').toUpperCase()}`,
      inc.source_ip ? `Source IP   : ${inc.source_ip}` : null,
      inc.host      ? `Host        : ${inc.host}`      : null,
      inc.user      ? `User        : ${inc.user}`      : null,
      inc.mitre_technique ? `MITRE ATT&CK: ${inc.mitre_technique}` : null,
      `Detected    : ${ts}`,
      `Status      : ${inc.status || 'open'}`,
      '',
      'This ticket was raised automatically from the Incidents tab.',
    ].filter(l => l !== null).join('\n');

    App.showModal('Raise Ticket', `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div class="form-group" style="margin:0">
          <label class="form-label">Title *</label>
          <input class="form-control" id="new-tkt-title" type="text"
            value="${_esc(inc.title || inc.rule_name || '')}">
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group" style="margin:0">
            <label class="form-label">Priority</label>
            <select class="form-control" id="new-tkt-prio">
              ${['critical','high','medium','low'].map(p =>
                `<option value="${p}" ${p===prio?'selected':''}>${p.charAt(0).toUpperCase()+p.slice(1)}</option>`
              ).join('')}
            </select>
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">Category</label>
            <select class="form-control" id="new-tkt-cat">
              <option value="security" selected>Security</option>
              <option value="availability">Availability</option>
              <option value="performance">Performance</option>
              <option value="compliance">Compliance</option>
              <option value="other">Other</option>
            </select>
          </div>
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Description</label>
          <textarea class="form-control" id="new-tkt-desc" rows="7"
            style="font-family:monospace;font-size:11px">${_esc(desc)}</textarea>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group" style="margin:0">
            <label class="form-label">Assignee</label>
            <input class="form-control" id="new-tkt-assign" type="text" placeholder="Analyst name (optional)">
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">Linked Incident</label>
            <input class="form-control" id="new-tkt-inc" type="text"
              value="${_esc(inc.id)}" readonly style="opacity:0.7">
          </div>
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="TicketsView._doCreate()">Create Ticket</button>
        </div>
      </div>`, { wide: false });
  },

  _openCreate(incidentId, incidentTitle) {
    App.showModal('New Ticket', `
      <div style="display:flex;flex-direction:column;gap:14px">
        <div class="form-group" style="margin:0">
          <label class="form-label">Title *</label>
          <input class="form-control" id="new-tkt-title" type="text" placeholder="Brief description of the issue"
            value="${incidentTitle ? _esc(incidentTitle) : ''}">
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group" style="margin:0">
            <label class="form-label">Priority</label>
            <select class="form-control" id="new-tkt-prio">
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium" selected>Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">Category</label>
            <select class="form-control" id="new-tkt-cat">
              <option value="security">Security</option>
              <option value="availability">Availability</option>
              <option value="performance">Performance</option>
              <option value="compliance">Compliance</option>
              <option value="other">Other</option>
            </select>
          </div>
        </div>
        <div class="form-group" style="margin:0">
          <label class="form-label">Description</label>
          <textarea class="form-control" id="new-tkt-desc" rows="3" placeholder="Detailed description..."></textarea>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <div class="form-group" style="margin:0">
            <label class="form-label">Assignee</label>
            <input class="form-control" id="new-tkt-assign" type="text" placeholder="Analyst name (optional)">
          </div>
          <div class="form-group" style="margin:0">
            <label class="form-label">Linked Incident</label>
            <input class="form-control" id="new-tkt-inc" type="text" placeholder="INC-xxxx"
              value="${incidentId ? _esc(incidentId) : ''}">
          </div>
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Cancel</button>
          <button class="btn btn-primary" onclick="TicketsView._doCreate()">Create Ticket</button>
        </div>
      </div>`, { wide: false });
  },

  async _doCreate() {
    const title = document.getElementById('new-tkt-title')?.value?.trim();
    if (!title) { App.toast('Title is required', 'error'); return; }
    const body = {
      title,
      priority:    document.getElementById('new-tkt-prio')?.value,
      category:    document.getElementById('new-tkt-cat')?.value,
      description: document.getElementById('new-tkt-desc')?.value?.trim(),
      assignee:    document.getElementById('new-tkt-assign')?.value?.trim(),
      incident_id: document.getElementById('new-tkt-inc')?.value?.trim(),
      created_by:  'Analyst',
    };
    const t = await SIEM_DATA.apiFetch('/api/tickets', { method:'POST', body: JSON.stringify(body) });
    App.closeModal();
    await this._load();
    this.select(t.id);
    App.toast(`Ticket ${t.id} created`, 'success');
  },

  // ── Delete ────────────────────────────────────────────────────────────────────
  async _delete(id) {
    if (!confirm(`Delete ticket ${id}? This cannot be undone.`)) return;
    await SIEM_DATA.apiFetch(`/api/tickets/${id}`, { method: 'DELETE' });
    if (this.selected?.id === id) this.closeDetail();
    await this._load();
    App.toast('Ticket deleted', 'warning');
  },

  // ── Export CSV ────────────────────────────────────────────────────────────────
  _exportCSV() {
    if (!this._tickets.length) { App.toast('No tickets to export', 'warning'); return; }
    const hdr  = 'id,title,status,priority,category,assignee,created_at,sla_deadline,resolution';
    const rows = this._tickets.map(t =>
      [t.id, t.title, t.status, t.priority, t.category, t.assignee||'',
       t.created_at ? new Date(t.created_at).toISOString() : '',
       t.sla_deadline ? new Date(t.sla_deadline).toISOString() : '',
       t.resolution||'']
        .map(v => `"${String(v||'').replace(/"/g,'""')}"`)
        .join(',')
    );
    const blob = new Blob([hdr + '\n' + rows.join('\n')], { type:'text/csv' });
    const a    = document.createElement('a');
    a.href     = URL.createObjectURL(blob);
    a.download = `fortisiem-tickets-${new Date().toISOString().slice(0,10)}.csv`;
    a.click();
    URL.revokeObjectURL(a.href);
  },

  // ── Helpers ───────────────────────────────────────────────────────────────────
  _age(ms) {
    if (ms < 3600000)   return `${Math.round(ms/60000)}m`;
    if (ms < 86400000)  return `${Math.round(ms/3600000)}h`;
    return `${Math.round(ms/86400000)}d`;
  },

  _onFilter(key, val) { this.filters[key] = val; this.page = 0; this._load(); },
  _searchTimer: null,
  _onSearch(val) {
    this.filters.search = val;
    clearTimeout(this._searchTimer);
    this._searchTimer = setTimeout(() => { this.page = 0; this._load(); }, 400);
  },
  goPage(p) { this.page = p; this._load(); },
};

// helper (shared across views)
function _esc(s) {
  return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
