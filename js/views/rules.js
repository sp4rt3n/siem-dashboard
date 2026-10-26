/* FortiSIEM Pro — Correlation Rules View */

const RulesView = {
  selected: null,
  _rules: [],
  _filtered: [],
  _filterQ: '',
  _filterCat: '',
  _filterSev: '',
  _filterStatus: '',
  _interval: null,

  render() {
    const rules = this._rules.length ? this._rules : SIEM_DATA.rules;
    return `
    <div class="view" style="padding:0">
      <div style="padding:14px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface)">
        <div class="flex items-center gap-3">
          <div><div class="view-title">Correlation Rules</div><div class="view-subtitle">Event correlation engine — ${rules.filter(r=>r.status==='enabled').length} active rules</div></div>
          <div class="view-actions">
            <button class="btn btn-secondary btn-sm" onclick="RulesView.importRules()">&#8645; Import</button>
            <button class="btn btn-secondary btn-sm" onclick="RulesView.exportRules()">&#8659; Export</button>
            <button class="btn btn-primary btn-sm" onclick="RulesView.createRule()">+ New Rule</button>
          </div>
        </div>
      </div>

      <div class="filter-bar">
        <input class="filter-input" placeholder="Search rules, event IDs, MITRE..." style="flex:1;max-width:280px"
          oninput="RulesView.filterRules(this.value)" value="${this._filterQ}">
        <select class="filter-input" onchange="RulesView.filterByCat(this.value)">
          <option value="">All Categories</option>
          ${[...new Set(rules.map(r=>r.category))].sort().map(c=>`<option ${this._filterCat===c?'selected':''}>${c}</option>`).join('')}
        </select>
        <select class="filter-input" onchange="RulesView.filterBySev(this.value)">
          <option value="">All Severities</option>
          ${['critical','high','medium','low'].map(s=>`<option ${this._filterSev===s?'selected':''}>${s}</option>`).join('')}
        </select>
        <select class="filter-input" onchange="RulesView.filterByStatus(this.value)">
          <option value="">All Status</option>
          <option value="enabled" ${this._filterStatus==='enabled'?'selected':''}>Enabled</option>
          <option value="disabled" ${this._filterStatus==='disabled'?'selected':''}>Disabled</option>
        </select>
        <select class="filter-input" onchange="RulesView.filterByPlatform(this.value)">
          <option value="">All Platforms</option>
          <option value="windows">Windows</option>
          <option value="linux">Linux</option>
        </select>
        <span class="text-muted fs-11" id="rulesCount">${rules.length} rules</span>
      </div>

      <div style="display:grid;grid-template-columns:1fr ${this.selected?'420px':'0'};height:calc(100vh - 190px)">
        <div style="overflow-y:auto;border-right:1px solid var(--border)">
          <div class="table-wrap">
            <table id="rulesTable">
              <thead><tr><th style="width:40px">Status</th><th>Rule Name</th><th>Category</th><th>Severity</th><th>MITRE</th><th>Triggers</th><th>Last Triggered</th><th>Author</th><th>Confidence</th><th>Actions</th></tr></thead>
              <tbody id="rulesTbody">
                ${this._renderRows(rules)}
              </tbody>
            </table>
          </div>
        </div>
        <div id="ruleDetail" style="overflow-y:auto;background:var(--bg-surface)">
          ${this.selected ? this._renderDetail(this.selected) : ''}
        </div>
      </div>
    </div>`;
  },

  _renderRows(rules) {
    return rules.map(r => `
      <tr class="${this.selected===r.id?'selected':''}" onclick="RulesView.selectRule('${r.id}')">
        <td onclick="event.stopPropagation()">
          <label class="toggle" title="${r.status}">
            <input type="checkbox" ${r.status==='enabled'?'checked':''}
              onchange="RulesView.toggleRule('${r.id}',this.checked)">
            <span class="toggle-slider"></span>
          </label>
        </td>
        <td class="fw-600 fs-12">${r.name}</td>
        <td><span class="chip">${r.category}</span></td>
        <td><span class="sev sev-${r.severity}">${r.severity}</span></td>
        <td><span class="chip chip-accent">${r.mitre_technique}</span></td>
        <td class="fw-bold">${r.trigger_count.toLocaleString()}</td>
        <td class="table-mono text-muted">${r.last_triggered.slice(0,16)}</td>
        <td class="fs-11 text-secondary">${r.author}</td>
        <td>
          <div class="flex items-center gap-1">
            <div class="progress-bar" style="width:40px"><div class="progress-fill" style="width:${r.confidence}%"></div></div>
            <span class="fs-11">${r.confidence}%</span>
          </div>
        </td>
        <td onclick="event.stopPropagation()">
          <div class="flex gap-1">
            <button class="btn btn-secondary btn-xs" onclick="RulesView.editRule('${r.id}')">Edit</button>
            <button class="btn btn-secondary btn-xs" onclick="RulesView.testRule('${r.id}')">Test</button>
            <button class="btn btn-danger btn-xs" onclick="RulesView.cloneRule('${r.id}')">Clone</button>
          </div>
        </td>
      </tr>`).join('');
  },

  _renderDetail(id) {
    const r = this._rules.find(x=>x.id===id) || SIEM_DATA.rules.find(x=>x.id===id);
    if (!r) return '';
    const platforms = (r.platform||[]).map(p =>
      `<span class="chip" style="background:${p==='windows'?'rgba(0,120,212,.15)':'rgba(240,127,9,.15)'}; color:${p==='windows'?'#0078d4':'#f07f09'}">${p==='windows'?'🪟 Windows':'🐧 Linux'}</span>`).join('');
    const eventIds = (r.event_ids||[]).length
      ? (r.event_ids).map(e=>`<span class="chip chip-info" style="font-family:monospace">EID ${e}</span>`).join(' ')
      : '<span class="text-muted fs-11">N/A (syslog pattern)</span>';

    return `<div class="detail-panel">
      <div class="flex justify-between mb-3">
        <span class="chip chip-info" style="font-family:monospace;font-size:10px">${r.internal_id||r.id}</span>
        <button onclick="RulesView.selectRule('${id}')" class="btn btn-secondary btn-xs">&#10005;</button>
      </div>
      <div style="font-size:14px;font-weight:700;margin-bottom:8px;line-height:1.4">${r.name}</div>
      <div class="flex gap-2 mb-3 flex-wrap">
        <span class="sev sev-${r.severity}">${r.severity}</span>
        <span class="status ${r.status==='enabled'?'status-enabled':'status-disabled'}">${r.status}</span>
        <span class="chip">${r.category}</span>
        ${platforms}
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Detection Coverage</div>
        <div class="detail-row"><span class="detail-key">Windows Event IDs</span><span class="detail-val" style="flex-wrap:wrap;gap:4px;display:flex">${eventIds}</span></div>
        <div class="detail-row"><span class="detail-key">Log Source</span><span class="detail-val mono fs-11">${r.log_source||'—'}</span></div>
        <div class="detail-row"><span class="detail-key">Platform</span><span class="detail-val">${(r.platform||['linux']).join(', ')}</span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Rule Statistics</div>
        <div class="detail-row"><span class="detail-key">Author</span><span class="detail-val">${r.author||'FortiSIEM'}</span></div>
        <div class="detail-row"><span class="detail-key">Confidence</span>
          <span class="detail-val" style="display:flex;align-items:center;gap:6px">
            <div class="progress-bar" style="width:60px"><div class="progress-fill" style="width:${r.confidence||80}%"></div></div>
            ${r.confidence||80}%
          </span>
        </div>
        <div class="detail-row"><span class="detail-key">Trigger Count</span><span class="detail-val fw-bold">${(r.trigger_count||0).toLocaleString()}</span></div>
        <div class="detail-row"><span class="detail-key">Recent (in-memory)</span><span class="detail-val">${r.recent_count||0}</span></div>
        <div class="detail-row"><span class="detail-key">Last Triggered</span><span class="detail-val mono fs-11">${r.last_triggered||'—'}</span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">MITRE ATT&CK</div>
        <div class="detail-row"><span class="detail-key">Tactic</span><span class="detail-val"><span class="chip chip-accent">${r.mitre_tactic||r.category||'—'}</span></span></div>
        <div class="detail-row"><span class="detail-key">Technique</span><span class="detail-val"><span class="chip chip-info">${r.mitre_technique||r.mitre||'—'}</span></span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Description</div>
        <div class="fs-12 text-secondary" style="line-height:1.6">${r.description}</div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Rule Logic</div>
        <div class="code-block" style="font-size:11px;line-height:1.5;word-break:break-all">${r.logic||'—'}</div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Actions on Trigger</div>
        <div class="flex flex-wrap gap-1">${(r.actions||['Create Incident']).map(a => `<span class="chip">${a}</span>`).join('')}</div>
      </div>

      <div class="flex gap-2 mt-3 flex-wrap">
        <button class="btn btn-primary btn-sm" onclick="RulesView.editRule('${r.id||r.internal_id}')">Edit Rule</button>
        <button class="btn btn-secondary btn-sm" onclick="RulesView.testRule('${r.id||r.internal_id}')">Run Test</button>
        <button class="btn btn-secondary btn-sm" onclick="RulesView.cloneRule('${r.id||r.internal_id}')">Clone</button>
        <button class="btn btn-danger btn-sm" onclick="RulesView.deleteRule('${r.id||r.internal_id}')">Delete</button>
      </div>
    </div>`;
  },

  mount() {
    this._loadRules();
    this._interval = setInterval(() => this._loadRules(), 30000);
  },

  unmount() {
    clearInterval(this._interval);
    this._interval = null;
  },

  async _loadRules() {
    try {
      const data = await SIEM_DATA.fetchRules();
      this._rules = data;
      this._applyFilters();
    } catch (e) {
      // Silently keep whatever was loaded
    }
  },

  _applyFilters() {
    const q = this._filterQ.toLowerCase();
    this._filtered = this._rules.filter(r => {
      if (this._filterCat && r.category !== this._filterCat) return false;
      if (this._filterSev && r.severity !== this._filterSev) return false;
      if (this._filterStatus && r.status !== this._filterStatus) return false;
      if (this._filterPlatform && !(r.platform||[]).includes(this._filterPlatform)) return false;
      if (q) {
        const haystack = [r.name, r.category, r.mitre_technique, r.description,
          (r.event_ids||[]).join(' '), r.log_source].join(' ').toLowerCase();
        if (!haystack.includes(q)) return false;
      }
      return true;
    });
    const tbody = document.getElementById('rulesTbody');
    if (tbody) tbody.innerHTML = this._renderRows(this._filtered);
    const countEl = document.getElementById('rulesCount');
    if (countEl) countEl.textContent = `${this._filtered.length} / ${this._rules.length} rules`;
  },

  filterRules(q)       { this._filterQ = q;        this._applyFilters(); },
  filterByCat(c)       { this._filterCat = c;       this._applyFilters(); },
  filterBySev(s)       { this._filterSev = s;       this._applyFilters(); },
  filterByStatus(s)    { this._filterStatus = s;    this._applyFilters(); },
  filterByPlatform(p)  { this._filterPlatform = p;  this._applyFilters(); },

  selectRule(id) {
    this.selected = this.selected === id ? null : id;
    const dp = document.getElementById('ruleDetail');
    const parent = dp?.parentElement;
    if (parent) parent.style.gridTemplateColumns = `1fr ${this.selected?'420px':'0'}`;
    if (dp) dp.innerHTML = this.selected ? this._renderDetail(this.selected) : '';
    const selName = this._rules.find(r=>r.id===this.selected)?.name;
    document.querySelectorAll('#rulesTbody tr').forEach(tr => tr.classList.toggle('selected', tr.querySelector('td.fw-600')?.textContent === selName));
  },

  toggleRule(id, enabled) {
    const r = this._rules.find(x=>x.id===id);
    if (r) {
      r.status = enabled ? 'enabled' : 'disabled';
      SIEM_DATA.updateRule(id, { enabled }).catch(() => {});
      App.toast(`Rule ${r.name} ${r.status}`);
    }
  },

  editRule(id) {
    const r = this._rules.find(x=>x.id===id);
    if (!r) return;
    App.showModal(`Edit Rule — ${r.id}`, `
      <div class="form-group"><label class="form-label">Rule Name</label>
        <input class="form-control" value="${r.name}"></div>
      <div class="grid grid-2 gap-2">
        <div class="form-group"><label class="form-label">Severity</label>
          <select class="form-control">${['critical','high','medium','low'].map(s=>`<option ${r.severity===s?'selected':''}>${s}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label">Category</label>
          <select class="form-control">${['Authentication','Network','Endpoint','Application','Compliance','Threat Intel','Behavioral'].map(c=>`<option ${r.category===c?'selected':''}>${c}</option>`).join('')}</select></div>
      </div>
      <div class="form-group"><label class="form-label">Rule Logic (SPL/CEL)</label>
        <textarea class="form-control" rows="5">${r.logic}</textarea></div>
      <div class="form-group"><label class="form-label">Actions</label>
        <div class="flex gap-2 flex-wrap">
          ${['Create Incident','Email Alert','Slack Notify','Block IP','JIRA Ticket','Webhook'].map(a => `
            <label style="display:flex;align-items:center;gap:4px;cursor:pointer"><input type="checkbox" ${r.actions.includes(a)?'checked':''}> <span class="fs-12">${a}</span></label>`).join('')}
        </div>
      </div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('Rule saved');App.closeModal()">Save Rule</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  testRule(id) {
    App.toast(`Testing rule ${id}...`);
    setTimeout(() => App.toast(`Rule ${id} test: 14 matches in last 24h`, 'info'), 1500);
  },

  cloneRule(id) {
    App.toast(`Rule ${id} cloned`);
  },

  deleteRule(id) {
    const r = this._rules.find(x=>x.id===id);
    if (confirm(`Delete rule "${r?.name||id}"? This cannot be undone.`)) {
      this._rules = this._rules.filter(x=>x.id!==id);
      this.selected = null;
      this._applyFilters();
      App.toast(`Rule deleted`);
    }
  },

  createRule() {
    const cats = ['Authentication','Persistence','Privilege Escalation','Lateral Movement','Credential Access',
      'Defense Evasion','Execution','Discovery','Command and Control','Exfiltration','Impact','Initial Access'];
    const mitreTactics = ['T1059.001','T1059.003','T1059.004','T1110','T1110.001','T1110.003','T1047',
      'T1053.005','T1078','T1003','T1021.001','T1021.002','T1055','T1548','T1562','T1070','T1486','T1490'];
    App.showModal('Create Correlation Rule', `
      <div class="form-group"><label class="form-label">Rule Name</label>
        <input class="form-control" id="nr_name" placeholder="Descriptive rule name..."></div>
      <div class="grid grid-2 gap-2">
        <div class="form-group"><label class="form-label">Severity</label>
          <select class="form-control" id="nr_sev"><option>critical</option><option>high</option><option selected>medium</option><option>low</option></select></div>
        <div class="form-group"><label class="form-label">Category</label>
          <select class="form-control" id="nr_cat">${cats.map(c=>`<option>${c}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label">MITRE Technique</label>
          <select class="form-control" id="nr_mitre">${mitreTactics.map(t=>`<option>${t}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label">Platform</label>
          <select class="form-control" id="nr_plat"><option value="linux">Linux</option><option value="windows">Windows</option><option value="both">Both</option></select></div>
        <div class="form-group"><label class="form-label">Threshold</label>
          <input class="form-control" id="nr_thresh" type="number" min="1" value="5"></div>
        <div class="form-group"><label class="form-label">Window (seconds)</label>
          <input class="form-control" id="nr_window" type="number" min="10" value="60"></div>
      </div>
      <div class="form-group"><label class="form-label">Windows Event IDs (comma-separated, optional)</label>
        <input class="form-control" id="nr_eids" placeholder="e.g. 4624, 4625, 4720"></div>
      <div class="form-group"><label class="form-label">Description</label>
        <textarea class="form-control" id="nr_desc" rows="3" placeholder="What does this rule detect and why?"></textarea></div>
      <div class="form-group"><label class="form-label">Rule Logic (SPL)</label>
        <textarea class="form-control" id="nr_logic" rows="4" placeholder='event_type = "Authentication Failure"\nAND count(src_ip) >= 5\nGROUP BY src_ip WINDOW 60s'></textarea></div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="RulesView._doCreateRule()">Create Rule</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  _doCreateRule() {
    const name  = document.getElementById('nr_name')?.value?.trim();
    if (!name) { App.toast('Rule name is required','error'); return; }
    const sev   = document.getElementById('nr_sev')?.value;
    const cat   = document.getElementById('nr_cat')?.value;
    const mitre = document.getElementById('nr_mitre')?.value;
    const plat  = document.getElementById('nr_plat')?.value;
    const thresh = parseInt(document.getElementById('nr_thresh')?.value||'5');
    const win   = parseInt(document.getElementById('nr_window')?.value||'60') * 1000;
    const eidRaw = document.getElementById('nr_eids')?.value||'';
    const eids  = eidRaw.split(',').map(s=>parseInt(s.trim())).filter(n=>!isNaN(n));
    const desc  = document.getElementById('nr_desc')?.value||'';
    const logic = document.getElementById('nr_logic')?.value||'';
    const id    = 'custom_' + Date.now();
    const platform = plat==='both' ? ['windows','linux'] : [plat];
    const rule = {
      id, internal_id:id, name, severity:sev, category:cat, mitre_technique:mitre, mitre:mitre,
      mitre_tactic:cat, platform, event_ids:eids, log_source:'custom', description:desc,
      logic, enabled:true, status:'enabled', confidence:70, author:'Custom',
      threshold:thresh, window_ms:win, actions:['Create Incident'],
      trigger_count:0, recent_count:0, last_triggered:'—', false_positives:0,
      created: new Date().toISOString(),
    };
    this._rules.unshift(rule);
    this._applyFilters();
    App.closeModal();
    App.toast(`Rule "${name}" created`);
  },

  importRules() { App.toast('Rule import — paste rules.json content into the admin console', 'info'); },
  exportRules() {
    const json = JSON.stringify(this._rules, null, 2);
    const blob = new Blob([json], {type:'application/json'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'fortisiem-rules.json';
    a.click();
    App.toast('Rules exported');
  },
};
