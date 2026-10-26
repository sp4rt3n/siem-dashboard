/* FortiSIEM Pro — Administration View */

const AdminView = {
  activeTab: 'collectors',
  _logsData: [],
  _usersData: [],
  _logsFilter: { level: '', action: '', search: '' },
  _logsOffset: 0,
  _logsLimit: 50,
  _logsTimer: null,

  render() {
    return `
    <div class="view" style="padding:0">
      <div style="padding:14px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface)">
        <div class="flex items-center gap-3">
          <div><div class="view-title">Administration</div><div class="view-subtitle">System configuration, collectors, users, and integrations</div></div>
        </div>
      </div>
      <div style="padding:0 16px;background:var(--bg-surface);border-bottom:1px solid var(--border)">
        <div class="tabs" style="margin-bottom:0">
          ${['collectors','users','integrations','storage','notifications','general','logs'].map(t => `
            <button class="tab ${this.activeTab===t?'active':''}" onclick="AdminView.switchTab('${t}')">${t.charAt(0).toUpperCase()+t.slice(1)}</button>`).join('')}
        </div>
      </div>
      <div style="padding:20px" id="adminContent">
        ${this._renderTab()}
      </div>
    </div>`;
  },

  mount() {
    if (this.activeTab === 'logs') this._loadLogs();
    else if (this.activeTab === 'users') this._loadUsers();
  },

  unmount() {
    clearInterval(this._logsTimer);
    this._logsTimer = null;
  },

  switchTab(t) {
    clearInterval(this._logsTimer);
    this._logsTimer = null;
    this.activeTab = t;
    document.querySelectorAll('.tab').forEach(el => el.classList.toggle('active', el.textContent.toLowerCase()===t));
    const c = document.getElementById('adminContent');
    if (c) c.innerHTML = this._renderTab();
    if (t === 'logs') this._loadLogs();
    else if (t === 'users') this._loadUsers();
  },

  _renderTab() {
    switch(this.activeTab) {
      case 'collectors': return this._collectors();
      case 'users': return this._usersShell();
      case 'integrations': return this._integrations();
      case 'storage': return this._storage();
      case 'notifications': return this._notifications();
      case 'general': return this._general();
      case 'logs': return this._logsShell();
      default: return this._collectors();
    }
  },

  _collectors() {
    const cols = SIEM_DATA.collectors;
    const totalEPS = cols.reduce((s,c)=>s+c.eps,0);
    return `
      <div class="grid grid-4 mb-4">
        <div class="stat-tile" style="--tile-color:var(--low)"><div class="stat-label">Active Collectors</div><div class="stat-value text-low">${cols.filter(c=>c.status==='running').length}</div></div>
        <div class="stat-tile" style="--tile-color:var(--accent)"><div class="stat-label">Total EPS</div><div class="stat-value">${totalEPS.toLocaleString()}</div></div>
        <div class="stat-tile" style="--tile-color:var(--warning)"><div class="stat-label">Warnings</div><div class="stat-value text-medium">${cols.filter(c=>c.status==='warning').length}</div></div>
        <div class="stat-tile" style="--tile-color:var(--critical)"><div class="stat-label">Failed</div><div class="stat-value text-critical">${cols.filter(c=>c.status==='error').length}</div></div>
      </div>
      <div class="card mb-4">
        <div class="card-header">
          <span class="card-title">Log Collectors</span>
          <button class="btn btn-primary btn-sm" onclick="AdminView.addCollector()">+ Add Collector</button>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Collector Name</th><th>Type</th><th>IP</th><th>Org</th><th>EPS</th><th>Last Event</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody>
              ${cols.map(c => `<tr>
                <td class="fw-600">${c.name}</td>
                <td><span class="chip">${c.type}</span></td>
                <td class="table-mono">${c.ip}</td>
                <td>${c.org}</td>
                <td class="fw-bold">${c.eps.toLocaleString()}</td>
                <td class="table-mono text-muted">${c.last_event.slice(0,16)}</td>
                <td>
                  <span class="status ${c.status==='running'?'status-active':c.status==='warning'?'status-investigating':'status-open'}">
                    ${c.status==='running'?'&#9679; Running':c.status==='warning'?'&#9888; Warning':'&#10007; Error'}
                  </span>
                </td>
                <td>
                  <div class="flex gap-1">
                    <button class="btn btn-secondary btn-xs" onclick="App.toast('Collector configured')">Configure</button>
                    <button class="btn btn-secondary btn-xs" onclick="App.toast('Collector restarted')">Restart</button>
                    <button class="btn btn-danger btn-xs" onclick="App.toast('Collector removed')">Remove</button>
                  </div>
                </td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <!-- Log Source Map -->
      <div class="card">
        <div class="card-header"><span class="card-title">Log Source Statistics (Last Hour)</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Source</th><th>Format</th><th>Events</th><th>Parse Rate</th><th>Drop Rate</th></tr></thead>
            <tbody>
              ${[
                {src:'FortiGate-200F',fmt:'CEF',evts:45230,parse:99.8,drop:0.2},
                {src:'Windows DC (WinRM)',fmt:'EVTX',evts:23100,parse:98.5,drop:1.5},
                {src:'CrowdStrike EDR',fmt:'JSON',evts:18940,parse:100,drop:0},
                {src:'AWS CloudTrail',fmt:'JSON',evts:12300,parse:99.9,drop:0.1},
                {src:'Snort IDS',fmt:'Syslog',evts:8900,parse:97.2,drop:2.8},
                {src:'Cisco ASA',fmt:'Syslog',evts:34500,parse:99.5,drop:0.5},
                {src:'O365 Audit Logs',fmt:'JSON',evts:5670,parse:100,drop:0},
              ].map(r => `<tr>
                <td class="fw-600">${r.src}</td>
                <td><span class="chip">${r.fmt}</span></td>
                <td class="fw-bold">${r.evts.toLocaleString()}</td>
                <td class="text-low">${r.parse}%</td>
                <td class="${r.drop>1?'text-high':'text-muted'}">${r.drop}%</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
  },

  _usersShell() {
    return `
      <div class="card">
        <div class="card-header">
          <span class="card-title">User Management</span>
          <div class="flex gap-2">
            <button class="btn btn-primary btn-sm" onclick="AdminView.addUser()">+ Add User</button>
          </div>
        </div>
        <div id="usersTableWrap">
          <div style="padding:24px;text-align:center;color:var(--text-muted)">Loading users…</div>
        </div>
      </div>`;
  },

  async _loadUsers() {
    try {
      const data = await SIEM_DATA.apiFetch('/api/admin/users');
      this._usersData = data.users || [];
      this._renderUsersTable();
    } catch(e) {
      const w = document.getElementById('usersTableWrap');
      if (w) w.innerHTML = `<div style="padding:24px;color:var(--critical)">Failed to load users: ${e.message}</div>`;
    }
  },

  _renderUsersTable() {
    const w = document.getElementById('usersTableWrap');
    if (!w) return;
    const users = this._usersData;
    if (!users.length) { w.innerHTML = '<div style="padding:24px;text-align:center;color:var(--text-muted)">No users found.</div>'; return; }
    w.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead><tr><th>Username</th><th>Role</th><th>Email</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            ${users.map(u => `<tr>
              <td><div class="flex items-center gap-2">
                <div class="avatar" style="width:24px;height:24px;font-size:9px;flex-shrink:0">${u.username.slice(0,2).toUpperCase()}</div>
                <span class="fw-600">${u.username}</span>
              </div></td>
              <td><span class="chip">${u.role || 'User'}</span></td>
              <td class="text-secondary fs-11">${u.email || '—'}</td>
              <td><span class="status ${u.status==='active'?'status-active':'status-closed'}">${u.status || 'active'}</span></td>
              <td>
                <div class="flex gap-1">
                  <button class="btn btn-secondary btn-xs" onclick="AdminView.editUser('${u.id}','${u.username}','${u.role || ''}','${u.email || ''}')">Edit</button>
                  <button class="btn btn-secondary btn-xs" onclick="AdminView.resetPw('${u.id}','${u.username}')">Reset PW</button>
                  ${u.username!=='admin'?`<button class="btn btn-danger btn-xs" onclick="AdminView.deleteUser('${u.id}','${u.username}')">Delete</button>`:''}
                </div>
              </td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>`;
  },

  editUser(id, username, role, email) {
    const ROLES = ['Super Admin','SOC Analyst L1','SOC Analyst L2','SOC Analyst L3','Incident Responder','Compliance Officer','Read Only'];
    App.showModal(`Edit User: ${username}`, `
      <div class="form-group"><label class="form-label">Email</label>
        <input class="form-control" id="editEmail" value="${email}"></div>
      <div class="form-group"><label class="form-label">Role</label>
        <select class="form-control" id="editRole">
          ${ROLES.map(r=>`<option ${r===role?'selected':''}>${r}</option>`).join('')}
        </select></div>
      <div class="form-group"><label class="form-label">Status</label>
        <select class="form-control" id="editStatus"><option value="active">Active</option><option value="inactive">Inactive</option></select></div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="AdminView._doEditUser('${id}')">Save</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  async _doEditUser(id) {
    const email  = document.getElementById('editEmail')?.value.trim();
    const role   = document.getElementById('editRole')?.value;
    const status = document.getElementById('editStatus')?.value;
    try {
      await SIEM_DATA.apiFetch(`/api/admin/users/${id}`, { method:'PUT', body: JSON.stringify({ email, role, status }) });
      App.closeModal();
      App.toast('User updated', 'success');
      this._loadUsers();
    } catch(e) { App.toast('Error: ' + e.message, 'error'); }
  },

  resetPw(id, username) {
    App.showModal(`Reset Password: ${username}`, `
      <div class="form-group"><label class="form-label">New Password</label>
        <input class="form-control" type="password" id="newPw" placeholder="Min 6 characters"></div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="AdminView._doResetPw('${id}')">Reset</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  async _doResetPw(id) {
    const pw = document.getElementById('newPw')?.value;
    if (!pw || pw.length < 6) { App.toast('Password must be at least 6 characters', 'error'); return; }
    try {
      await SIEM_DATA.apiFetch(`/api/admin/users/${id}`, { method:'PUT', body: JSON.stringify({ password: pw }) });
      App.closeModal();
      App.toast('Password reset', 'success');
    } catch(e) { App.toast('Error: ' + e.message, 'error'); }
  },

  async deleteUser(id, username) {
    if (!confirm(`Delete user "${username}"? This cannot be undone.`)) return;
    try {
      await SIEM_DATA.apiFetch(`/api/admin/users/${id}`, { method:'DELETE' });
      App.toast(`User "${username}" deleted`);
      this._loadUsers();
    } catch(e) { App.toast('Error: ' + e.message, 'error'); }
  },

  _integrations() {
    const integrations = [
      {name:'Active Directory / LDAP', category:'Identity', status:'connected', icon:'👥'},
      {name:'ServiceNow ITSM', category:'Ticketing', status:'connected', icon:'🎫'},
      {name:'Jira Software', category:'Ticketing', status:'connected', icon:'🔧'},
      {name:'Slack', category:'Notification', status:'connected', icon:'💬'},
      {name:'PagerDuty', category:'Alerting', status:'disconnected', icon:'🚨'},
      {name:'Splunk', category:'SIEM', status:'connected', icon:'📊'},
      {name:'CrowdStrike EDR', category:'Endpoint', status:'connected', icon:'🛡'},
      {name:'Tenable.io', category:'Vuln Mgmt', status:'connected', icon:'🔍'},
      {name:'AWS Security Hub', category:'Cloud', status:'connected', icon:'☁'},
      {name:'Microsoft Sentinel', category:'SIEM', status:'disconnected', icon:'🔷'},
      {name:'VirusTotal API', category:'Threat Intel', status:'connected', icon:'🔬'},
      {name:'Shodan', category:'Threat Intel', status:'connected', icon:'🌐'},
    ];
    return `<div class="grid grid-3">
      ${integrations.map(i => `
        <div class="card">
          <div class="card-body">
            <div class="flex items-center gap-3 mb-3">
              <div style="font-size:24px">${i.icon}</div>
              <div>
                <div class="fw-600">${i.name}</div>
                <div class="text-muted fs-11">${i.category}</div>
              </div>
            </div>
            <div class="flex justify-between items-center">
              <span class="status ${i.status==='connected'?'status-active':'status-open'}">${i.status}</span>
              <div class="flex gap-1">
                <button class="btn btn-secondary btn-xs" onclick="App.toast('${i.name} configured')">Configure</button>
                <button class="btn ${i.status==='connected'?'btn-danger':'btn-success'} btn-xs"
                  onclick="App.toast('${i.name} ${i.status==='connected'?'disconnected':'connected'}')">
                  ${i.status==='connected'?'Disconnect':'Connect'}
                </button>
              </div>
            </div>
          </div>
        </div>`).join('')}
    </div>`;
  },

  _storage() {
    return `
      <div class="grid grid-2 mb-4">
        <div class="card">
          <div class="card-header"><span class="card-title">Storage Overview</span></div>
          <div class="card-body">
            ${[
              {label:'Hot Storage (NVMe)', used:2.4, total:10, unit:'TB'},
              {label:'Warm Storage (SSD)', used:18, total:50, unit:'TB'},
              {label:'Cold Storage (Archive)', used:120, total:500, unit:'TB'},
            ].map(s => {
              const pct = Math.round(s.used/s.total*100);
              return `<div class="mb-4">
                <div class="flex justify-between mb-2">
                  <span class="fs-12 fw-600">${s.label}</span>
                  <span class="fs-12">${s.used} / ${s.total} ${s.unit} (${pct}%)</span>
                </div>
                <div class="progress-bar"><div class="progress-fill" style="width:${pct}%;background:${pct>85?'var(--critical)':pct>70?'var(--medium)':'var(--low)'}"></div></div>
              </div>`;
            }).join('')}
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Retention Policy</span></div>
          <div class="card-body">
            ${[
              {tier:'Hot',days:'90 days',rate:'~27GB/day',compress:'None'},
              {tier:'Warm',days:'1 year',rate:'~8GB/day (compressed)',compress:'LZ4'},
              {tier:'Cold',days:'7 years',rate:'~2GB/day (compressed)',compress:'Zstd'},
            ].map(r => `<div class="mb-3 p-3" style="background:var(--bg-elevated);border-radius:var(--radius-sm);border:1px solid var(--border)">
              <div class="flex justify-between mb-1">
                <span class="fw-600">${r.tier} Tier</span>
                <span class="chip chip-info">${r.days}</span>
              </div>
              <div class="text-muted fs-11">Ingest: ${r.rate} &nbsp;|&nbsp; Compression: ${r.compress}</div>
            </div>`).join('')}
            <button class="btn btn-secondary btn-sm" onclick="App.toast('Retention policy editor')">Edit Policy</button>
          </div>
        </div>
      </div>`;
  },

  _notifications() {
    return `
      <div class="grid grid-2">
        <div class="card">
          <div class="card-header"><span class="card-title">Notification Channels</span></div>
          <div class="card-body">
            ${[
              {name:'Email (SMTP)', enabled:true, config:'smtp.corp.local:587'},
              {name:'Slack', enabled:true, config:'#soc-alerts channel'},
              {name:'PagerDuty', enabled:false, config:'Not configured'},
              {name:'Microsoft Teams', enabled:true, config:'SOC Team webhook'},
              {name:'SMS (Twilio)', enabled:false, config:'Not configured'},
              {name:'Webhook', enabled:true, config:'https://hooks.corp.local/siem'},
            ].map(n => `<div class="flex items-center gap-3 mb-3">
              <label class="toggle"><input type="checkbox" ${n.enabled?'checked':''} onchange="App.toast('${n.name} ${n.enabled?'disabled':'enabled'}')"><span class="toggle-slider"></span></label>
              <div style="flex:1">
                <div class="fw-600 fs-12">${n.name}</div>
                <div class="text-muted" style="font-size:10px">${n.config}</div>
              </div>
              <button class="btn btn-secondary btn-xs" onclick="App.toast('Configuring ${n.name}')">Configure</button>
            </div>`).join('')}
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Alert Thresholds</span></div>
          <div class="card-body">
            <div class="form-group"><label class="form-label">Critical Alert Minimum Severity</label>
              <select class="form-control"><option>Critical only</option><option selected>High and above</option></select></div>
            <div class="form-group"><label class="form-label">Alert Digest Interval</label>
              <select class="form-control"><option>Immediate</option><option selected>5 minutes</option><option>15 minutes</option><option>1 hour</option></select></div>
            <div class="form-group"><label class="form-label">Business Hours (alerts suppressed outside)</label>
              <div class="flex gap-2">
                <input class="form-control" type="time" value="08:00" style="flex:1">
                <span class="flex items-center text-muted">to</span>
                <input class="form-control" type="time" value="18:00" style="flex:1">
              </div>
            </div>
            <div class="form-group"><label class="form-label">On-Call Escalation After (minutes)</label>
              <input class="form-control" type="number" value="15"></div>
            <button class="btn btn-primary" onclick="App.toast('Notification settings saved')">Save Settings</button>
          </div>
        </div>
      </div>`;
  },

  _general() {
    return `
      <div class="grid grid-2">
        <div class="card">
          <div class="card-header"><span class="card-title">System Settings</span></div>
          <div class="card-body">
            <div class="form-group"><label class="form-label">Organization Name</label>
              <input class="form-control" value="ACME Corp SOC"></div>
            <div class="form-group"><label class="form-label">Timezone</label>
              <select class="form-control"><option selected>UTC</option><option>UTC-5 (EST)</option><option>UTC+1 (CET)</option></select></div>
            <div class="form-group"><label class="form-label">Session Timeout</label>
              <select class="form-control"><option>15 minutes</option><option selected>30 minutes</option><option>1 hour</option><option>8 hours</option></select></div>
            <div class="form-group"><label class="form-label">Audit Log Retention</label>
              <select class="form-control"><option>6 months</option><option selected>1 year</option><option>3 years</option></select></div>
            <button class="btn btn-primary" onclick="App.toast('Settings saved')">Save Settings</button>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">License & System Info</span></div>
          <div class="card-body">
            <div class="detail-row"><span class="detail-key">Version</span><span class="detail-val fw-bold">FortiSIEM Pro v7.4.0</span></div>
            <div class="detail-row"><span class="detail-key">License</span><span class="detail-val text-low">Enterprise — Active</span></div>
            <div class="detail-row"><span class="detail-key">Licensed EPS</span><span class="detail-val">50,000 EPS</span></div>
            <div class="detail-row"><span class="detail-key">Nodes</span><span class="detail-val">Supervisor + 3 Workers</span></div>
            <div class="detail-row"><span class="detail-key">Uptime</span><span class="detail-val text-low">47 days, 3 hours</span></div>
            <div class="detail-row"><span class="detail-key">CPU Usage</span><span class="detail-val">34%</span></div>
            <div class="detail-row"><span class="detail-key">Memory</span><span class="detail-val">68% (54/80 GB)</span></div>
            <div class="detail-row"><span class="detail-key">Last Backup</span><span class="detail-val">2026-10-12 02:00</span></div>
            <hr class="divider">
            <button class="btn btn-secondary btn-sm" onclick="App.toast('Checking for updates...')">Check for Updates</button>
            <button class="btn btn-secondary btn-sm mt-2" onclick="App.toast('Backup started...')">Backup Now</button>
          </div>
        </div>
      </div>`;
  },

  addCollector() {
    App.showModal('Add Log Collector', `
      <div class="form-group"><label class="form-label">Collector Name</label><input class="form-control" placeholder="COLLECTOR-01"></div>
      <div class="grid grid-2 gap-2">
        <div class="form-group"><label class="form-label">Type</label>
          <select class="form-control">${['Syslog','WMI','JDBC','REST API','CloudTrail','Snort','Netflow','CEF/LEEF'].map(t=>`<option>${t}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label">Port</label>
          <input class="form-control" value="514"></div>
        <div class="form-group"><label class="form-label">IP / Hostname</label>
          <input class="form-control" placeholder="0.0.0.0"></div>
        <div class="form-group"><label class="form-label">Organization</label>
          <select class="form-control"><option>HQ</option><option>DMZ</option><option>PCI</option><option>DEV</option><option>OT</option></select></div>
      </div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('Collector added');App.closeModal()">Add Collector</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  addUser() {
    const ROLES = ['Super Admin','SOC Analyst L1','SOC Analyst L2','SOC Analyst L3','Incident Responder','Compliance Officer','Read Only'];
    App.showModal('Add User', `
      <div class="grid grid-2 gap-2">
        <div class="form-group"><label class="form-label">Username</label><input class="form-control" id="newUsername"></div>
        <div class="form-group"><label class="form-label">Email</label><input class="form-control" type="email" id="newEmail"></div>
        <div class="form-group"><label class="form-label">Password</label><input class="form-control" type="password" id="newPassword" placeholder="Min 6 characters"></div>
        <div class="form-group"><label class="form-label">Role</label>
          <select class="form-control" id="newRole">${ROLES.map(r=>`<option>${r}</option>`).join('')}</select></div>
      </div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="AdminView._doAddUser()">Create User</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  async _doAddUser() {
    const username = document.getElementById('newUsername')?.value.trim();
    const email    = document.getElementById('newEmail')?.value.trim();
    const password = document.getElementById('newPassword')?.value;
    const role     = document.getElementById('newRole')?.value;
    if (!username || !password) { App.toast('Username and password required', 'error'); return; }
    if (password.length < 6)   { App.toast('Password must be at least 6 characters', 'error'); return; }
    try {
      await SIEM_DATA.apiFetch('/api/admin/users', { method:'POST', body: JSON.stringify({ username, email, password, role }) });
      App.closeModal();
      App.toast(`User "${username}" created`, 'success');
      this._loadUsers();
    } catch(e) { App.toast('Error: ' + e.message, 'error'); }
  },

  // ── Audit Logs ────────────────────────────────────────────
  _logsShell() {
    return `
      <div class="card" style="margin-bottom:16px">
        <div class="card-header">
          <span class="card-title">Audit Logs</span>
          <div class="flex gap-2 items-center">
            <select class="form-control" id="logLevelFilter" style="width:110px"
              onchange="AdminView._onLogsFilter()">
              <option value="">All Levels</option>
              <option value="info">Info</option>
              <option value="warn">Warn</option>
              <option value="error">Error</option>
            </select>
            <select class="form-control" id="logActionFilter" style="width:140px"
              onchange="AdminView._onLogsFilter()">
              <option value="">All Actions</option>
              <option value="login">Login</option>
              <option value="logout">Logout</option>
              <option value="login_fail">Login Fail</option>
              <option value="unauthorized">Unauthorized</option>
              <option value="config_change">Config Change</option>
              <option value="user_add">User Add</option>
              <option value="user_edit">User Edit</option>
              <option value="user_delete">User Delete</option>
              <option value="pw_change">Password Change</option>
            </select>
            <input class="form-control" id="logSearchFilter" placeholder="Search…" style="width:180px"
              oninput="AdminView._onLogsFilter()">
            <button class="btn btn-secondary btn-sm" onclick="AdminView._loadLogs()">&#8635; Refresh</button>
          </div>
        </div>
        <div id="logsTableWrap">
          <div style="padding:24px;text-align:center;color:var(--text-muted)">Loading audit logs…</div>
        </div>
      </div>`;
  },

  _onLogsFilter() {
    this._logsFilter.level  = document.getElementById('logLevelFilter')?.value  || '';
    this._logsFilter.action = document.getElementById('logActionFilter')?.value || '';
    this._logsFilter.search = document.getElementById('logSearchFilter')?.value || '';
    this._logsOffset = 0;
    this._loadLogs();
  },

  async _loadLogs() {
    const params = new URLSearchParams({ limit: this._logsLimit, offset: this._logsOffset });
    if (this._logsFilter.level)  params.set('level',  this._logsFilter.level);
    if (this._logsFilter.action) params.set('action', this._logsFilter.action);
    if (this._logsFilter.search) params.set('search', this._logsFilter.search);
    try {
      const data = await SIEM_DATA.apiFetch('/api/admin/logs?' + params);
      this._logsData = data.logs || [];
      this._renderLogsTable(data);
      // Auto-refresh every 10s while on logs tab
      if (!this._logsTimer && this.activeTab === 'logs') {
        this._logsTimer = setInterval(() => {
          if (this.activeTab === 'logs') this._loadLogs();
        }, 10000);
      }
    } catch(e) {
      const w = document.getElementById('logsTableWrap');
      if (w) w.innerHTML = `<div style="padding:24px;color:var(--critical)">Failed to load logs: ${e.message}</div>`;
    }
  },

  _renderLogsTable(data) {
    const w = document.getElementById('logsTableWrap');
    if (!w) return;
    const logs  = data.logs || [];
    const total = data.total || 0;
    const LEVEL_CLASS = { info: 'status-closed', warn: 'status-investigating', error: 'status-open' };
    const ACTION_COLOR = {
      login:'var(--low)', logout:'var(--text-muted)', login_fail:'var(--critical)',
      unauthorized:'var(--critical)', config_change:'var(--warning)', user_add:'var(--info)',
      user_edit:'var(--info)', user_delete:'var(--critical)', pw_change:'var(--warning)',
    };
    if (!logs.length) { w.innerHTML = '<div style="padding:24px;text-align:center;color:var(--text-muted)">No log entries match the current filter.</div>'; return; }

    const prevDis = this._logsOffset <= 0 ? 'disabled' : '';
    const nextDis = (this._logsOffset + this._logsLimit) >= total ? 'disabled' : '';

    w.innerHTML = `
      <div class="table-wrap">
        <table style="font-size:12px">
          <thead><tr>
            <th style="width:160px">Timestamp</th>
            <th style="width:70px">Level</th>
            <th style="width:130px">Action</th>
            <th style="width:110px">User</th>
            <th style="width:110px">IP Address</th>
            <th>Details</th>
          </tr></thead>
          <tbody>
            ${logs.map(e => `<tr>
              <td class="table-mono" style="color:var(--text-muted)">${e.ts ? e.ts.replace('T',' ').slice(0,19) : '—'}</td>
              <td><span class="status ${LEVEL_CLASS[e.level]||'status-closed'}" style="font-size:10px">${e.level||'info'}</span></td>
              <td style="color:${ACTION_COLOR[e.action]||'var(--fg)'};font-weight:600">${e.action||'—'}</td>
              <td class="fw-600">${e.user||'system'}</td>
              <td class="table-mono" style="color:var(--text-muted)">${e.ip||'—'}</td>
              <td style="max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${(e.details||'').replace(/"/g,'&quot;')}">${e.details||'—'}</td>
            </tr>`).join('')}
          </tbody>
        </table>
      </div>
      <div style="padding:12px 16px;display:flex;justify-content:space-between;align-items:center;border-top:1px solid var(--border);font-size:12px;color:var(--text-muted)">
        <span>${total.toLocaleString()} total entries</span>
        <div class="flex gap-2">
          <button class="btn btn-secondary btn-xs" ${prevDis}
            onclick="AdminView._logsOffset=Math.max(0,AdminView._logsOffset-AdminView._logsLimit);AdminView._loadLogs()">← Prev</button>
          <span>Showing ${this._logsOffset+1}–${Math.min(this._logsOffset+this._logsLimit, total)}</span>
          <button class="btn btn-secondary btn-xs" ${nextDis}
            onclick="AdminView._logsOffset+=AdminView._logsLimit;AdminView._loadLogs()">Next →</button>
        </div>
      </div>`;
  },
};
