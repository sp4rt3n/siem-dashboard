/* FortiSIEM Pro — Assets / CMDB View */

const AssetsView = {
  selected: null, activeTab: 'inventory',
  render() {
    return `
    <div class="view" style="padding:0">
      <div style="padding:14px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface)">
        <div class="flex items-center gap-3">
          <div><div class="view-title">Asset Management</div><div class="view-subtitle">CMDB inventory, discovery, and risk assessment</div></div>
          <div class="view-actions">
            <button class="btn btn-secondary btn-sm" onclick="AssetsView.runDiscovery()">&#128270; Discover</button>
            <button class="btn btn-secondary btn-sm" onclick="AssetsView.exportAssets()">&#8659; Export</button>
            <button class="btn btn-primary btn-sm" onclick="AssetsView.addAsset()">+ Add Asset</button>
          </div>
        </div>
      </div>
      <div style="padding:0 16px;background:var(--bg-surface);border-bottom:1px solid var(--border)">
        <div class="tabs" style="margin-bottom:0">
          ${['inventory','cmdb','groups','discovery'].map(t => `
            <button class="tab ${this.activeTab===t?'active':''}" onclick="AssetsView.switchTab('${t}')">${t.charAt(0).toUpperCase()+t.slice(1)}</button>`).join('')}
        </div>
      </div>

      <!-- Stats -->
      <div class="grid grid-4 mb-0" style="gap:0;border-bottom:1px solid var(--border)">
        ${[
          {label:'Total Assets',val:SIEM_DATA.assets.length,color:'accent'},
          {label:'Active',val:SIEM_DATA.assets.filter(a=>a.status==='active').length,color:'low'},
          {label:'Critical Assets',val:SIEM_DATA.assets.filter(a=>a.criticality==='critical').length,color:'critical'},
          {label:'With Open Incidents',val:SIEM_DATA.assets.filter(a=>a.open_incidents>0).length,color:'high'},
        ].map(s => `<div style="padding:12px 20px;border-right:1px solid var(--border);text-align:center">
          <div class="stat-value text-${s.color}" style="font-size:20px">${s.val}</div>
          <div class="stat-label">${s.label}</div>
        </div>`).join('')}
      </div>

      <div style="display:grid;grid-template-columns:1fr ${this.selected?'380px':'0'};height:calc(100vh - 240px)">
        <div style="overflow-y:auto;border-right:1px solid var(--border)">
          ${this._renderTabContent()}
        </div>
        <div id="assetDetail" style="overflow-y:auto;background:var(--bg-surface)">
          ${this.selected ? this._renderDetail(this.selected) : ''}
        </div>
      </div>
    </div>`;
  },

  mount() {},

  switchTab(t) {
    this.activeTab = t;
    document.querySelectorAll('.tab').forEach(el => el.classList.toggle('active', el.textContent.toLowerCase()===t));
    const container = document.getElementById('view-container');
    if (container) { container.innerHTML = this.render(); }
  },

  _renderTabContent() {
    switch(this.activeTab) {
      case 'inventory': return this._inventory();
      case 'cmdb': return this._cmdb();
      case 'groups': return this._groups();
      case 'discovery': return this._discovery();
      default: return this._inventory();
    }
  },

  _inventory() {
    return `
      <div class="filter-bar">
        <input class="filter-input" placeholder="Search assets..." style="flex:1;max-width:240px">
        <select class="filter-input">
          <option value="">All Types</option>
          ${[...new Set(SIEM_DATA.assets.map(a=>a.type))].sort().map(t=>`<option>${t}</option>`).join('')}
        </select>
        <select class="filter-input">
          <option value="">All Criticality</option>
          <option>critical</option><option>high</option><option>medium</option><option>low</option>
        </select>
        <select class="filter-input">
          <option value="">All Orgs</option>
          <option>HQ</option><option>DMZ</option><option>PCI</option><option>DEV</option><option>OT</option>
        </select>
        <select class="filter-input">
          <option value="">All Status</option>
          <option>active</option><option>inactive</option><option>maintenance</option>
        </select>
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Hostname</th><th>IP</th><th>Type</th><th>OS</th><th>Criticality</th><th>Status</th><th>Org</th><th>Incidents</th><th>Vulns</th><th>Compliance</th><th>Last Seen</th></tr></thead>
          <tbody>
            ${SIEM_DATA.assets.map(a => `
              <tr class="${this.selected===a.id?'selected':''}" onclick="AssetsView.selectAsset('${a.id}')">
                <td class="fw-600 table-mono">${a.hostname}</td>
                <td class="table-mono">${a.ip}</td>
                <td><span class="chip">${a.type}</span></td>
                <td class="fs-11 truncate" style="max-width:120px">${a.os}</td>
                <td><span class="sev sev-${a.criticality}">${a.criticality}</span></td>
                <td><span class="status status-${a.status==='active'?'active':a.status==='maintenance'?'investigating':'closed'}">${a.status}</span></td>
                <td>${a.org}</td>
                <td class="${a.open_incidents>0?'text-critical fw-bold':''}">${a.open_incidents}</td>
                <td class="${a.vulnerabilities>20?'text-high':'text-secondary'}">${a.vulnerabilities}</td>
                <td>
                  <div class="flex items-center gap-1">
                    <div class="progress-bar" style="width:50px"><div class="progress-fill" style="width:${a.compliance}%;background:${a.compliance>=80?'var(--low)':a.compliance>=60?'var(--medium)':'var(--critical)'}"></div></div>
                    <span class="fs-11">${a.compliance}%</span>
                  </div>
                </td>
                <td class="table-mono text-muted">${a.last_seen.slice(0,16)}</td>
              </tr>`).join('')}
          </tbody>
        </table>
      </div>`;
  },

  _cmdb() {
    return `<div style="padding:16px">
      <div class="grid grid-3 mb-4">
        ${['Server','Workstation','Firewall','Router','Switch','Database','Web Server','IDS/IPS','VPN Gateway','WAF'].map(type => {
          const count = SIEM_DATA.assets.filter(a=>a.type===type).length || SIEM_DATA.rand(0,5);
          const critCount = Math.floor(count * 0.3);
          return `<div class="card" style="cursor:pointer" onclick="AssetsView.switchTab('inventory')">
            <div class="card-body">
              <div class="flex justify-between items-center mb-2">
                <span class="fw-600">${type}</span>
                <span class="fw-bold text-accent" style="font-size:20px">${count}</span>
              </div>
              <div class="flex gap-2">
                <span class="chip chip-accent" title="Critical">${critCount} critical</span>
                <span class="chip">${SIEM_DATA.rand(0,count)} incidents</span>
              </div>
            </div>
          </div>`;
        }).join('')}
      </div>
    </div>`;
  },

  _groups() {
    const groups = [
      { name:'Production Servers', count:18, criticality:'critical', org:'HQ', policy:'PCI-DSS,HIPAA', owner:'IT-Ops' },
      { name:'DMZ Web Servers', count:6, criticality:'high', org:'DMZ', policy:'PCI-DSS', owner:'WebTeam' },
      { name:'Developer Workstations', count:24, criticality:'medium', org:'DEV', policy:'ISO27001', owner:'Dev-Team' },
      { name:'Network Infrastructure', count:12, criticality:'critical', org:'HQ', policy:'NIST-CSF', owner:'NetOps' },
      { name:'OT/ICS Systems', count:8, criticality:'critical', org:'OT', policy:'ICS-CERT', owner:'OT-Team' },
      { name:'Cloud Assets (AWS)', count:15, criticality:'high', org:'DEV', policy:'SOC2', owner:'CloudOps' },
      { name:'VPN Gateways', count:4, criticality:'high', org:'HQ', policy:'NIST-CSF', owner:'NetSec' },
      { name:'Backup Systems', count:5, criticality:'medium', org:'HQ', policy:'ISO27001', owner:'IT-Ops' },
    ];
    return `<div style="padding:16px"><div class="table-wrap"><table>
      <thead><tr><th>Group Name</th><th>Assets</th><th>Criticality</th><th>Org</th><th>Policies</th><th>Owner</th><th>Actions</th></tr></thead>
      <tbody>
        ${groups.map(g => `<tr>
          <td class="fw-600">${g.name}</td>
          <td class="fw-bold text-accent">${g.count}</td>
          <td><span class="sev sev-${g.criticality}">${g.criticality}</span></td>
          <td>${g.org}</td>
          <td>${g.policy.split(',').map(p=>`<span class="chip fs-11">${p}</span>`).join(' ')}</td>
          <td>${g.owner}</td>
          <td><div class="flex gap-2">
            <button class="btn btn-secondary btn-xs" onclick="App.toast('Group details')">View</button>
            <button class="btn btn-secondary btn-xs" onclick="App.toast('Edit group')">Edit</button>
          </div></td>
        </tr>`).join('')}
      </tbody>
    </table></div></div>`;
  },

  _discovery() {
    return `<div style="padding:16px">
      <div class="card mb-4">
        <div class="card-header"><span class="card-title">Network Discovery</span></div>
        <div class="card-body">
          <div class="grid grid-2 gap-3">
            <div class="form-group"><label class="form-label">IP Range / CIDR</label>
              <input class="form-control" value="192.168.0.0/16" placeholder="e.g. 192.168.1.0/24"></div>
            <div class="form-group"><label class="form-label">Discovery Method</label>
              <select class="form-control"><option>ICMP Ping + Port Scan</option><option>SNMP Walk</option><option>WMI Query</option><option>Nmap</option></select></div>
            <div class="form-group"><label class="form-label">Scan Depth</label>
              <select class="form-control"><option>Quick (Top 100 ports)</option><option selected>Standard (Top 1000 ports)</option><option>Full (All ports)</option></select></div>
            <div class="form-group"><label class="form-label">Schedule</label>
              <select class="form-control"><option>Run Once</option><option>Daily</option><option>Weekly</option></select></div>
          </div>
          <button class="btn btn-primary" onclick="AssetsView.startScan()">&#9654; Start Discovery Scan</button>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">Recent Discovery Results</span></div>
        <div class="table-wrap"><table>
          <thead><tr><th>IP</th><th>Hostname</th><th>OS</th><th>Open Ports</th><th>Status</th><th>Discovered</th></tr></thead>
          <tbody>
            ${Array.from({length:15}, () => ({
              ip:SIEM_DATA.localip(), host:`DISCOVERED-${SIEM_DATA.rand(100,999)}`,
              os:SIEM_DATA.pick(['Windows 11','Ubuntu 22.04','Unknown','CentOS 7','Embedded/IoT']),
              ports:`${SIEM_DATA.rand(1,5)} ports`, status:SIEM_DATA.pick(['new','known','changed']),
              time:SIEM_DATA.ts(SIEM_DATA.rand(0,1440))
            })).map(r => `<tr>
              <td class="table-mono">${r.ip}</td><td class="table-mono">${r.host}</td><td>${r.os}</td>
              <td>${r.ports}</td>
              <td><span class="status ${r.status==='new'?'status-investigating':r.status==='changed'?'status-open':'status-resolved'}">${r.status}</span></td>
              <td class="table-mono text-muted">${r.time.slice(0,16)}</td>
            </tr>`).join('')}
          </tbody>
        </table></div>
      </div>
    </div>`;
  },

  _renderDetail(id) {
    const a = SIEM_DATA.assets.find(x => x.id === id);
    if (!a) return '';
    return `<div class="detail-panel">
      <div class="flex justify-between mb-3">
        <span class="chip chip-info">${a.id}</span>
        <button onclick="AssetsView.selectAsset('${id}')" class="btn btn-secondary btn-xs">&#10005;</button>
      </div>
      <div style="font-size:15px;font-weight:700;margin-bottom:6px">${a.hostname}</div>
      <div class="flex gap-2 mb-3 flex-wrap">
        <span class="sev sev-${a.criticality}">${a.criticality}</span>
        <span class="chip">${a.type}</span>
        <span class="status status-${a.status==='active'?'active':'closed'}">${a.status}</span>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">System Info</div>
        <div class="detail-row"><span class="detail-key">IP Address</span><span class="detail-val mono">${a.ip}</span></div>
        <div class="detail-row"><span class="detail-key">MAC Address</span><span class="detail-val mono">${a.mac}</span></div>
        <div class="detail-row"><span class="detail-key">OS</span><span class="detail-val">${a.os}</span></div>
        <div class="detail-row"><span class="detail-key">Vendor</span><span class="detail-val">${a.vendor}</span></div>
        <div class="detail-row"><span class="detail-key">Location</span><span class="detail-val">${a.location}</span></div>
        <div class="detail-row"><span class="detail-key">Org</span><span class="detail-val">${a.org}</span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Security Status</div>
        <div class="detail-row"><span class="detail-key">Open Incidents</span><span class="detail-val ${a.open_incidents>0?'text-critical fw-bold':''}">${a.open_incidents}</span></div>
        <div class="detail-row"><span class="detail-key">Vulnerabilities</span><span class="detail-val">${a.vulnerabilities}</span></div>
        <div class="detail-row"><span class="detail-key">Patch Level</span><span class="detail-val">
          <div class="progress-bar" style="width:80px;display:inline-block"><div class="progress-fill" style="width:${a.patch_level}%;background:${a.patch_level>=80?'var(--low)':'var(--medium)'}"></div></div>
          ${a.patch_level}%
        </span></div>
        <div class="detail-row"><span class="detail-key">Compliance</span><span class="detail-val">
          <div class="progress-bar" style="width:80px;display:inline-block"><div class="progress-fill" style="width:${a.compliance}%;background:${a.compliance>=80?'var(--low)':a.compliance>=60?'var(--medium)':'var(--critical)'}"></div></div>
          ${a.compliance}%
        </span></div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Services</div>
        <div class="flex gap-2 flex-wrap">
          ${a.services.map(s => `<span class="chip chip-info">${s}</span>`).join('')}
        </div>
      </div>

      <div class="detail-section">
        <div class="detail-section-title">Tags</div>
        <div class="flex gap-2 flex-wrap">
          ${a.tags.map(t => `<span class="chip">${t}</span>`).join('')}
        </div>
      </div>

      <div class="detail-row"><span class="detail-key">First Seen</span><span class="detail-val mono">${a.first_seen.slice(0,16)}</span></div>
      <div class="detail-row"><span class="detail-key">Last Seen</span><span class="detail-val mono">${a.last_seen.slice(0,16)}</span></div>

      <div class="flex gap-2 mt-3 flex-wrap">
        <button class="btn btn-secondary btn-sm" onclick="App.toast('Running vulnerability scan...')">Vuln Scan</button>
        <button class="btn btn-secondary btn-sm" onclick="App.toast('Opening asset editor')">Edit Asset</button>
        <button class="btn btn-danger btn-sm" onclick="App.toast('Asset isolated')">Isolate</button>
      </div>
    </div>`;
  },

  selectAsset(id) {
    this.selected = this.selected === id ? null : id;
    const dp = document.getElementById('assetDetail');
    const parent = dp?.parentElement;
    if (parent) parent.style.gridTemplateColumns = `1fr ${this.selected?'380px':'0'}`;
    if (dp) dp.innerHTML = this.selected ? this._renderDetail(this.selected) : '';
  },

  runDiscovery() { App.toast('Network discovery scan started...'); },
  exportAssets() { App.toast('Asset inventory exported to CSV'); },
  addAsset() {
    App.showModal('Add Asset', `
      <div class="grid grid-2 gap-2">
        <div class="form-group"><label class="form-label">Hostname</label><input class="form-control" placeholder="hostname"></div>
        <div class="form-group"><label class="form-label">IP Address</label><input class="form-control" placeholder="0.0.0.0"></div>
        <div class="form-group"><label class="form-label">Asset Type</label><select class="form-control">${['Server','Workstation','Firewall','Router','Switch','Database'].map(t=>`<option>${t}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label">Criticality</label><select class="form-control"><option>critical</option><option>high</option><option selected>medium</option><option>low</option></select></div>
      </div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('Asset added');App.closeModal()">Add Asset</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },
  startScan() { App.toast('Discovery scan running...'); },
};
