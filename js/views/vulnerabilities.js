/* FortiSIEM Pro — Vulnerabilities View */

const VulnerabilitiesView = {
  render() {
    const vulns = SIEM_DATA.vulns;
    const critical = vulns.filter(v=>v.severity==='critical').length;
    const exploitable = vulns.filter(v=>v.exploitable).length;
    return `
    <div class="view">
      <div class="view-header">
        <div><div class="view-title">Vulnerability Management</div><div class="view-subtitle">CVE tracking, patch status, and risk remediation</div></div>
        <div class="view-actions">
          <button class="btn btn-secondary btn-sm" onclick="VulnerabilitiesView.runScan()">&#128270; Run Scan</button>
          <button class="btn btn-secondary btn-sm" onclick="App.toast('Exported')">&#8659; Export</button>
          <button class="btn btn-primary btn-sm" onclick="VulnerabilitiesView.bulkRemediate()">Bulk Remediate</button>
        </div>
      </div>

      <div class="grid grid-4 mb-4">
        <div class="stat-tile" style="--tile-color:var(--critical)"><div class="stat-label">Critical CVEs</div><div class="stat-value text-critical">${critical}</div><div class="stat-meta">Immediate action required</div></div>
        <div class="stat-tile" style="--tile-color:var(--high)"><div class="stat-label">Exploitable</div><div class="stat-value text-high">${exploitable}</div><div class="stat-meta">Public exploit available</div></div>
        <div class="stat-tile" style="--tile-color:var(--medium)"><div class="stat-label">Patch Available</div><div class="stat-value text-medium">${vulns.filter(v=>v.patch_available).length}</div><div class="stat-meta">Vendor patch released</div></div>
        <div class="stat-tile" style="--tile-color:var(--low)"><div class="stat-label">Remediated</div><div class="stat-value text-low">${vulns.filter(v=>v.status==='remediated').length}</div><div class="stat-meta">Last 30 days</div></div>
      </div>

      <div class="card">
        <div class="filter-bar" style="padding:12px 16px;border-bottom:1px solid var(--border)">
          <input class="filter-input" placeholder="Search CVEs..." style="flex:1;max-width:240px">
          <select class="filter-input"><option value="">All Severities</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select>
          <select class="filter-input"><option value="">All Status</option><option>open</option><option>remediated</option><option>accepted_risk</option><option>in_progress</option></select>
          <select class="filter-input"><option value="">Exploitable: All</option><option value="true">Yes</option><option value="false">No</option></select>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>CVE ID</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Category</th><th>Assets</th><th>Exploitable</th><th>Patch</th><th>Status</th><th>Found</th><th>Actions</th></tr></thead>
            <tbody>
              ${vulns.map(v => `<tr>
                <td class="table-mono text-low">${v.id}</td>
                <td class="fs-11 truncate" style="max-width:180px" title="${v.title}">${v.title}</td>
                <td><span class="sev sev-${v.severity}">${v.severity}</span></td>
                <td class="fw-bold ${parseFloat(v.cvss)>=9?'text-critical':parseFloat(v.cvss)>=7?'text-high':'text-medium'}">${v.cvss}</td>
                <td class="fs-11">${v.category}</td>
                <td class="fw-bold">${v.asset_count}</td>
                <td class="${v.exploitable?'text-critical':'text-muted'}">${v.exploitable?'⚠ Yes':'No'}</td>
                <td class="${v.patch_available?'text-low':'text-muted'}">${v.patch_available?'✓ Yes':'No'}</td>
                <td><span class="status ${v.status==='remediated'?'status-resolved':v.status==='in_progress'?'status-investigating':v.status==='accepted_risk'?'status-closed':'status-open'}">${v.status.replace('_',' ')}</span></td>
                <td class="table-mono text-muted">${v.first_seen.slice(0,10)}</td>
                <td>
                  <div class="flex gap-1">
                    <button class="btn btn-secondary btn-xs" onclick="VulnerabilitiesView.detail('${v.id}')">Details</button>
                    ${v.status==='open'?`<button class="btn btn-primary btn-xs" onclick="App.toast('Patch task created')">Patch</button>`:''}
                  </div>
                </td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>`;
  },

  mount() {},

  detail(id) {
    const v = SIEM_DATA.vulns.find(x=>x.id===id);
    if (!v) return;
    App.showModal(`${v.id}`, `
      <div class="flex gap-2 mb-3"><span class="sev sev-${v.severity}">CVSS ${v.cvss}</span><span class="chip">${v.category}</span><span class="chip">${v.cwe}</span></div>
      <div style="font-size:13px;font-weight:600;margin-bottom:10px">${v.title}</div>
      <div class="detail-section">
        <div class="detail-section-title">Risk Details</div>
        <div class="detail-row"><span class="detail-key">Severity</span><span class="detail-val"><span class="sev sev-${v.severity}">${v.severity}</span></span></div>
        <div class="detail-row"><span class="detail-key">CVSS Score</span><span class="detail-val fw-bold">${v.cvss}</span></div>
        <div class="detail-row"><span class="detail-key">Affected Assets</span><span class="detail-val">${v.asset_count}</span></div>
        <div class="detail-row"><span class="detail-key">Exploitable</span><span class="detail-val ${v.exploitable?'text-critical':''}">${v.exploitable?'Yes — Public exploit exists':'No'}</span></div>
        <div class="detail-row"><span class="detail-key">Patch Available</span><span class="detail-val ${v.patch_available?'text-low':''}">${v.patch_available?'Yes':'No'}</span></div>
        <div class="detail-row"><span class="detail-key">First Seen</span><span class="detail-val mono">${v.first_seen.slice(0,16)}</span></div>
      </div>
      <div class="flex gap-2 mt-3">
        <button class="btn btn-primary" onclick="App.toast('Patch task created');App.closeModal()">Create Patch Task</button>
        <button class="btn btn-secondary" onclick="App.toast('Risk accepted');App.closeModal()">Accept Risk</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Close</button>
      </div>`);
  },

  runScan() { App.toast('Vulnerability scan initiated...'); },
  bulkRemediate() { App.toast('Bulk remediation workflow started'); },
};
