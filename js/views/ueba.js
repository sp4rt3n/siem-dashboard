/* FortiSIEM Pro — UEBA View */

const UEBAView = {
  render() {
    const anomalies = SIEM_DATA.uebaAnomalies;
    const highRisk = anomalies.filter(a => a.risk_score >= 70).length;
    return `
    <div class="view">
      <div class="view-header">
        <div><div class="view-title">User & Entity Behavior Analytics</div><div class="view-subtitle">ML-powered anomaly detection for users and entities</div></div>
        <div class="view-actions">
          <button class="btn btn-secondary btn-sm" onclick="UEBAView.configMLModel()">&#9881; ML Models</button>
          <button class="btn btn-primary btn-sm" onclick="App.nav('incidents')">View Related Incidents</button>
        </div>
      </div>

      <!-- KPIs -->
      <div class="grid grid-4 mb-4">
        <div class="stat-tile" style="--tile-color:var(--critical)">
          <div class="stat-label">High Risk Users</div>
          <div class="stat-value text-critical">${highRisk}</div>
          <div class="stat-meta">Risk score ≥ 70</div>
        </div>
        <div class="stat-tile" style="--tile-color:var(--high)">
          <div class="stat-label">Active Anomalies</div>
          <div class="stat-value text-high">${anomalies.filter(a=>a.status==='open').length}</div>
          <div class="stat-meta">Unresolved detections</div>
        </div>
        <div class="stat-tile" style="--tile-color:var(--accent)">
          <div class="stat-label">Entities Monitored</div>
          <div class="stat-value">${SIEM_DATA.assets.length + 50}</div>
          <div class="stat-meta">Users + Systems + Apps</div>
        </div>
        <div class="stat-tile" style="--tile-color:var(--low)">
          <div class="stat-label">ML Accuracy</div>
          <div class="stat-value text-low">94.2%</div>
          <div class="stat-meta">False positive rate: 2.8%</div>
        </div>
      </div>

      <div class="grid mb-4" style="grid-template-columns:1fr 1fr">
        <!-- User Risk Leaderboard -->
        <div class="card">
          <div class="card-header"><span class="card-title">User Risk Leaderboard</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>#</th><th>User</th><th>Risk Score</th><th>Anomaly Type</th><th>Status</th><th>Actions</th></tr></thead>
              <tbody>
                ${anomalies.sort((a,b)=>b.risk_score-a.risk_score).slice(0,12).map((a,i) => {
                  const rc = a.risk_score>=80?'critical':a.risk_score>=60?'high':a.risk_score>=40?'medium':'low';
                  return `<tr>
                    <td class="text-muted">${i+1}</td>
                    <td class="fw-600">${a.user}</td>
                    <td><div class="flex items-center gap-2">
                      <span class="sev sev-${rc}">${a.risk_score}</span>
                      <div class="progress-bar" style="width:60px"><div class="progress-fill" style="width:${a.risk_score}%;background:var(--${rc})"></div></div>
                    </div></td>
                    <td class="fs-11">${a.anomaly_type}</td>
                    <td><span class="status status-${a.status==='false_positive'?'resolved':a.status}">${a.status}</span></td>
                    <td><button class="btn btn-secondary btn-xs" onclick="UEBAView.showDetail('${a.id}')">Details</button></td>
                  </tr>`;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <!-- Anomaly Type Breakdown -->
        <div class="card">
          <div class="card-header"><span class="card-title">Anomaly Type Distribution</span></div>
          <div class="card-body">
            ${[...new Set(anomalies.map(a=>a.anomaly_type))].map(type => {
              const count = anomalies.filter(a=>a.anomaly_type===type).length;
              const pct = Math.round(count/anomalies.length*100);
              return `<div class="flex items-center gap-2 mb-3">
                <span class="fs-11 truncate" style="width:160px;flex-shrink:0">${type}</span>
                <div class="progress-bar" style="flex:1"><div class="progress-fill" style="width:${pct}%;background:var(--accent)"></div></div>
                <span class="fs-11 fw-bold" style="width:28px;text-align:right">${count}</span>
              </div>`;
            }).join('')}
          </div>
        </div>
      </div>

      <!-- Recent Anomalies Table -->
      <div class="card">
        <div class="card-header">
          <span class="card-title">Recent Anomalies</span>
          <div class="flex gap-2" style="margin-left:auto">
            <select class="filter-input" onchange="UEBAView.filterByType(this.value)">
              <option value="">All Types</option>
              ${[...new Set(anomalies.map(a=>a.anomaly_type))].map(t=>`<option>${t}</option>`).join('')}
            </select>
          </div>
        </div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>User</th><th>Type</th><th>Risk</th><th>Host</th><th>Deviation</th><th>Details</th><th>Status</th><th>Actions</th></tr></thead>
            <tbody>
              ${anomalies.slice(0,20).map(a => {
                const rc = a.risk_score>=80?'critical':a.risk_score>=60?'high':a.risk_score>=40?'medium':'low';
                return `<tr>
                  <td class="table-mono">${a.timestamp.slice(0,16)}</td>
                  <td class="fw-600">${a.user}</td>
                  <td class="fs-11">${a.anomaly_type}</td>
                  <td><span class="sev sev-${rc}">${a.risk_score}</span></td>
                  <td class="table-mono">${a.host}</td>
                  <td class="text-critical fw-bold">${a.baseline_deviation}</td>
                  <td class="fs-11 truncate" style="max-width:200px" title="${a.details}">${a.details.slice(0,50)}…</td>
                  <td><span class="status status-${a.status==='false_positive'?'resolved':a.status}">${a.status.replace('_',' ')}</span></td>
                  <td>
                    <div class="flex gap-1">
                      <button class="btn btn-secondary btn-xs" onclick="UEBAView.showDetail('${a.id}')">View</button>
                      <button class="btn btn-danger btn-xs" onclick="App.toast('Incident created for ${a.user}')">Escalate</button>
                    </div>
                  </td>
                </tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>`;
  },

  mount() {},

  showDetail(id) {
    const a = SIEM_DATA.uebaAnomalies.find(x=>x.id===id);
    if (!a) return;
    const rc = a.risk_score>=80?'critical':a.risk_score>=60?'high':a.risk_score>=40?'medium':'low';
    App.showModal(`UEBA Anomaly — ${a.id}`, `
      <div class="flex gap-2 mb-3">
        <span class="sev sev-${rc}">Risk: ${a.risk_score}</span>
        <span class="chip">${a.anomaly_type}</span>
        <span class="status status-${a.status==='false_positive'?'resolved':a.status}">${a.status}</span>
      </div>
      <div class="detail-section">
        <div class="detail-section-title">Anomaly Details</div>
        <div class="detail-row"><span class="detail-key">User</span><span class="detail-val fw-bold">${a.user}</span></div>
        <div class="detail-row"><span class="detail-key">Host</span><span class="detail-val mono">${a.host}</span></div>
        <div class="detail-row"><span class="detail-key">Source IP</span><span class="detail-val mono">${a.source_ip}</span></div>
        <div class="detail-row"><span class="detail-key">Timestamp</span><span class="detail-val mono">${a.timestamp}</span></div>
        <div class="detail-row"><span class="detail-key">Baseline Deviation</span><span class="detail-val text-critical fw-bold">${a.baseline_deviation}</span></div>
        <div class="detail-row"><span class="detail-key">Details</span><span class="detail-val">${a.details}</span></div>
      </div>
      <div class="detail-section">
        <div class="detail-section-title">Behavioral Context (7-day Baseline)</div>
        <canvas id="uebaBaselineChart" height="100"></canvas>
      </div>
      <div class="flex gap-2 mt-3">
        <button class="btn btn-danger" onclick="App.toast('Incident escalated');App.closeModal()">Escalate to Incident</button>
        <button class="btn btn-secondary" onclick="App.toast('Marked as false positive');App.closeModal()">False Positive</button>
        <button class="btn btn-secondary" onclick="App.toast('User added to watchlist')">Watchlist</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Close</button>
      </div>`);
    setTimeout(() => {
      const canvas = document.getElementById('uebaBaselineChart');
      if (canvas && AnalyticsView) AnalyticsView._lineChart(canvas, Array.from({length:7},()=>SIEM_DATA.rand(50,200)), ['Mon','Tue','Wed','Thu','Fri','Sat','Sun']);
    }, 100);
  },

  filterByType(type) {
    App.toast(type ? `Filtering by: ${type}` : 'Showing all anomalies');
  },

  configMLModel() {
    App.showModal('ML Model Configuration', `
      <div class="form-group">
        <label class="form-label">Baseline Learning Period</label>
        <select class="form-control"><option>7 days</option><option selected>30 days</option><option>90 days</option></select>
      </div>
      <div class="form-group">
        <label class="form-label">Anomaly Threshold (Sigma)</label>
        <input type="range" min="1" max="5" value="3" class="w-100" oninput="this.nextElementSibling.textContent=this.value+'σ'">
        <span class="fs-11 text-secondary">3σ</span>
      </div>
      <div class="form-group">
        <label class="form-label">Enabled Detectors</label>
        ${['Login Time Anomaly','Impossible Travel','Peer Group Deviation','Volume Anomaly','Privilege Abuse','Data Staging'].map(d => `
          <label style="display:flex;align-items:center;gap:8px;margin-bottom:6px;cursor:pointer">
            <input type="checkbox" checked> <span class="fs-12">${d}</span></label>`).join('')}
      </div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('ML config saved');App.closeModal()">Save</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },
};
