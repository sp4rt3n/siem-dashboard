/* FortiSIEM Pro — Reports View */

const ReportsView = {
  render() {
    const templates = SIEM_DATA.reportTemplates;
    return `
    <div class="view">
      <div class="view-header">
        <div><div class="view-title">Reports</div><div class="view-subtitle">Security reports, compliance documentation, and scheduled delivery</div></div>
        <div class="view-actions">
          <button class="btn btn-secondary btn-sm" onclick="ReportsView.createTemplate()">+ New Template</button>
          <button class="btn btn-primary btn-sm" onclick="ReportsView.scheduleReport()">&#128337; Schedule</button>
        </div>
      </div>

      <div class="grid grid-2 mb-4">
        <!-- Templates -->
        <div class="card">
          <div class="card-header">
            <span class="card-title">Report Templates</span>
            <div class="flex gap-2">
              <select class="filter-input" style="font-size:11px;padding:3px 8px">
                <option>All Categories</option>
                ${[...new Set(templates.map(t=>t.category))].map(c=>`<option>${c}</option>`).join('')}
              </select>
            </div>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Report Name</th><th>Category</th><th>Schedule</th><th>Format</th><th>Status</th><th>Actions</th></tr></thead>
              <tbody>
                ${templates.map(t => `<tr>
                  <td class="fw-600 fs-12">${t.name}</td>
                  <td><span class="chip">${t.category}</span></td>
                  <td class="fs-11">${t.schedule}</td>
                  <td><span class="chip chip-info">${t.format}</span></td>
                  <td><span class="status ${t.status==='active'?'status-active':'status-disabled'}">${t.status}</span></td>
                  <td>
                    <div class="flex gap-1">
                      <button class="btn btn-primary btn-xs" onclick="ReportsView.runNow('${t.id}')">&#9654; Run</button>
                      <button class="btn btn-secondary btn-xs" onclick="ReportsView.editTemplate('${t.id}')">Edit</button>
                    </div>
                  </td>
                </tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <!-- Recent Generated Reports -->
        <div class="card">
          <div class="card-header"><span class="card-title">Generated Reports</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Report</th><th>Generated</th><th>Size</th><th>Format</th><th>Actions</th></tr></thead>
              <tbody>
                ${templates.map(t => `<tr>
                  <td class="fw-600 fs-12 truncate" style="max-width:160px">${t.name}</td>
                  <td class="table-mono text-muted">${t.last_run.slice(0,16)}</td>
                  <td class="text-secondary">${SIEM_DATA.rand(1,50)} MB</td>
                  <td><span class="chip chip-info">${t.format}</span></td>
                  <td>
                    <div class="flex gap-1">
                      <button class="btn btn-secondary btn-xs" onclick="App.toast('Opening report preview...')">&#128065;</button>
                      <button class="btn btn-secondary btn-xs" onclick="App.toast('Downloading ${t.format}...')">&#8659;</button>
                      <button class="btn btn-secondary btn-xs" onclick="App.toast('Report emailed')">&#9993;</button>
                    </div>
                  </td>
                </tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <!-- Scheduled Jobs -->
      <div class="card">
        <div class="card-header"><span class="card-title">&#128337; Scheduled Report Jobs</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Report</th><th>Schedule</th><th>Next Run</th><th>Recipients</th><th>Last Status</th><th>Actions</th></tr></thead>
            <tbody>
              ${templates.filter(t=>t.status==='active').map(t => {
                const nextRun = new Date(Date.now() + SIEM_DATA.rand(60,10080)*60000).toISOString().replace('T',' ').slice(0,16);
                return `<tr>
                  <td class="fw-600 fs-12">${t.name}</td>
                  <td><span class="chip">${t.schedule}</span></td>
                  <td class="table-mono">${nextRun}</td>
                  <td class="fs-11 text-secondary">${SIEM_DATA.rand(1,5)} recipients</td>
                  <td><span class="status status-resolved">Success</span></td>
                  <td>
                    <div class="flex gap-2">
                      <button class="btn btn-secondary btn-xs" onclick="ReportsView.editSchedule('${t.id}')">Configure</button>
                      <button class="btn btn-danger btn-xs" onclick="App.toast('Schedule paused')">Pause</button>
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

  runNow(id) {
    const t = SIEM_DATA.reportTemplates.find(x=>x.id===id);
    const name = t ? t.name : id;
    App.showModal(`Generate Report — ${name}`, `
      <div class="form-group"><label class="form-label">Time Range</label>
        <select class="form-control"><option>Last 24 Hours</option><option selected>Last 7 Days</option><option>Last 30 Days</option><option>Custom Range</option></select></div>
      <div class="form-group"><label class="form-label">Output Format</label>
        <select class="form-control"><option selected>PDF</option><option>HTML</option><option>CSV</option><option>Excel</option></select></div>
      <div class="form-group"><label class="form-label">Email To (optional)</label>
        <input class="form-control" placeholder="analyst@company.com" type="email"></div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('Report generation started');App.closeModal()">Generate Now</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  editTemplate(id) { App.toast('Template editor opened'); },
  editSchedule(id) { App.toast('Schedule editor opened'); },

  createTemplate() {
    App.showModal('Create Report Template', `
      <div class="form-group"><label class="form-label">Report Name</label><input class="form-control" placeholder="Report name..."></div>
      <div class="grid grid-2 gap-2">
        <div class="form-group"><label class="form-label">Category</label>
          <select class="form-control">${['Executive','Incident','Compliance','Threat','Audit','Network','Asset','Vulnerability'].map(c=>`<option>${c}</option>`).join('')}</select></div>
        <div class="form-group"><label class="form-label">Schedule</label>
          <select class="form-control"><option>On Demand</option><option>Daily</option><option>Weekly</option><option>Monthly</option><option>Quarterly</option></select></div>
      </div>
      <div class="form-group"><label class="form-label">Sections to Include</label>
        ${['Executive Summary','Incident Analysis','Top Threats','User Activity','Compliance Status','Recommendations'].map(s => `
          <label style="display:flex;align-items:center;gap:8px;margin-bottom:6px;cursor:pointer"><input type="checkbox" checked> <span class="fs-12">${s}</span></label>`).join('')}
      </div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('Template created');App.closeModal()">Create Template</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },

  scheduleReport() {
    App.showModal('Schedule Report', `
      <div class="form-group"><label class="form-label">Select Report Template</label>
        <select class="form-control">${SIEM_DATA.reportTemplates.map(t=>`<option value="${t.id}">${t.name}</option>`).join('')}</select></div>
      <div class="form-group"><label class="form-label">Frequency</label>
        <select class="form-control"><option>Daily at 08:00</option><option>Weekly (Monday)</option><option>Monthly (1st)</option><option>Quarterly</option></select></div>
      <div class="form-group"><label class="form-label">Recipients</label>
        <textarea class="form-control" rows="3" placeholder="one@company.com\ntwo@company.com"></textarea></div>
      <div class="flex gap-2">
        <button class="btn btn-primary" onclick="App.toast('Schedule saved');App.closeModal()">Save Schedule</button>
        <button class="btn btn-secondary" onclick="App.closeModal()">Cancel</button>
      </div>`);
  },
};
