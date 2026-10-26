/* FortiSIEM Pro — Compliance View */

const ComplianceView = {
  activeFramework: 'PCI-DSS',
  render() {
    const comp = SIEM_DATA.compliance;
    return `
    <div class="view">
      <div class="view-header">
        <div><div class="view-title">Compliance</div><div class="view-subtitle">Regulatory framework coverage and audit evidence</div></div>
        <div class="view-actions">
          <button class="btn btn-secondary btn-sm" onclick="App.nav('reports')">&#128196; Compliance Report</button>
          <button class="btn btn-primary btn-sm" onclick="ComplianceView.runAudit()">&#9654; Run Audit</button>
        </div>
      </div>

      <!-- Framework Overview -->
      <div class="grid mb-4" style="grid-template-columns:repeat(5,1fr);gap:12px">
        ${comp.frameworks.map(f => `
          <div class="card" style="cursor:pointer;border-color:${this.activeFramework===f.id?'var(--accent)':'var(--border)'};"
               onclick="ComplianceView.selectFramework('${f.id}')">
            <div class="card-body" style="text-align:center;padding:16px 12px">
              <div style="font-size:11px;font-weight:700;color:var(--fg-muted);margin-bottom:8px">${f.id}</div>
              <!-- Score Ring -->
              <div class="score-ring" style="margin:8px auto">
                <svg width="80" height="80" viewBox="0 0 80 80">
                  <circle cx="40" cy="40" r="34" fill="none" stroke="var(--bg-elevated)" stroke-width="8"/>
                  <circle cx="40" cy="40" r="34" fill="none"
                    stroke="${f.score>=90?'var(--low)':f.score>=75?'var(--medium)':'var(--high)'}"
                    stroke-width="8"
                    stroke-dasharray="${Math.round(f.score*2.136)} ${Math.round((100-f.score)*2.136)}"
                    stroke-linecap="round"/>
                </svg>
                <div class="score-ring-val" style="font-size:18px;color:${f.score>=90?'var(--low)':f.score>=75?'var(--medium)':'var(--high)'}">${f.score}%</div>
              </div>
              <div style="font-size:11px;color:var(--fg-secondary)">${f.name}</div>
              <div style="font-size:10px;color:var(--fg-muted);margin-top:4px">${f.controls_passing}/${f.controls_total} controls</div>
            </div>
          </div>`).join('')}
      </div>

      <!-- Framework Detail -->
      <div id="frameworkDetail">
        ${this._renderFramework()}
      </div>
    </div>`;
  },

  mount() {},

  selectFramework(id) {
    this.activeFramework = id;
    document.querySelectorAll('.card[onclick*="selectFramework"]').forEach(c => {
      c.style.borderColor = c.getAttribute('onclick').includes(`'${id}'`) ? 'var(--accent)' : 'var(--border)';
    });
    const detail = document.getElementById('frameworkDetail');
    if (detail) detail.innerHTML = this._renderFramework();
  },

  _renderFramework() {
    const f = SIEM_DATA.compliance.frameworks.find(x=>x.id===this.activeFramework);
    if (!f) return '';

    const failing = f.controls_total - f.controls_passing;
    return `
      <div class="grid mb-4" style="grid-template-columns:2fr 1fr">
        <div class="card">
          <div class="card-header">
            <span class="card-title">${f.name} — Category Scores</span>
            <span class="text-muted fs-11">${f.controls_passing}/${f.controls_total} controls passing</span>
          </div>
          <div class="card-body">
            ${f.categories.map(c => {
              const color = c.score>=90?'var(--low)':c.score>=75?'var(--medium)':c.score>=60?'var(--high)':'var(--critical)';
              return `<div class="flex items-center gap-3 mb-3">
                <span class="fs-12" style="width:200px;flex-shrink:0">${c.name}</span>
                <div class="progress-bar" style="flex:1"><div class="progress-fill" style="width:${c.score}%;background:${color}"></div></div>
                <span class="fs-12 fw-bold" style="color:${color};width:36px;text-align:right">${c.score}%</span>
                <span class="status ${c.score>=75?'status-resolved':'status-open'}" style="font-size:9px">${c.score>=75?'PASS':'FAIL'}</span>
              </div>`;
            }).join('')}
            <hr class="divider">
            <div class="flex justify-between mt-2">
              <div class="flex items-center gap-2"><span class="status status-resolved">PASSING</span><span class="fw-bold text-low">${f.controls_passing}</span></div>
              <div class="flex items-center gap-2"><span class="status status-open">FAILING</span><span class="fw-bold text-critical">${failing}</span></div>
              <div class="flex items-center gap-2"><span class="text-muted fs-11">Overall Score</span><span class="fw-bold" style="font-size:18px;color:${f.score>=90?'var(--low)':f.score>=75?'var(--medium)':'var(--high)'}">${f.score}%</span></div>
            </div>
          </div>
        </div>

        <!-- Failing Controls -->
        <div class="card">
          <div class="card-header"><span class="card-title">&#9888; Failing Controls (${failing})</span></div>
          <div style="overflow-y:auto;max-height:300px">
            ${Array.from({length:failing}, (_,i) => {
              const cats = f.categories.filter(c=>c.score<80);
              const cat = cats[i%cats.length] || f.categories[0];
              return `<div style="padding:10px 14px;border-bottom:1px solid var(--border)">
                <div class="flex justify-between items-center mb-1">
                  <span class="chip chip-info" style="font-size:9px">${f.id}-${SIEM_DATA.rand(100,999)}</span>
                  <span class="sev sev-${i<Math.ceil(failing*0.3)?'critical':'high'}" style="padding:1px 5px">${i<Math.ceil(failing*0.3)?'critical':'high'}</span>
                </div>
                <div class="fs-11 fw-600">${cat.name}: ${SIEM_DATA.pick(['Access Control Review','Log Retention Check','Encryption Validation','Patch Status','MFA Enforcement','Network Segmentation'])}</div>
                <div class="text-muted" style="font-size:10px;margin-top:2px">Remediation: ${SIEM_DATA.pick(['Pending','In Progress','Scheduled'])}</div>
              </div>`;
            }).join('')}
          </div>
          <div style="padding:10px 14px">
            <button class="btn btn-primary btn-sm w-100" onclick="App.nav('reports')">Generate Compliance Report</button>
          </div>
        </div>
      </div>

      <!-- Evidence Collection -->
      <div class="card">
        <div class="card-header"><span class="card-title">Audit Evidence Collection</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Control ID</th><th>Requirement</th><th>Evidence Type</th><th>Status</th><th>Last Updated</th><th>Auditor Notes</th></tr></thead>
            <tbody>
              ${Array.from({length:12}, () => ({
                id:`${f.id}-${SIEM_DATA.rand(100,999)}`,
                req:SIEM_DATA.pick(['Network segmentation in place','Strong authentication required','Log retention ≥ 12 months','Encryption at rest/transit','Incident response tested','Vulnerability scanning monthly']),
                evType:SIEM_DATA.pick(['Automated','Manual','Screenshot','Log Extract','Policy Doc']),
                status:SIEM_DATA.pick(['collected','collected','collected','pending','missing']),
                updated:SIEM_DATA.ts(SIEM_DATA.rand(0,10080)),
                notes:SIEM_DATA.pick(['Verified','Requires update','Pending review','-'])
              })).map(r => `<tr>
                <td class="table-mono text-low">${r.id}</td>
                <td class="fs-11">${r.req}</td>
                <td><span class="chip">${r.evType}</span></td>
                <td><span class="status ${r.status==='collected'?'status-resolved':r.status==='pending'?'status-investigating':'status-open'}">${r.status}</span></td>
                <td class="table-mono text-muted">${r.updated.slice(0,16)}</td>
                <td class="text-secondary fs-11">${r.notes}</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
  },

  runAudit() { App.toast('Compliance audit scan started...'); },
};
