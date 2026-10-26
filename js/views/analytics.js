/* =============================================
   FortiSIEM Pro — Analytics View
   ============================================= */

const AnalyticsView = {
  activeTab: 'overview',

  render() {
    return `
    <div class="view" id="analyticsView">
      <div class="view-header">
        <div><div class="view-title">Analytics</div><div class="view-subtitle">Security metrics, trends, and behavioral analytics</div></div>
        <div class="view-actions">
          <select class="filter-input">
            <option>Last 24 Hours</option><option>Last 7 Days</option><option>Last 30 Days</option><option>Last 90 Days</option>
          </select>
          <button class="btn btn-secondary btn-sm" onclick="App.nav('reports')">&#128196; Reports</button>
        </div>
      </div>

      <div class="tabs">
        ${['overview','events','incidents','network','users','mitre'].map(t => `
          <button class="tab ${this.activeTab===t?'active':''}" onclick="AnalyticsView.switchTab('${t}')">${t.charAt(0).toUpperCase()+t.slice(1)}</button>`).join('')}
      </div>

      <div id="analyticsContent">${this._renderTab()}</div>
    </div>`;
  },

  mount() {
    setTimeout(() => this._drawCharts(), 50);
  },

  switchTab(tab) {
    this.activeTab = tab;
    document.querySelectorAll('.tab').forEach(t => t.classList.toggle('active', t.textContent.toLowerCase()===tab));
    const content = document.getElementById('analyticsContent');
    if (content) { content.innerHTML = this._renderTab(); setTimeout(() => this._drawCharts(), 50); }
  },

  _renderTab() {
    switch (this.activeTab) {
      case 'overview': return this._overview();
      case 'events': return this._eventsTab();
      case 'incidents': return this._incidentsTab();
      case 'network': return this._networkTab();
      case 'users': return this._usersTab();
      case 'mitre': return this._mitreTab();
      default: return this._overview();
    }
  },

  _overview() {
    return `
      <div class="grid grid-4 mb-4">
        ${[
          {label:'Avg Daily Events', val:'1.2M', color:'accent', delta:'+8%'},
          {label:'Mean Time to Detect', val:'4.2h', color:'medium', delta:'-12%'},
          {label:'Mean Time to Respond', val:'18.5h', color:'high', delta:'-5%'},
          {label:'False Positive Rate', val:'3.1%', color:'low', delta:'-0.4%'},
        ].map(s => `<div class="stat-tile" style="--tile-color:var(--${s.color})">
          <div class="stat-label">${s.label}</div>
          <div class="stat-value">${s.val}</div>
          <div class="stat-meta">${s.delta} vs last period</div>
        </div>`).join('')}
      </div>

      <div class="grid mb-4" style="grid-template-columns:1fr 1fr">
        <div class="card">
          <div class="card-header"><span class="card-title">Event Volume Trend (7 Days)</span></div>
          <div style="padding:12px"><canvas id="chartEvtTrend" height="160"></canvas></div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Incident Categories Distribution</span></div>
          <div style="padding:12px"><canvas id="chartIncCat" height="160"></canvas></div>
        </div>
      </div>

      <div class="grid grid-3 mb-4">
        <div class="card">
          <div class="card-header"><span class="card-title">Top Attack Vectors</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Vector</th><th>Count</th><th>Trend</th></tr></thead>
              <tbody>
                ${['Brute Force','Phishing','Exploit Kit','Malware','Insider'].map(v => `
                  <tr><td>${v}</td><td class="fw-bold">${SIEM_DATA.rand(20,200)}</td>
                  <td class="${Math.random()>0.4?'text-critical stat-trend-up':'text-low stat-trend-down'}">${Math.random()>0.4?'▲':'▼'}${SIEM_DATA.rand(1,25)}%</td></tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Top Targeted Assets</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Host</th><th>Incidents</th><th>Risk</th></tr></thead>
              <tbody>
                ${SIEM_DATA.assets.sort((a,b)=>b.open_incidents-a.open_incidents).slice(0,8).map(a => `
                  <tr><td class="table-mono">${a.hostname}</td><td>${a.open_incidents}</td>
                  <td><span class="sev sev-${a.criticality}">${a.criticality}</span></td></tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Geographic Threat Sources</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Country</th><th>Events</th><th>%</th></tr></thead>
              <tbody>
                ${SIEM_DATA.COUNTRIES.slice(0,8).map((c,i) => {
                  const count = SIEM_DATA.rand(100, 5000);
                  return `<tr><td>${c}</td><td class="fw-bold">${count.toLocaleString()}</td>
                  <td><div class="progress-bar" style="width:80px"><div class="progress-fill" style="width:${Math.round(count/5000*100)}%;background:var(--accent)"></div></div></td></tr>`;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>`;
  },

  _eventsTab() {
    return `
      <div class="grid mb-4" style="grid-template-columns:2fr 1fr">
        <div class="card">
          <div class="card-header"><span class="card-title">Events by Type (Top 10)</span></div>
          <div style="padding:12px"><canvas id="chartEvtType" height="200"></canvas></div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Events by Severity</span></div>
          <div style="padding:12px"><canvas id="chartEvtSev" height="200"></canvas></div>
        </div>
      </div>
      <div class="grid grid-2 mb-4">
        <div class="card">
          <div class="card-header"><span class="card-title">Events by Protocol</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Protocol</th><th>Events</th><th>Bytes</th><th>%</th></tr></thead>
              <tbody>
                ${['HTTPS','HTTP','DNS','SMB','RDP','SSH','FTP','SMTP'].map(p => {
                  const count = SIEM_DATA.rand(500,50000);
                  return `<tr><td>${p}</td><td>${count.toLocaleString()}</td><td>${SIEM_DATA.rand(1,500)}MB</td>
                  <td><div class="progress-bar" style="width:80px"><div class="progress-fill" style="width:${Math.round(count/50000*100)}%"></div></div></td></tr>`;
                }).join('')}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Top Log Sources</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Source</th><th>Type</th><th>EPS</th></tr></thead>
              <tbody>
                ${SIEM_DATA.collectors.map(c => `<tr>
                  <td>${c.name}</td><td><span class="chip">${c.type}</span></td>
                  <td class="fw-bold">${c.eps.toLocaleString()}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>`;
  },

  _incidentsTab() {
    return `
      <div class="grid mb-4" style="grid-template-columns:1fr 1fr">
        <div class="card">
          <div class="card-header"><span class="card-title">Incidents Over Time</span></div>
          <div style="padding:12px"><canvas id="chartIncTime" height="160"></canvas></div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">MTTR by Category</span></div>
          <div style="padding:12px"><canvas id="chartMTTR" height="160"></canvas></div>
        </div>
      </div>
      <div class="grid grid-3">
        ${[
          {label:'Open',count:SIEM_DATA.incidents.filter(i=>i.status==='open').length,color:'critical'},
          {label:'Investigating',count:SIEM_DATA.incidents.filter(i=>i.status==='investigating').length,color:'high'},
          {label:'Contained',count:SIEM_DATA.incidents.filter(i=>i.status==='contained').length,color:'medium'},
          {label:'Resolved',count:SIEM_DATA.incidents.filter(i=>i.status==='resolved').length,color:'low'},
          {label:'Closed',count:SIEM_DATA.incidents.filter(i=>i.status==='closed').length,color:'info'},
          {label:'Total',count:SIEM_DATA.incidents.length,color:'accent'},
        ].map(s => `<div class="stat-tile" style="--tile-color:var(--${s.color})">
          <div class="stat-label">${s.label}</div>
          <div class="stat-value text-${s.color}" style="font-size:22px">${s.count}</div>
        </div>`).join('')}
      </div>`;
  },

  _networkTab() {
    return `
      <div class="grid grid-2 mb-4">
        <div class="card">
          <div class="card-header"><span class="card-title">Top Talkers (Source)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Source IP</th><th>Connections</th><th>Bytes Out</th><th>Country</th></tr></thead>
              <tbody>
                ${Array.from({length:10}, () => ({ip:SIEM_DATA.ip(),conn:SIEM_DATA.rand(10,5000),bytes:SIEM_DATA.rand(1,1000),country:SIEM_DATA.pick(SIEM_DATA.COUNTRIES)}))
                  .map(r => `<tr><td class="table-mono">${r.ip}</td><td>${r.conn.toLocaleString()}</td><td>${r.bytes}MB</td><td>${r.country.slice(0,12)}</td></tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Top Talkers (Destination)</span></div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Dest IP</th><th>Connections</th><th>Bytes In</th><th>Risk</th></tr></thead>
              <tbody>
                ${Array.from({length:10}, () => ({ip:SIEM_DATA.localip(),conn:SIEM_DATA.rand(100,10000),bytes:SIEM_DATA.rand(1,5000),sev:SIEM_DATA.pick(['critical','high','medium','low'])}))
                  .map(r => `<tr><td class="table-mono">${r.ip}</td><td>${r.conn.toLocaleString()}</td><td>${r.bytes}MB</td><td><span class="sev sev-${r.sev}">${r.sev}</span></td></tr>`).join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">Network Anomalies</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Time</th><th>Type</th><th>Source</th><th>Destination</th><th>Deviation</th><th>Status</th></tr></thead>
            <tbody>
              ${Array.from({length:12}, () => ({
                time:SIEM_DATA.ts(SIEM_DATA.rand(0,1440)), type:SIEM_DATA.pick(['Traffic Spike','Port Scan','Unusual Hours','Protocol Anomaly','Data Exfil Pattern']),
                src:SIEM_DATA.ip(), dst:SIEM_DATA.localip(), dev:`${SIEM_DATA.rand(150,1200)}%`, status:SIEM_DATA.pick(['open','investigating','resolved'])
              })).map(r => `<tr><td class="table-mono">${r.time.slice(0,16)}</td><td>${r.type}</td>
                <td class="table-mono">${r.src}</td><td class="table-mono">${r.dst}</td>
                <td class="text-critical fw-bold">${r.dev}</td><td><span class="status status-${r.status}">${r.status}</span></td></tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
  },

  _usersTab() {
    return `
      <div class="grid grid-2 mb-4">
        <div class="card">
          <div class="card-header"><span class="card-title">User Risk Distribution</span></div>
          <div style="padding:12px"><canvas id="chartUserRisk" height="180"></canvas></div>
        </div>
        <div class="card">
          <div class="card-header"><span class="card-title">Auth Events Timeline</span></div>
          <div style="padding:12px"><canvas id="chartAuth" height="180"></canvas></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">User Activity Summary</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>User</th><th>Logins</th><th>Failed</th><th>Priv Use</th><th>Data Access</th><th>Risk Score</th><th>Last Active</th></tr></thead>
            <tbody>
              ${Array.from({length:12}, () => ({
                user:SIEM_DATA.pick(['john.smith','sarah.jones','mike.chen','lisa.rodriguez','admin','root','svc_account','IT_admin','dbuser']),
                logins:SIEM_DATA.rand(1,200), failed:SIEM_DATA.rand(0,20), priv:SIEM_DATA.rand(0,50),
                data:SIEM_DATA.rand(10,5000), risk:SIEM_DATA.rand(5,95), last:SIEM_DATA.ts(SIEM_DATA.rand(0,480))
              })).map(r => {
                const rc = r.risk>=80?'critical':r.risk>=60?'high':r.risk>=40?'medium':'low';
                return `<tr><td class="fw-600">${r.user}</td><td>${r.logins}</td><td class="${r.failed>10?'text-critical':''}">${r.failed}</td>
                  <td>${r.priv}</td><td>${r.data.toLocaleString()} files</td>
                  <td><span class="sev sev-${rc}">${r.risk}</span></td>
                  <td class="text-muted table-mono">${r.last.slice(0,16)}</td></tr>`;
              }).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
  },

  _mitreTab() {
    const tactics = SIEM_DATA.MITRE_TACTICS;
    const coverage = [85,72,90,68,55,78,88,60,45,40,70,50];
    return `
      <div class="card mb-4">
        <div class="card-header"><span class="card-title">MITRE ATT&CK Framework Coverage</span><span class="text-muted fs-11">Based on enabled correlation rules</span></div>
        <div class="card-body">
          <div class="grid grid-4 gap-3">
            ${tactics.map((t,i) => {
              const pct = coverage[i];
              const color = pct>=80?'var(--low)':pct>=60?'var(--medium)':pct>=40?'var(--high)':'var(--critical)';
              return `<div style="padding:10px;background:var(--bg-elevated);border-radius:var(--radius);border:1px solid var(--border)">
                <div class="fs-11 fw-600 mb-2 truncate" title="${t}">${t}</div>
                <div class="progress-bar mb-2"><div class="progress-fill" style="width:${pct}%;background:${color}"></div></div>
                <div class="flex justify-between"><span class="fs-11 text-muted">Coverage</span><span class="fs-11 fw-bold" style="color:${color}">${pct}%</span></div>
              </div>`;
            }).join('')}
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><span class="card-title">Recently Triggered Techniques</span></div>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Technique ID</th><th>Name</th><th>Tactic</th><th>Triggers (24h)</th><th>Last Seen</th></tr></thead>
            <tbody>
              ${SIEM_DATA.MITRE_TECHNIQUES.map(t => `<tr>
                <td class="table-mono chip chip-accent" style="display:table-cell">${t}</td>
                <td>${SIEM_DATA.pick(['Phishing','Remote Services','Valid Accounts','Scheduled Task','PowerShell','Ingress Tool Transfer','OS Credential Dumping','Network Share Discovery'])}</td>
                <td>${SIEM_DATA.pick(SIEM_DATA.MITRE_TACTICS)}</td>
                <td class="fw-bold">${SIEM_DATA.rand(0,150)}</td>
                <td class="table-mono text-muted">${SIEM_DATA.ts(SIEM_DATA.rand(0,480)).slice(0,16)}</td>
              </tr>`).join('')}
            </tbody>
          </table>
        </div>
      </div>`;
  },

  _drawCharts() {
    // Event Trend Chart
    const et = document.getElementById('chartEvtTrend');
    if (et) this._lineChart(et, SIEM_DATA.generateTimeSeriesData(7, 50000, 15000).map(d=>d.value), ['Mon','Tue','Wed','Thu','Fri','Sat','Sun']);
    // Incident Categories
    const ic = document.getElementById('chartIncCat');
    if (ic) this._barChart(ic, SIEM_DATA.CATEGORIES.slice(0,8).map(()=>SIEM_DATA.rand(2,45)), SIEM_DATA.CATEGORIES.slice(0,8));
    // Event Type
    const evt = document.getElementById('chartEvtType');
    if (evt) this._hBarChart(evt, [48,36,28,22,18,15,12,8,6,4].map(v=>v*10), ['Auth Failure','Firewall Deny','Malware Alert','Network Scan','Privilege Use','Process Create','File Modify','DNS Anomaly','Login Success','Config Change']);
    // Event Severity
    const es = document.getElementById('chartEvtSev');
    if (es) this._pieChart(es, [5,15,35,30,15], ['Critical','High','Medium','Low','Info']);
    // Incident Timeline
    const it = document.getElementById('chartIncTime');
    if (it) this._lineChart(it, Array.from({length:30},()=>SIEM_DATA.rand(2,18)), Array.from({length:30},(_,i)=>`D-${30-i}`));
    // MTTR
    const mt = document.getElementById('chartMTTR');
    if (mt) this._barChart(mt, [240,480,120,360,180,60,300].map(v=>v+SIEM_DATA.rand(-60,60)), ['Malware','Phishing','Brute Force','Lateral Mvmt','DDoS','Recon','Exfil']);
    // User Risk
    const ur = document.getElementById('chartUserRisk');
    if (ur) this._pieChart(ur, [3,8,25,64], ['Critical','High','Medium','Low']);
    // Auth
    const auth = document.getElementById('chartAuth');
    if (auth) this._lineChart(auth, SIEM_DATA.generateTimeSeriesData(24, 400, 100).map(d=>d.value), Array.from({length:24},(_,i)=>i+':00'));
  },

  _lineChart(canvas, values, labels) {
    const W = canvas.parentElement.offsetWidth - 8;
    const H = canvas.height;
    canvas.width = W;
    const ctx = canvas.getContext('2d');
    const padL=36,padR=10,padT=10,padB=20;
    const cW=W-padL-padR, cH=H-padT-padB;
    const max=Math.max(...values)||1, min=Math.min(...values);
    const range=max-min||1;
    const x=i=>padL+(i/(values.length-1))*cW;
    const y=v=>padT+cH-((v-min)/range)*cH;
    ctx.clearRect(0,0,W,H);
    // Grid
    ctx.strokeStyle='rgba(255,255,255,0.05)'; ctx.lineWidth=1;
    for(let i=0;i<=4;i++){const yp=padT+(cH/4)*i;ctx.beginPath();ctx.moveTo(padL,yp);ctx.lineTo(W-padR,yp);ctx.stroke();}
    // Area
    const g=ctx.createLinearGradient(0,padT,0,padT+cH);
    g.addColorStop(0,'rgba(224,92,0,0.25)');g.addColorStop(1,'rgba(224,92,0,0.01)');
    ctx.beginPath();ctx.moveTo(x(0),y(values[0]));
    for(let i=1;i<values.length;i++)ctx.lineTo(x(i),y(values[i]));
    ctx.lineTo(x(values.length-1),H-padB);ctx.lineTo(x(0),H-padB);ctx.closePath();ctx.fillStyle=g;ctx.fill();
    // Line
    ctx.beginPath();ctx.moveTo(x(0),y(values[0]));
    for(let i=1;i<values.length;i++)ctx.lineTo(x(i),y(values[i]));
    ctx.strokeStyle='#e05c00';ctx.lineWidth=2;ctx.stroke();
    // Labels
    ctx.fillStyle='rgba(139,163,192,0.5)';ctx.font='9px Inter,sans-serif';ctx.textAlign='center';
    if(labels.length<=12){labels.forEach((l,i)=>ctx.fillText(l,x(i),H-padB+13));}
    else{[0,Math.floor(values.length/4),Math.floor(values.length/2),Math.floor(values.length*3/4),values.length-1].forEach(i=>ctx.fillText(labels[i],x(i),H-padB+13));}
  },

  _barChart(canvas, values, labels) {
    const W=canvas.parentElement.offsetWidth-8, H=canvas.height;
    canvas.width=W;
    const ctx=canvas.getContext('2d');
    const padL=10,padR=10,padT=10,padB=40;
    const cW=W-padL-padR,cH=H-padT-padB;
    const max=Math.max(...values)||1;
    const bW=Math.max(4,cW/values.length*0.6);
    ctx.clearRect(0,0,W,H);
    values.forEach((v,i)=>{
      const bX=padL+(i/(values.length))*cW+((cW/values.length)-bW)/2;
      const bH=(v/max)*cH;
      const bY=padT+cH-bH;
      const g=ctx.createLinearGradient(0,bY,0,bY+bH);
      g.addColorStop(0,'rgba(224,92,0,0.9)');g.addColorStop(1,'rgba(224,92,0,0.5)');
      ctx.fillStyle=g;
      ctx.beginPath();ctx.roundRect(bX,bY,bW,bH,3);ctx.fill();
      ctx.fillStyle='rgba(139,163,192,0.6)';ctx.font='8px Inter,sans-serif';ctx.textAlign='center';
      const lbl=labels[i]||'';
      ctx.fillText(lbl.length>6?lbl.slice(0,6)+'…':lbl,bX+bW/2,H-padB+14);
    });
  },

  _hBarChart(canvas, values, labels) {
    const W=canvas.parentElement.offsetWidth-8, H=canvas.height;
    canvas.width=W;
    const ctx=canvas.getContext('2d');
    const padL=140,padR=40,padT=10,padB=10;
    const cW=W-padL-padR,cH=H-padT-padB;
    const max=Math.max(...values)||1;
    const rowH=cH/values.length;
    ctx.clearRect(0,0,W,H);
    values.forEach((v,i)=>{
      const bY=padT+i*rowH+rowH*0.2;
      const bH=rowH*0.6;
      const bW=(v/max)*cW;
      ctx.fillStyle='rgba(224,92,0,0.7)';
      ctx.beginPath();ctx.roundRect(padL,bY,bW,bH,2);ctx.fill();
      ctx.fillStyle='rgba(226,234,245,0.8)';ctx.font='10px Inter,sans-serif';ctx.textAlign='right';
      ctx.fillText(labels[i],padL-8,bY+bH/2+4);
      ctx.fillStyle='rgba(139,163,192,0.6)';ctx.font='9px Inter,sans-serif';ctx.textAlign='left';
      ctx.fillText(v.toLocaleString(),padL+bW+4,bY+bH/2+3);
    });
  },

  _pieChart(canvas, values, labels) {
    const W=Math.min(canvas.parentElement.offsetWidth-8,300), H=canvas.height;
    canvas.width=W;
    const ctx=canvas.getContext('2d');
    const total=values.reduce((a,b)=>a+b,0);
    const colors=['#ff3b3b','#ff7b2c','#f5c518','#00d4a0','#4da6ff'];
    const cx=W*0.4, cy=H/2, r=Math.min(cx,cy)-20;
    let angle=-Math.PI/2;
    ctx.clearRect(0,0,W,H);
    values.forEach((v,i)=>{
      const sweep=(v/total)*Math.PI*2;
      ctx.beginPath();ctx.moveTo(cx,cy);ctx.arc(cx,cy,r,angle,angle+sweep);ctx.closePath();
      ctx.fillStyle=colors[i%colors.length];ctx.fill();
      ctx.strokeStyle=canvas.style.background||'#0d1526';ctx.lineWidth=2;ctx.stroke();
      angle+=sweep;
    });
    // Legend
    labels.forEach((l,i)=>{
      const lY=H/2-(labels.length/2)*18+i*18+9;
      ctx.fillStyle=colors[i%colors.length];
      ctx.beginPath();ctx.arc(W*0.75,lY,5,0,Math.PI*2);ctx.fill();
      ctx.fillStyle='rgba(226,234,245,0.8)';ctx.font='10px Inter,sans-serif';ctx.textAlign='left';
      ctx.fillText(`${l} (${Math.round(values[i]/total*100)}%)`,W*0.75+12,lY+4);
    });
  },
};
