/* FortiSIEM Pro — Rule Tuning Lab */
const TuningView = {
  _rules:    [],
  _tab:      'overview',
  _editing:  null,   // rule id being edited
  _editDraft: {},    // unsaved changes to the editing rule
  _testResult: null,
  _testing:  false,
  _saving:   false,
  _interval: null,

  // ── Render ──────────────────────────────────────────────────────────────────
  render() {
    return `
    <div class="view" style="padding:0;display:flex;flex-direction:column;height:100%">
      <!-- Header -->
      <div style="padding:12px 20px;border-bottom:1px solid var(--border);background:var(--bg-surface);
                  display:flex;align-items:center;gap:12px;flex-shrink:0">
        <div>
          <div class="view-title">Rule Tuning Lab</div>
          <div class="view-subtitle" id="tun-sub">Reduce false positives &amp; false negatives</div>
        </div>
        <div style="margin-left:auto;display:flex;gap:6px">
          <button class="btn btn-ghost btn-sm" onclick="TuningView._refresh()">&#8635; Refresh</button>
        </div>
      </div>

      <!-- Tab bar -->
      <div style="display:flex;gap:0;border-bottom:1px solid var(--border);background:var(--bg-surface);flex-shrink:0">
        ${['overview','threshold','exclusions','analysis','suppressions'].map(t => `
          <button id="tuntab-${t}" onclick="TuningView._switchTab('${t}')"
            style="padding:10px 20px;background:none;border:none;border-bottom:2px solid ${this._tab===t?'var(--accent)':'transparent'};
                   color:${this._tab===t?'var(--accent)':'var(--fg-muted)'};cursor:pointer;font-size:12px;font-weight:600;
                   letter-spacing:.04em;text-transform:uppercase;transition:all .15s">
            ${{overview:'Overview',threshold:'Thresholds',exclusions:'Exclusions',analysis:'FP Analysis',suppressions:'Suppressions'}[t]}
          </button>`).join('')}
      </div>

      <!-- Tab content -->
      <div id="tun-content" style="flex:1;overflow-y:auto">
        <div style="text-align:center;padding:60px;color:var(--fg-muted)">Loading rules…</div>
      </div>
    </div>`;
  },

  mount() {
    this._loadRules();
    this._interval = setInterval(() => this._loadRules(), 20000);
  },

  unmount() {
    clearInterval(this._interval);
    this._interval = null;
    this._editing   = null;
    this._editDraft = {};
    this._testResult = null;
  },

  async _loadRules() {
    if (!SIEM_DATA.serverUrl) {
      document.getElementById('tun-content').innerHTML =
        '<div style="text-align:center;padding:60px;color:var(--fg-muted)">Connect a server first.</div>';
      return;
    }
    try {
      this._rules = await SIEM_DATA.fetchRules();
      const sub = document.getElementById('tun-sub');
      if (sub) sub.textContent = `${this._rules.length} active rules — ${this._rules.filter(r=>r.enabled).length} enabled`;
      this._renderTab();
    } catch (e) {
      document.getElementById('tun-content').innerHTML =
        `<div style="text-align:center;padding:60px;color:var(--fg-muted)">Error: ${e.message}</div>`;
    }
  },

  _refresh() { this._loadRules(); },

  _switchTab(t) {
    this._tab = t;
    document.querySelectorAll('[id^="tuntab-"]').forEach(btn => {
      const id = btn.id.replace('tuntab-','');
      btn.style.borderBottomColor = id === t ? 'var(--accent)' : 'transparent';
      btn.style.color = id === t ? 'var(--accent)' : 'var(--fg-muted)';
    });
    this._renderTab();
  },

  _renderTab() {
    const el = document.getElementById('tun-content');
    if (!el) return;
    switch (this._tab) {
      case 'overview':   el.innerHTML = this._tabOverview();   break;
      case 'threshold':  el.innerHTML = this._tabThreshold();  break;
      case 'exclusions': el.innerHTML = this._tabExclusions(); break;
      case 'analysis':     el.innerHTML = this._tabAnalysis();     break;
      case 'suppressions': this._tabSuppressions(el);              break;
    }
  },

  // ── Tab: Overview ───────────────────────────────────────────────────────────
  _tabOverview() {
    const total = this._rules.reduce((s,r) => s + r.trigger_count, 0);
    const enabled = this._rules.filter(r => r.enabled).length;
    return `
    <div style="padding:20px">
      <!-- Summary tiles -->
      <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:20px">
        ${this._tile('Total Rules', this._rules.length, 'var(--accent)', '📋')}
        ${this._tile('Enabled', enabled, 'var(--low)', '✅')}
        ${this._tile('Disabled', this._rules.length - enabled, 'var(--fg-muted)', '⏸')}
        ${this._tile('Total Alerts', total.toLocaleString(), 'var(--high)', '🔔')}
      </div>

      <!-- Rule cards grid -->
      <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:14px">
        ${this._rules.map(r => this._ruleCard(r)).join('')}
      </div>
    </div>`;
  },

  _tile(label, val, color, icon) {
    return `<div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:14px 16px;display:flex;align-items:center;gap:12px">
      <span style="font-size:22px">${icon}</span>
      <div>
        <div style="font-size:22px;font-weight:700;color:${color};font-variant-numeric:tabular-nums">${val}</div>
        <div style="font-size:11px;color:var(--fg-muted)">${label}</div>
      </div>
    </div>`;
  },

  _ruleCard(r) {
    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)' };
    const col = sevColor[r.severity] || 'var(--fg-muted)';
    const recentBar = Math.min(100, (r.recent_count / Math.max(1, this._rules.reduce((m,x)=>Math.max(m,x.recent_count),1))) * 100);
    return `
    <div style="background:var(--bg-card);border:1px solid ${r.enabled?'var(--border)':'var(--border-light)'};
                border-left:3px solid ${r.enabled?col:'var(--fg-muted)'};border-radius:8px;padding:16px;
                opacity:${r.enabled?1:0.55}">
      <div style="display:flex;align-items:flex-start;justify-content:space-between;margin-bottom:10px">
        <div style="flex:1;min-width:0">
          <div style="font-weight:700;font-size:13px;margin-bottom:3px">${r.name}</div>
          <div style="font-size:11px;color:var(--fg-muted)">${r.description}</div>
        </div>
        <label style="display:flex;align-items:center;gap:6px;cursor:pointer;flex-shrink:0;margin-left:12px">
          <span style="font-size:10px;color:var(--fg-muted)">${r.enabled?'ON':'OFF'}</span>
          <div class="tog" onclick="TuningView._toggleRule('${r.id}')" style="
            width:34px;height:18px;border-radius:9px;background:${r.enabled?'var(--accent)':'var(--border)'};
            position:relative;cursor:pointer;transition:background .2s;flex-shrink:0">
            <div style="width:14px;height:14px;border-radius:50%;background:#fff;position:absolute;
                        top:2px;left:${r.enabled?'18px':'2px'};transition:left .2s"></div>
          </div>
        </label>
      </div>

      <div style="display:flex;gap:8px;margin-bottom:10px;flex-wrap:wrap">
        <span style="font-size:10px;padding:2px 7px;border-radius:10px;background:${col}22;color:${col};font-weight:600">${r.severity}</span>
        <span style="font-size:10px;padding:2px 7px;border-radius:10px;background:var(--accent-dim);color:var(--accent)">${r.mitre}</span>
        <span style="font-size:10px;padding:2px 7px;border-radius:10px;background:var(--bg-elevated);color:var(--fg-muted)">${r.category}</span>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px">
        <div style="background:var(--bg-base);border:1px solid var(--border);border-radius:6px;padding:8px;text-align:center">
          <div style="font-size:18px;font-weight:700;color:var(--fg-primary);font-variant-numeric:tabular-nums">${r.trigger_count.toLocaleString()}</div>
          <div style="font-size:10px;color:var(--fg-muted)">All-time alerts</div>
        </div>
        <div style="background:var(--bg-base);border:1px solid var(--border);border-radius:6px;padding:8px;text-align:center">
          <div style="font-size:18px;font-weight:700;color:${r.recent_count>0?'var(--high)':'var(--fg-muted)'};font-variant-numeric:tabular-nums">${r.recent_count}</div>
          <div style="font-size:10px;color:var(--fg-muted)">In memory</div>
        </div>
      </div>

      <!-- Recent activity bar -->
      <div style="margin-bottom:12px">
        <div style="font-size:10px;color:var(--fg-muted);margin-bottom:4px">Recent activity</div>
        <div style="height:5px;background:var(--border);border-radius:3px;overflow:hidden">
          <div style="height:100%;width:${recentBar}%;background:${col};border-radius:3px;transition:width .5s"></div>
        </div>
      </div>

      <!-- Tunable params summary -->
      <div style="font-size:10px;color:var(--fg-muted);margin-bottom:12px;font-family:monospace">
        ${r.threshold != null ? `Threshold: <strong style="color:var(--fg-primary)">${r.threshold}</strong> events &nbsp;|&nbsp; Window: <strong style="color:var(--fg-primary)">${r.window_ms>=60000?(r.window_ms/60000)+'m':(r.window_ms/1000)+'s'}</strong>` : ''}
        ${r.hour_start != null ? `After-hours: <strong style="color:var(--fg-primary)">${r.hour_start}:00–${r.hour_end}:00</strong>` : ''}
      </div>

      <div style="display:flex;gap:6px">
        <button class="btn btn-xs btn-ghost" onclick="TuningView._editThreshold('${r.id}')">⚙ Tune</button>
        <button class="btn btn-xs btn-ghost" onclick="TuningView._editExclusions('${r.id}')">🚫 Exclusions</button>
        ${this._exclusionCount(r) > 0 ? `<span style="font-size:10px;color:var(--fg-muted);align-self:center">${this._exclusionCount(r)} exclusions active</span>` : ''}
      </div>
    </div>`;
  },

  _exclusionCount(r) {
    return (r.exclude_ips||[]).length + (r.exclude_users||[]).length +
           (r.exclude_hosts||[]).length + (r.exclude_processes||[]).length;
  },

  // ── Tab: Threshold editor ────────────────────────────────────────────────────
  _tabThreshold() {
    const r = this._rules.find(x => x.id === this._editing) || this._rules[0];
    if (!r) return '<div style="padding:40px;text-align:center;color:var(--fg-muted)">No rules loaded.</div>';
    const d = this._editDraft;
    const th = d.threshold   ?? r.threshold;
    const wm = d.window_ms   ?? r.window_ms;
    const hs = d.hour_start  ?? r.hour_start;
    const he = d.hour_end    ?? r.hour_end;
    const sv = d.severity    ?? r.severity;
    const hasThreshold = r.threshold != null;
    const hasHours     = r.hour_start != null;

    return `
    <div style="display:grid;grid-template-columns:240px 1fr;height:100%;min-height:0">
      <!-- Rule list sidebar -->
      <div style="border-right:1px solid var(--border);overflow-y:auto;padding:8px 0">
        ${this._rules.map(x => `
          <div onclick="TuningView._selectRule('${x.id}')" style="
            padding:10px 16px;cursor:pointer;border-left:3px solid ${x.id===r.id?'var(--accent)':'transparent'};
            background:${x.id===r.id?'var(--bg-elevated)':'transparent'};
            transition:background .15s">
            <div style="font-size:12px;font-weight:600;color:${x.enabled?'var(--fg-primary)':'var(--fg-muted)'}">${x.name}</div>
            <div style="font-size:10px;color:var(--fg-muted);margin-top:2px">${x.trigger_count} alerts total</div>
          </div>`).join('')}
      </div>

      <!-- Editor panel -->
      <div style="overflow-y:auto;padding:24px">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:20px">
          <div>
            <div style="font-size:16px;font-weight:700">${r.name}</div>
            <div style="font-size:12px;color:var(--fg-muted)">${r.description}</div>
          </div>
        </div>

        <!-- Severity -->
        <div style="margin-bottom:20px">
          <label style="font-size:11px;color:var(--fg-muted);font-weight:600;letter-spacing:.06em;text-transform:uppercase;display:block;margin-bottom:6px">Alert Severity</label>
          <div style="display:flex;gap:8px">
            ${['critical','high','medium','low'].map(s => `
              <button onclick="TuningView._draftSet('severity','${s}')"
                style="padding:5px 14px;border-radius:6px;border:1px solid ${sv===s?'var(--accent)':'var(--border)'};
                       background:${sv===s?'var(--accent-dim)':'var(--bg-base)'};color:${sv===s?'var(--accent)':'var(--fg-muted)'};
                       cursor:pointer;font-size:11px;font-weight:600;transition:all .15s">
                ${s.charAt(0).toUpperCase()+s.slice(1)}
              </button>`).join('')}
          </div>
        </div>

        ${hasThreshold ? `
        <!-- Count threshold -->
        <div style="margin-bottom:20px">
          <label style="font-size:11px;color:var(--fg-muted);font-weight:600;letter-spacing:.06em;text-transform:uppercase;display:block;margin-bottom:6px">
            Event Count Threshold
            <span style="font-size:10px;font-weight:400;text-transform:none"> — fire after this many events</span>
          </label>
          <div style="display:flex;align-items:center;gap:12px">
            <input type="range" min="1" max="50" step="1" value="${th}"
              oninput="TuningView._draftSet('threshold',+this.value);document.getElementById('th-val').textContent=this.value"
              style="flex:1;accent-color:var(--accent)">
            <span id="th-val" style="font-size:18px;font-weight:700;width:36px;text-align:center;color:var(--accent);font-variant-numeric:tabular-nums">${th}</span>
          </div>
          <div style="font-size:10px;color:var(--fg-muted);margin-top:4px">Current: ${r.threshold} &nbsp;|&nbsp; Lower = more sensitive (more FPs) &nbsp;|&nbsp; Higher = less sensitive (more FNs)</div>
        </div>

        <!-- Time window -->
        <div style="margin-bottom:20px">
          <label style="font-size:11px;color:var(--fg-muted);font-weight:600;letter-spacing:.06em;text-transform:uppercase;display:block;margin-bottom:6px">
            Time Window
            <span style="font-size:10px;font-weight:400;text-transform:none"> — window to count events in</span>
          </label>
          <div style="display:flex;gap:8px;flex-wrap:wrap">
            ${[10000,30000,60000,120000,300000,600000,1800000,3600000].map(ms => {
              const lbl = ms < 60000 ? ms/1000+'s' : ms < 3600000 ? ms/60000+'m' : ms/3600000+'h';
              return `<button onclick="TuningView._draftSet('window_ms',${ms})"
                style="padding:5px 12px;border-radius:6px;border:1px solid ${wm===ms?'var(--accent)':'var(--border)'};
                       background:${wm===ms?'var(--accent-dim)':'var(--bg-base)'};color:${wm===ms?'var(--accent)':'var(--fg-muted)'};
                       cursor:pointer;font-size:11px;font-weight:600;transition:all .15s">${lbl}</button>`;
            }).join('')}
          </div>
          <div style="font-size:10px;color:var(--fg-muted);margin-top:4px">Current: ${wm>=60000?wm/60000+'m':wm/1000+'s'} &nbsp;|&nbsp; Shorter window = fewer FPs, more FNs</div>
        </div>
        ` : ''}

        ${hasHours ? `
        <!-- After-hours range -->
        <div style="margin-bottom:20px">
          <label style="font-size:11px;color:var(--fg-muted);font-weight:600;letter-spacing:.06em;text-transform:uppercase;display:block;margin-bottom:6px">After-Hours Window</label>
          <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
            <div>
              <span style="font-size:10px;color:var(--fg-muted)">START HOUR (24h)</span><br>
              <input type="number" min="0" max="23" value="${hs}"
                oninput="TuningView._draftSet('hour_start',+this.value)"
                style="width:60px;padding:6px 8px;background:var(--bg-base);border:1px solid var(--border);
                       border-radius:6px;color:var(--fg-primary);font-size:14px;text-align:center">
            </div>
            <span style="color:var(--fg-muted);font-size:18px">→</span>
            <div>
              <span style="font-size:10px;color:var(--fg-muted)">END HOUR (24h)</span><br>
              <input type="number" min="0" max="23" value="${he}"
                oninput="TuningView._draftSet('hour_end',+this.value)"
                style="width:60px;padding:6px 8px;background:var(--bg-base);border:1px solid var(--border);
                       border-radius:6px;color:var(--fg-primary);font-size:14px;text-align:center">
            </div>
            <div style="font-size:11px;color:var(--fg-muted);align-self:flex-end;padding-bottom:4px">
              Current window: <strong style="color:var(--accent)">${r.hour_start}:00 – ${r.hour_end}:00</strong>
            </div>
          </div>
        </div>
        ` : ''}

        <!-- Test + Save bar -->
        <div style="display:flex;gap:10px;margin-top:8px;padding-top:16px;border-top:1px solid var(--border);flex-wrap:wrap">
          <button class="btn btn-ghost btn-sm" onclick="TuningView._runTest('${r.id}')" id="tun-test-btn">
            ▶ Simulate against history
          </button>
          <button class="btn btn-primary btn-sm" onclick="TuningView._saveRule('${r.id}')" id="tun-save-btn">
            💾 Save Changes
          </button>
          <button class="btn btn-ghost btn-sm" onclick="TuningView._resetDraft()">Reset</button>
        </div>

        <!-- Test result -->
        <div id="tun-test-result" style="margin-top:14px">${this._testResultHTML()}</div>
      </div>
    </div>`;
  },

  _testResultHTML() {
    if (!this._testResult) return '';
    const { simFires, scanned, days, loading } = this._testResult;
    if (loading) return '<div style="font-size:12px;color:var(--fg-muted)">⏳ Simulating…</div>';
    const current = (this._rules.find(r => r.id === this._editing) || {}).trigger_count || 0;
    const diff = simFires - current;
    const diffColor = diff > 0 ? 'var(--high)' : diff < 0 ? 'var(--low)' : 'var(--fg-muted)';
    return `
    <div style="background:var(--bg-elevated);border:1px solid var(--border);border-radius:8px;padding:16px">
      <div style="font-size:11px;font-weight:700;color:var(--fg-muted);margin-bottom:10px;letter-spacing:.06em;text-transform:uppercase">Simulation Result (last ${days} days, ${scanned.toLocaleString()} events scanned)</div>
      <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:12px">
        <div style="text-align:center">
          <div style="font-size:24px;font-weight:700;color:var(--fg-primary);font-variant-numeric:tabular-nums">${current.toLocaleString()}</div>
          <div style="font-size:10px;color:var(--fg-muted)">Current alerts</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:24px;font-weight:700;color:var(--accent);font-variant-numeric:tabular-nums">${simFires.toLocaleString()}</div>
          <div style="font-size:10px;color:var(--fg-muted)">With new settings</div>
        </div>
        <div style="text-align:center">
          <div style="font-size:24px;font-weight:700;color:${diffColor};font-variant-numeric:tabular-nums">${diff > 0 ? '+' : ''}${diff.toLocaleString()}</div>
          <div style="font-size:10px;color:var(--fg-muted)">Change</div>
        </div>
      </div>
      ${diff > 5 ? '<div style="font-size:11px;color:var(--high);margin-top:10px">⚠ Threshold decrease will generate significantly more alerts — risk of FP increase.</div>' : ''}
      ${diff < -3 ? '<div style="font-size:11px;color:var(--medium);margin-top:10px">⚠ Threshold increase may cause missed detections — test carefully.</div>' : ''}
    </div>`;
  },

  // ── Tab: Exclusions ──────────────────────────────────────────────────────────
  _tabExclusions() {
    const r = this._rules.find(x => x.id === this._editing) || this._rules[0];
    if (!r) return '<div style="padding:40px;text-align:center;color:var(--fg-muted)">No rules loaded.</div>';

    const exTypes = [
      { key:'exclude_ips',       label:'Trusted Source IPs',    placeholder:'192.168.1.1',  icon:'🌐' },
      { key:'exclude_users',     label:'Trusted Users',         placeholder:'admin',         icon:'👤' },
      { key:'exclude_hosts',     label:'Trusted Hosts',         placeholder:'server1',       icon:'🖥' },
      { key:'exclude_processes', label:'Trusted Processes',     placeholder:'sshd',          icon:'⚙' },
    ].filter(et => r[et.key] !== undefined);

    return `
    <div style="display:grid;grid-template-columns:240px 1fr;height:100%;min-height:0">
      <!-- Rule sidebar -->
      <div style="border-right:1px solid var(--border);overflow-y:auto;padding:8px 0">
        ${this._rules.map(x => `
          <div onclick="TuningView._selectRule('${x.id}')" style="
            padding:10px 16px;cursor:pointer;border-left:3px solid ${x.id===r.id?'var(--accent)':'transparent'};
            background:${x.id===r.id?'var(--bg-elevated)':'transparent'}">
            <div style="font-size:12px;font-weight:600;color:${x.enabled?'var(--fg-primary)':'var(--fg-muted)'}">${x.name}</div>
            <div style="font-size:10px;color:var(--fg-muted)">${this._exclusionCount(x)} exclusions</div>
          </div>`).join('')}
      </div>

      <!-- Exclusion editor -->
      <div style="overflow-y:auto;padding:24px">
        <div style="margin-bottom:20px">
          <div style="font-size:16px;font-weight:700;margin-bottom:4px">${r.name} — Exclusion Lists</div>
          <div style="font-size:12px;color:var(--fg-muted)">
            Matching events will be silently ignored by this rule. Use for known-good sources that generate recurring false positives.
          </div>
        </div>

        ${exTypes.map(et => `
        <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;padding:16px;margin-bottom:16px">
          <div style="font-size:12px;font-weight:700;margin-bottom:12px">${et.icon} ${et.label}</div>

          <!-- Existing entries -->
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px" id="excl-${et.key}">
            ${(r[et.key]||[]).map((v,i) => `
              <span style="display:inline-flex;align-items:center;gap:4px;padding:3px 8px 3px 10px;
                           background:var(--accent-dim);color:var(--accent);border-radius:12px;font-size:11px;
                           border:1px solid var(--accent)">
                ${v}
                <button onclick="TuningView._removeExclusion('${r.id}','${et.key}',${i})"
                  style="background:none;border:none;color:var(--accent);cursor:pointer;font-size:14px;
                         line-height:1;padding:0 0 0 2px">×</button>
              </span>`).join('') || '<span style="font-size:11px;color:var(--fg-muted);font-style:italic">No exclusions</span>'}
          </div>

          <!-- Add entry -->
          <div style="display:flex;gap:8px">
            <input type="text" id="exin-${et.key}" placeholder="${et.placeholder}"
              style="flex:1;max-width:260px;padding:6px 10px;background:var(--bg-base);border:1px solid var(--border);
                     border-radius:6px;color:var(--fg-primary);font-size:12px"
              onkeydown="if(event.key==='Enter')TuningView._addExclusion('${r.id}','${et.key}')">
            <button class="btn btn-primary btn-xs" onclick="TuningView._addExclusion('${r.id}','${et.key}')">+ Add</button>
          </div>
        </div>`).join('')}
      </div>
    </div>`;
  },

  // ── Tab: FP Analysis ─────────────────────────────────────────────────────────
  _tabAnalysis() {
    if (!this._rules.length) return '<div style="padding:40px;text-align:center;color:var(--fg-muted)">No rules loaded.</div>';
    const maxCount = Math.max(...this._rules.map(r => r.trigger_count), 1);
    const totalAlerts = this._rules.reduce((s,r) => s + r.trigger_count, 0);

    return `
    <div style="padding:24px">
      <div style="margin-bottom:20px">
        <div style="font-size:14px;font-weight:700;margin-bottom:4px">False Positive Risk Analysis</div>
        <div style="font-size:12px;color:var(--fg-muted)">
          Rules with high alert counts relative to others are FP candidates. Use the Thresholds and Exclusions tabs to tune them.
        </div>
      </div>

      <!-- Alert volume per rule -->
      <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;margin-bottom:20px">
        <div style="padding:12px 16px;border-bottom:1px solid var(--border);font-size:12px;font-weight:700">Alert Volume by Rule</div>
        <div style="padding:16px">
          ${[...this._rules].sort((a,b)=>b.trigger_count-a.trigger_count).map(r => {
            const pct = (r.trigger_count / maxCount * 100).toFixed(1);
            const share = totalAlerts > 0 ? (r.trigger_count / totalAlerts * 100).toFixed(0) : 0;
            const sevCol = { critical:'var(--critical)',high:'var(--high)',medium:'var(--medium)',low:'var(--low)' }[r.severity]||'var(--fg-muted)';
            const fpRisk = r.trigger_count > totalAlerts * 0.5 ? 'HIGH' : r.trigger_count > totalAlerts * 0.2 ? 'MED' : 'LOW';
            const fpCol  = { HIGH:'var(--critical)', MED:'var(--high)', LOW:'var(--low)' }[fpRisk];
            return `
            <div style="margin-bottom:14px">
              <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:4px">
                <div style="display:flex;align-items:center;gap:8px">
                  <span style="font-size:12px;font-weight:600">${r.name}</span>
                  <span style="font-size:10px;padding:1px 6px;border-radius:8px;background:${sevCol}22;color:${sevCol}">${r.severity}</span>
                  ${!r.enabled ? '<span style="font-size:10px;color:var(--fg-muted)">[disabled]</span>' : ''}
                </div>
                <div style="display:flex;align-items:center;gap:10px">
                  <span style="font-size:11px;color:var(--fg-muted);font-variant-numeric:tabular-nums">${r.trigger_count.toLocaleString()} alerts (${share}%)</span>
                  <span style="font-size:10px;font-weight:700;color:${fpCol};padding:2px 7px;background:${fpCol}22;border-radius:8px">FP risk: ${fpRisk}</span>
                </div>
              </div>
              <div style="display:flex;align-items:center;gap:8px">
                <div style="flex:1;height:8px;background:var(--border);border-radius:4px;overflow:hidden">
                  <div style="height:100%;width:${pct}%;background:${sevCol};border-radius:4px;transition:width .5s"></div>
                </div>
                <button class="btn btn-xs btn-ghost" onclick="TuningView._editThreshold('${r.id}')" style="flex-shrink:0">Tune</button>
              </div>
            </div>`;
          }).join('')}
        </div>
      </div>

      <!-- Recommendations -->
      <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px">
        <div style="padding:12px 16px;border-bottom:1px solid var(--border);font-size:12px;font-weight:700">Tuning Recommendations</div>
        <div style="padding:16px">
          ${this._generateRecommendations()}
        </div>
      </div>
    </div>`;
  },

  _generateRecommendations() {
    const totalAlerts = this._rules.reduce((s,r) => s + r.trigger_count, 0);
    const recs = [];

    for (const r of this._rules) {
      const share = totalAlerts > 0 ? r.trigger_count / totalAlerts : 0;

      if (r.id === 'high_flood' && share > 0.4) {
        recs.push({ rule: r.name, type:'FP', msg: `Generating ${(share*100).toFixed(0)}% of all alerts. Consider increasing threshold above ${r.threshold} or adding trusted processes to the exclusion list.`, action: 'threshold' });
      }
      if (r.id === 'sys_critical' && share > 0.3) {
        recs.push({ rule: r.name, type:'FP', msg: `High volume of critical events. Add specific hosts or processes that routinely generate critical-severity logs to the exclusion list.`, action: 'exclusions' });
      }
      if (r.id === 'after_hours' && r.trigger_count > 10) {
        recs.push({ rule: r.name, type:'FP', msg: `Consider adding known service accounts (cron, deploy bots) to the trusted users exclusion list, or narrowing the after-hours window.`, action: 'exclusions' });
      }
      if (r.id === 'brute_force' && r.threshold < 5) {
        recs.push({ rule: r.name, type:'FP', msg: `Threshold of ${r.threshold} is very low and may cause FPs from legitimate retry logic. 5–10 is typical.`, action: 'threshold' });
      }
      if (!r.enabled && r.trigger_count === 0) {
        recs.push({ rule: r.name, type:'FN', msg: `Rule is disabled and has never fired. Enable it to catch potential threats.`, action: 'enable' });
      }
    }

    if (!recs.length) {
      return '<div style="font-size:12px;color:var(--low)">✅ No recommendations — rules look well-tuned based on current data.</div>';
    }
    return recs.map(rec => `
      <div style="padding:10px 12px;border-left:3px solid ${rec.type==='FP'?'var(--high)':'var(--medium)'};
                  background:${rec.type==='FP'?'rgba(255,120,0,0.06)':'rgba(255,200,0,0.06)'};
                  border-radius:0 6px 6px 0;margin-bottom:10px">
        <div style="display:flex;align-items:center;gap:8px;margin-bottom:4px">
          <span style="font-size:10px;font-weight:700;padding:2px 7px;border-radius:8px;
                       background:${rec.type==='FP'?'var(--high)':'var(--medium)'}22;
                       color:${rec.type==='FP'?'var(--high)':'var(--medium)'}">${rec.type === 'FP' ? '⬇ FALSE POSITIVE RISK' : '⬆ FALSE NEGATIVE RISK'}</span>
          <span style="font-size:12px;font-weight:700">${rec.rule}</span>
        </div>
        <div style="font-size:11px;color:var(--fg-secondary)">${rec.msg}</div>
        <button class="btn btn-xs btn-ghost" style="margin-top:6px"
          onclick="TuningView._editThreshold('${this._rules.find(r=>r.name===rec.rule)?.id||''}')">
          → Go to ${rec.action}
        </button>
      </div>`).join('');
  },

  // ── Actions ──────────────────────────────────────────────────────────────────
  _selectRule(id) {
    this._editing = id;
    this._editDraft = {};
    this._testResult = null;
    this._renderTab();
  },

  _editThreshold(id) {
    this._editing = id;
    this._editDraft = {};
    this._testResult = null;
    this._switchTab('threshold');
  },

  _editExclusions(id) {
    this._editing = id;
    this._switchTab('exclusions');
  },

  _draftSet(key, val) {
    this._editDraft[key] = val;
  },

  _resetDraft() {
    this._editDraft = {};
    this._testResult = null;
    this._renderTab();
  },

  async _toggleRule(id) {
    const r = this._rules.find(x => x.id === id);
    if (!r) return;
    r.enabled = !r.enabled;
    this._renderTab();
    try {
      await SIEM_DATA.updateRule(id, { enabled: r.enabled });
      App.toast(`Rule "${r.name}" ${r.enabled ? 'enabled' : 'disabled'}`);
    } catch (e) {
      App.toast('Save failed: ' + e.message, 'error');
      r.enabled = !r.enabled;
      this._renderTab();
    }
  },

  async _saveRule(id) {
    if (!Object.keys(this._editDraft).length) { App.toast('No changes to save', 'warning'); return; }
    const btn = document.getElementById('tun-save-btn');
    if (btn) btn.textContent = '⏳ Saving…';
    try {
      const result = await SIEM_DATA.updateRule(id, this._editDraft);
      const r = this._rules.find(x => x.id === id);
      if (r) Object.assign(r, result.rule);
      this._editDraft = {};
      this._testResult = null;
      App.toast('Rule saved and applied', 'success');
      this._renderTab();
    } catch (e) {
      App.toast('Save failed: ' + e.message, 'error');
      if (btn) btn.textContent = '💾 Save Changes';
    }
  },

  async _runTest(id) {
    if (this._testing) return;
    this._testing = true;
    this._testResult = { loading: true };
    const el = document.getElementById('tun-test-result');
    if (el) el.innerHTML = this._testResultHTML();
    const btn = document.getElementById('tun-test-btn');
    if (btn) btn.textContent = '⏳ Simulating…';
    try {
      const params = { ...this._editDraft };
      const result = await SIEM_DATA.testRule(id, params);
      this._testResult = { ...result, loading: false };
      if (el) el.innerHTML = this._testResultHTML();
    } catch (e) {
      App.toast('Test failed: ' + e.message, 'error');
      this._testResult = null;
    } finally {
      this._testing = false;
      if (btn) btn.textContent = '▶ Simulate against history';
    }
  },

  async _addExclusion(ruleId, field) {
    const input = document.getElementById(`exin-${field}`);
    const val = input?.value.trim();
    if (!val) { App.toast('Enter a value first', 'warning'); return; }
    const r = this._rules.find(x => x.id === ruleId);
    if (!r) return;
    if (!r[field]) r[field] = [];
    if (r[field].includes(val)) { App.toast('Already in list', 'warning'); return; }
    r[field].push(val);
    input.value = '';
    try {
      await SIEM_DATA.updateRule(ruleId, { [field]: r[field] });
      App.toast(`Added "${val}" to exclusion list`);
      this._renderTab();
    } catch (e) {
      r[field].pop();
      App.toast('Save failed: ' + e.message, 'error');
      this._renderTab();
    }
  },

  async _removeExclusion(ruleId, field, idx) {
    const r = this._rules.find(x => x.id === ruleId);
    if (!r || !r[field]) return;
    const removed = r[field].splice(idx, 1)[0];
    try {
      await SIEM_DATA.updateRule(ruleId, { [field]: r[field] });
      App.toast(`Removed "${removed}" from exclusion list`);
      this._renderTab();
    } catch (e) {
      r[field].splice(idx, 0, removed);
      App.toast('Save failed: ' + e.message, 'error');
      this._renderTab();
    }
  },

  // ── Tab: Suppressions ───────────────────────────────────────────────────────
  async _tabSuppressions(el) {
    el.innerHTML = '<div style="padding:40px;text-align:center;color:var(--muted)">Loading suppressions…</div>';
    let sups = [];
    try {
      const r = await SIEM_DATA.apiFetch('/api/fp-suppressions');
      sups = r.suppressions || [];
    } catch (e) { el.innerHTML = `<div style="padding:40px;color:var(--critical)">${e.message}</div>`; return; }

    if (!sups.length) {
      el.innerHTML = `<div style="padding:40px;text-align:center;color:var(--muted)">
        <div style="font-size:32px;margin-bottom:12px">✓</div>
        <div style="font-size:14px;font-weight:600;margin-bottom:6px">No active suppressions</div>
        <div style="font-size:12px">Mark incidents as False Positive from the Incidents tab to create suppressions.</div>
      </div>`;
      return;
    }

    const rows = sups.map(s => `
      <tr>
        <td style="font-family:monospace;font-size:11px;color:var(--accent)">${s.rule_id}</td>
        <td style="font-size:12px">${s.host || '<span style="color:var(--muted)">any</span>'}</td>
        <td style="font-size:12px">${s.container || '<span style="color:var(--muted)">any</span>'}</td>
        <td style="font-size:12px;color:var(--muted);max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${s.reason||''}">${s.reason || '—'}</td>
        <td style="font-size:11px;color:var(--muted)">${s.created_at ? new Date(s.created_at).toLocaleString() : '—'}</td>
        <td style="font-size:11px;color:var(--muted)">${s.created_by || '—'}</td>
        <td>
          <button class="btn btn-sm btn-ghost" style="color:var(--critical);font-size:11px"
            onclick="TuningView._deleteSuppression('${s.id}')">Remove</button>
        </td>
      </tr>`).join('');

    el.innerHTML = `
    <div style="padding:24px">
      <div style="margin-bottom:16px">
        <div style="font-size:14px;font-weight:700;margin-bottom:4px">Active False Positive Suppressions</div>
        <div style="font-size:12px;color:var(--muted)">
          Suppressed rules will not create new incidents for the matched scope. Remove a suppression to re-enable detection.
        </div>
      </div>
      <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:8px;overflow:hidden">
        <table class="data-table">
          <thead>
            <tr>
              <th>Rule ID</th><th>Host</th><th>Container</th><th>Reason</th><th>Created</th><th>By</th><th style="width:80px"></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <div style="margin-top:12px;font-size:11px;color:var(--muted)">
        ${sups.length} active suppression${sups.length !== 1 ? 's' : ''}
      </div>
    </div>`;
  },

  async _deleteSuppression(id) {
    if (!confirm('Remove this suppression? The rule will start firing again for this scope.')) return;
    try {
      await SIEM_DATA.apiFetch(`/api/fp-suppressions/${id}`, { method:'DELETE' });
      App.toast('Suppression removed — rule will fire again for this scope', 'success');
      this._renderTab();
    } catch (e) { App.toast('Failed: ' + e.message, 'error'); }
  },
};
