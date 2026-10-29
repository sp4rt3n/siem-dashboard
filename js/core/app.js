/**
 * FortiSIEM Pro — Application Controller
 * Router, WebSocket client, modal, toast, notifications
 */
// Maps each top-level section to its default view and subnav entries
const NAV_MAP = {
  dashboard: {
    label: 'DASHBOARD', defaultView: 'dashboard',
    subnav: [],
  },
  analytics: {
    label: 'ANALYTICS', defaultView: 'analytics',
    subnav: [
      { label: 'Overview',          view: 'analytics' },
      { label: 'Real-Time Events',  view: 'events' },
      { label: 'Historical Search', view: 'search' },
      { label: 'UEBA',              view: 'ueba' },
      { label: 'Threat Intel',      view: 'threatintel' },
    ],
  },
  incidents: {
    label: 'INCIDENTS', defaultView: 'incidents',
    subnav: [
      { label: 'Incidents',         view: 'incidents' },
      { label: 'Triggered Rules',   view: 'alerts',    badge: 'alertBadge' },
    ],
  },
  cases: {
    label: 'CASES', defaultView: 'tickets',
    subnav: [],
  },
  ir: {
    label: 'IR', defaultView: 'reports',
    subnav: [
      { label: 'Reports',           view: 'reports' },
      { label: 'Compliance',        view: 'compliance' },
    ],
  },
  resources: {
    label: 'RESOURCES', defaultView: 'assets',
    subnav: [
      { label: 'Devices',           view: 'assets' },
      { label: 'Network Topology',  view: 'topology' },
      { label: 'Vulnerabilities',   view: 'vulnerabilities' },
      { label: 'Agents',            view: 'agents',    badge: 'agentBadge' },
      { label: 'System Health',     view: 'monitoring' },
    ],
  },
  tasks: {
    label: 'TASKS', defaultView: 'rules',
    subnav: [
      { label: 'Correlation Rules', view: 'rules' },
      { label: 'Rule Tuning',       view: 'tuning' },
    ],
  },
  admin: {
    label: 'ADMIN', defaultView: 'admin',
    subnav: [],
  },
};

// Reverse map: view → section name
const VIEW_SECTION = {};
for (const [sec, cfg] of Object.entries(NAV_MAP)) {
  VIEW_SECTION[cfg.defaultView] = sec;
  for (const s of cfg.subnav) VIEW_SECTION[s.view] = sec;
}

const App = {
  currentView:   null,
  currentModule: null,
  notifications: [],
  _ws:           null,
  _wsReconn:     null,
  _liveListeners: [],  // { fn } registered by views for real-time events

  views: {
    dashboard:      DashboardView,
    incidents:      IncidentsView,
    events:         EventsView,
    alerts:         AlertsView,
    analytics:      AnalyticsView,
    search:         SearchView,
    ueba:           UEBAView,
    threatintel:    ThreatIntelView,
    assets:         AssetsView,
    topology:       TopologyView,
    vulnerabilities:VulnerabilitiesView,
    rules:          RulesView,
    reports:        ReportsView,
    compliance:     ComplianceView,
    admin:          AdminView,
    agents:         AgentsView,
    monitoring:     MonitoringView,
    tuning:         TuningView,
    tickets:        TicketsView,
  },

  // ── Init ──────────────────────────────────────────────────
  init() {
    // Wire primary topnav — clicking a section tab navigates to its default view
    document.querySelectorAll('.topnav-item[data-view]').forEach(link => {
      link.addEventListener('click', e => {
        e.preventDefault();
        this.nav(link.dataset.view);
      });
    });

    document.getElementById('notifBtn')?.addEventListener('click', e => {
      e.stopPropagation();
      document.getElementById('notifPanel')?.classList.toggle('hidden');
    });

    document.addEventListener('click', e => {
      // Close notification panel
      const panel = document.getElementById('notifPanel');
      const btn   = document.getElementById('notifBtn');
      if (panel && !panel.contains(e.target) && e.target !== btn)
        panel.classList.add('hidden');
      // Close user dropdown
      const wrap = document.getElementById('userMenuWrap');
      if (wrap && !wrap.contains(e.target))
        this._closeUserMenu();
    });

    document.getElementById('modalBackdrop')?.addEventListener('click', e => {
      if (e.target.id === 'modalBackdrop') this.closeModal();
    });

    document.getElementById('globalSearch')?.addEventListener('keydown', e => {
      if (e.key === 'Enter') {
        const q = e.target.value.trim();
        if (q) this._globalSearch(q);
      }
    });

    document.addEventListener('keydown', e => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'k') {
        e.preventDefault();
        document.getElementById('globalSearch')?.focus();
      }
      if (e.key === 'Escape') {
        this.closeModal();
        document.getElementById('notifPanel')?.classList.add('hidden');
        this._closeUserMenu();
      }
    });

    // Auto-configure when page is served directly from the collector server
    if (!SIEM_DATA.serverUrl) {
      const origin = window.location.origin; // e.g. http://localhost:8765
      if (origin && origin !== 'null' && !origin.startsWith('file:')) {
        SIEM_DATA.configure(origin, 'fortisiem-changeme');
      }
    }

    // Render global time picker bar and wire range-change → view refresh
    TimeRange.renderBar();
    TimeRange.onChange(() => {
      if (this.currentView) this.nav(this.currentView);
    });

    // Start WebSocket if server is already configured
    if (SIEM_DATA.serverUrl) {
      this._connectWS();
      SIEM_DATA.loadHosts();
    }

    // Update EPS counter every 2s from live data
    setInterval(() => {
      const el = document.getElementById('eventsPerSec');
      if (el) el.textContent = (window._siem_eps || 0).toFixed(1);
    }, 2000);

    // Show server config prompt only if still not configured
    if (!SIEM_DATA.serverUrl) {
      setTimeout(() => this._showSetupBanner(), 800);
    }

    this._renderNotifications([]);
    this._updateBadges();
    this._initUser();
    // Sync theme toggle icon with current theme
    try {
      const t = localStorage.getItem('fortisiem_theme') || 'dark';
      this._applyThemeIcon(t);
    } catch {}
    this.nav('dashboard');
  },

  // ── Auth / user display ───────────────────────────────────
  _initUser() {
    try {
      const auth = JSON.parse(localStorage.getItem('fortisiem_auth') || 'null');
      if (!auth) return;
      const name    = auth.username || 'Admin';
      const role    = auth.role || 'User';
      const initials = name.slice(0,2).toUpperCase();
      ['userNameDisplay','userNameDrop'].forEach(id => { const e = document.getElementById(id); if (e) e.textContent = name; });
      ['userRoleDisplay','userRoleDrop'].forEach(id => { const e = document.getElementById(id); if (e) e.textContent = role; });
      ['userAvatar','userAvatarDrop'].forEach(id  => { const e = document.getElementById(id);  if (e) e.textContent = initials; });
    } catch {}
  },

  // ── User dropdown ─────────────────────────────────────────
  _toggleUserMenu() {
    const dd = document.getElementById('userDropdown');
    if (dd) dd.classList.toggle('hidden');
  },

  _closeUserMenu() {
    document.getElementById('userDropdown')?.classList.add('hidden');
  },

  logout() {
    localStorage.removeItem('fortisiem_auth');
    window.location.replace('/login.html');
  },

  // ── Theme toggle ──────────────────────────────────────────
  toggleTheme() {
    const html    = document.documentElement;
    const current = html.getAttribute('data-theme') || 'dark';
    const next    = current === 'dark' ? 'light' : 'dark';
    html.setAttribute('data-theme', next);
    try { localStorage.setItem('fortisiem_theme', next); } catch {}
    this._applyThemeIcon(next);
  },

  _applyThemeIcon(theme) {
    const sun  = document.getElementById('themeIconDark');   // sun = shown in dark mode
    const moon = document.getElementById('themeIconLight');  // moon = shown in light mode
    if (!sun || !moon) return;
    if (theme === 'light') {
      sun.style.display  = 'none';
      moon.style.display = '';
    } else {
      sun.style.display  = '';
      moon.style.display = 'none';
    }
  },

  // ── WebSocket client ──────────────────────────────────────
  _connectWS() {
    if (!SIEM_DATA.serverUrl) return;
    clearTimeout(this._wsReconn);

    const wsUrl = SIEM_DATA.serverUrl.replace(/^http/, 'ws') + '/ws';
    try {
      this._ws = new WebSocket(wsUrl);
    } catch (e) {
      this._scheduleReconnect();
      return;
    }

    this._ws.onopen = () => {
      SIEM_DATA.connected = true;
      this._setConnectionStatus('online');
      this.toast('Connected to FortiSIEM server', 'success');
      SIEM_DATA.loadHosts(); // populate host filter dropdown
    };

    this._ws.onmessage = e => {
      let msg;
      try { msg = JSON.parse(e.data); } catch { return; }
      this._dispatchWSMessage(msg);
    };

    this._ws.onclose = () => {
      SIEM_DATA.connected = false;
      this._setConnectionStatus('offline');
      this._scheduleReconnect();
    };

    this._ws.onerror = () => {
      if (this._ws) this._ws.close();
    };
  },

  _scheduleReconnect() {
    this._wsReconn = setTimeout(() => this._connectWS(), 6000);
  },

  _setConnectionStatus(status) {
    const dot = document.querySelector('.pulse-dot');
    const lbl = document.querySelector('.live-indicator');
    if (dot) dot.style.background = status === 'online' ? 'var(--low)' : 'var(--muted)';
    if (lbl) lbl.title = status === 'online' ? 'Connected to server' : 'Disconnected';
  },

  _dispatchWSMessage(msg) {
    if (!msg || !msg.type) return;

    switch (msg.type) {
      case 'init':
        if (msg.payload?.stats?.eps !== undefined) window._siem_eps = msg.payload.stats.eps;
        this._dispatchToView('ws_init', msg.payload);
        break;

      case 'stats':
        if (msg.payload?.eps !== undefined) window._siem_eps = msg.payload.eps;
        this._updateBadgesFromStats(msg.payload);
        this._dispatchToView('ws_stats', msg.payload);
        break;

      case 'event':
        this._dispatchToView('ws_event', msg.payload);
        break;

      case 'alert':
        this._addNotification(msg.payload);
        this._dispatchToView('ws_alert', msg.payload);
        this._bumpAlertBadge();
        break;

      case 'agent_update':
        this._dispatchToView('ws_agent', msg.payload);
        break;

      case 'incident':
        this._addNotification({
          ...msg.payload,
          rule_name: msg.payload.title,
          description: msg.payload.description,
        });
        this._dispatchToView('ws_incident', msg.payload);
        this._bumpIncidentBadge();
        break;

      case 'ticket':
        this._addNotification({
          id: msg.payload.id,
          severity: msg.payload.priority,
          rule_name: `Ticket ${msg.payload.id}`,
          description: msg.payload.title,
        });
        this._dispatchToView('ws_ticket', msg.payload);
        this._bumpTicketBadge();
        break;

      case 'ticket_update':
        this._dispatchToView('ws_ticket_update', msg.payload);
        break;

      case 'incident_update':
        // Incident status changed (e.g. synced from ticket close/resolve)
        this._dispatchToView('ws_incident_update', msg.payload);
        break;

      case 'fp_suppressed':
        // A new FP suppression was created — dispatch to all views (incidents will auto-clear)
        this._dispatchToView('ws_fp_suppressed', msg.payload);
        break;
    }
  },

  _bumpIncidentBadge() {
    const el = document.querySelector('[id="incBadge"]');
    if (el) this._setBadge('incBadge', (parseInt(el.textContent) || 0) + 1);
  },

  _bumpAlertBadge() {
    const el = document.querySelector('[id="alertBadge"]');
    if (el) this._setBadge('alertBadge', (parseInt(el.textContent) || 0) + 1, true);
  },

  _bumpTicketBadge() {
    const el = document.querySelector('[id="tktBadge"]');
    if (el) this._setBadge('tktBadge', (parseInt(el.textContent) || 0) + 1, true);
  },

  _dispatchToView(eventName, data) {
    const mod = this.currentModule;
    if (mod && typeof mod.onLive === 'function') {
      try { mod.onLive(eventName, data); } catch {}
    }
  },

  // ── Navigation ────────────────────────────────────────────
  nav(viewName, param) {
    if (this.currentModule && typeof this.currentModule.unmount === 'function') {
      this.currentModule.unmount();
    }

    const view = this.views[viewName];
    if (!view) { console.warn('Unknown view:', viewName); return; }

    // Determine which top-level section this view belongs to
    const sectionName = VIEW_SECTION[viewName] || 'dashboard';
    const section     = NAV_MAP[sectionName];

    // Activate correct topnav tab
    document.querySelectorAll('.topnav-item').forEach(item =>
      item.classList.toggle('active', item.dataset.section === sectionName));

    // Rebuild subnav for this section
    const subnavEl = document.getElementById('subnav');
    if (subnavEl) {
      if (section && section.subnav.length > 0) {
        subnavEl.innerHTML = section.subnav.map(s => {
          const badgeHtml = s.badge
            ? `<span class="subnav-badge" id="${s.badge}"></span>`
            : '';
          return `<a class="subnav-item${s.view === viewName ? ' active' : ''}"
            data-view="${s.view}" href="#">${s.label}${badgeHtml}</a>`;
        }).join('');
        // Wire subnav click handlers
        subnavEl.querySelectorAll('.subnav-item[data-view]').forEach(link => {
          link.addEventListener('click', e => {
            e.preventDefault();
            this.nav(link.dataset.view);
          });
        });
        // Restore badge values into newly created subnav badge elements
        this._syncSubnavBadges();
      } else {
        subnavEl.innerHTML = '';
      }
    }

    this.currentView   = viewName;
    this.currentModule = view;

    const container = document.getElementById('view-container');
    if (container) {
      container.innerHTML = view.render(param);
      if (typeof view.mount === 'function') {
        requestAnimationFrame(() => view.mount(container, param));
      }
    }
  },

  // Copy badge counts from topnav into newly rendered subnav badge elements
  _syncSubnavBadges() {
    // alertBadge and agentBadge may appear in both topnav-badge refs and subnav
    ['alertBadge', 'agentBadge', 'tktBadge'].forEach(id => {
      const src  = document.querySelector(`[id="${id}"]:not(.subnav-badge)`);
      const dest = document.querySelector(`.subnav-badge#${id}`);
      if (src && dest) dest.textContent = src.textContent;
    });
  },

  // ── Modal ─────────────────────────────────────────────────
  showModal(title, content, opts = {}) {
    const modal  = document.getElementById('modal');
    const header = modal?.querySelector('.modal-header');
    const titleEl = document.getElementById('modalTitle');
    if (titleEl) titleEl.textContent = title;
    if (header)  header.style.display = title ? '' : 'none';
    if (modal) {
      modal.classList.toggle('modal--wide', !!opts.wide);
    }
    document.getElementById('modalBody').innerHTML = content;
    document.getElementById('modalBackdrop').classList.remove('hidden');
  },

  closeModal() {
    document.getElementById('modalBackdrop')?.classList.add('hidden');
    const modal = document.getElementById('modal');
    if (modal) modal.classList.remove('modal--wide');
    const header = modal?.querySelector('.modal-header');
    if (header) header.style.display = '';
    if (document.getElementById('modalBody'))
      document.getElementById('modalBody').innerHTML = '';
  },

  // ── Toast ─────────────────────────────────────────────────
  toast(message, type = 'success') {
    const container = document.getElementById('toastContainer');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = `toast${type !== 'success' ? ' ' + type : ''}`;
    const icon = type === 'success' ? '✓' : type === 'warning' ? '⚠' : type === 'error' ? '✗' : 'ℹ';
    toast.innerHTML = `<span>${icon}</span>${message}`;
    container.appendChild(toast);
    setTimeout(() => {
      toast.style.opacity = '0';
      toast.style.transition = 'opacity 0.3s';
      setTimeout(() => toast.remove(), 300);
    }, 3500);
  },

  // ── Server setup banner ───────────────────────────────────
  _showSetupBanner() {
    this.showModal('Connect to FortiSIEM Collector', `
      <div style="display:flex;flex-direction:column;gap:16px">
        <p style="color:var(--muted);font-size:13px;margin:0">
          Start <code>node server/server.js</code> then enter the server URL below.
        </p>
        <div class="form-group">
          <label class="form-label">Server URL</label>
          <input class="form-input" id="setup-url" type="url"
            placeholder="http://localhost:8765" value="http://localhost:8765">
        </div>
        <div class="form-group">
          <label class="form-label">API Key</label>
          <input class="form-input" id="setup-key" type="text"
            placeholder="fortisiem-changeme" value="fortisiem-changeme">
        </div>
        <div style="display:flex;gap:8px;justify-content:flex-end">
          <button class="btn btn-ghost" onclick="App.closeModal()">Later</button>
          <button class="btn btn-primary" onclick="App._applySetup()">Connect</button>
        </div>
      </div>
    `);
  },

  _applySetup() {
    const url = document.getElementById('setup-url')?.value?.trim();
    const key = document.getElementById('setup-key')?.value?.trim();
    if (!url) { this.toast('Server URL required', 'error'); return; }
    SIEM_DATA.configure(url, key);
    this.closeModal();
    this._connectWS();
    // Refresh current view
    this.nav(this.currentView);
    this.toast('Connecting to server…');
  },

  // ── Notifications ─────────────────────────────────────────
  _addNotification(alert) {
    const sevColor = { critical:'var(--critical)', high:'var(--high)', medium:'var(--medium)', low:'var(--low)' };
    this.notifications.unshift({
      id:    alert.id || Date.now(),
      text:  `[${(alert.severity||'').toUpperCase()}] ${alert.rule_name || alert.description || 'Security Alert'}`,
      color: sevColor[alert.severity] || 'var(--accent)',
      time:  new Date().toLocaleTimeString(),
      read:  false,
    });
    if (this.notifications.length > 50) this.notifications.pop();
    this._renderNotifications(this.notifications);
  },

  _renderNotifications() {
    const list  = document.getElementById('notifList');
    const badge = document.getElementById('notifBadge');
    if (!list) return;

    const unread = this.notifications.filter(n => !n.read).length;
    if (badge) badge.textContent = unread > 0 ? unread : '';

    if (!this.notifications.length) {
      list.innerHTML = '<div style="padding:20px;text-align:center;color:var(--muted);font-size:12px">No notifications yet.<br>Alerts will appear here in real time.</div>';
      return;
    }

    list.innerHTML = this.notifications.map(n => `
      <div class="notif-item" onclick="App._readNotif('${n.id}')">
        <div class="notif-dot" style="background:${n.color}"></div>
        <div class="notif-content">
          <div class="notif-text" style="${!n.read?'color:var(--fg-primary);font-weight:500':'color:var(--fg-secondary)'}">${n.text}</div>
          <div class="notif-time">${n.time}</div>
        </div>
      </div>`).join('');
  },

  _readNotif(id) {
    const n = this.notifications.find(x => x.id == id);
    if (n) { n.read = true; this._renderNotifications(); }
  },

  // ── Badges ────────────────────────────────────────────────
  _setBadge(id, n, hide0 = false) {
    document.querySelectorAll(`[id="${id}"]`).forEach(el => {
      if (!n || n <= 0) {
        if (hide0) { el.style.display = 'none'; el.textContent = '0'; }
        else el.textContent = '';
        return;
      }
      el.style.display = '';
      el.textContent = n > 999 ? '999+' : n;
    });
  },

  _updateBadges() {
    // Immediately fetch real counts from the server
    this._refreshBadges();
    // Then refresh every 30 seconds
    if (!this._badgeTimer) {
      this._badgeTimer = setInterval(() => this._refreshBadges(), 30000);
    }
  },

  async _refreshBadges() {
    try {
      // Fetch incidents, alerts, and agents in parallel
      const [incData, alertData, agentData] = await Promise.allSettled([
        SIEM_DATA.apiFetch('/api/incidents?limit=1'),
        SIEM_DATA.apiFetch('/api/alerts?limit=1'),
        SIEM_DATA.apiFetch('/api/agents'),
      ]);

      // Incidents — total open incidents
      if (incData.status === 'fulfilled') {
        const total = incData.value?.total ?? 0;
        this._setBadge('incBadge', total);
      }

      // Triggered Rules (alerts) — unacknowledged count
      if (alertData.status === 'fulfilled') {
        const unack = alertData.value?.unacknowledged ?? alertData.value?.total ?? 0;
        this._setBadge('alertBadge', unack, true);
      }

      // Agents — offline agents get a warning badge
      if (agentData.status === 'fulfilled') {
        const agents  = agentData.value?.agents || agentData.value || [];
        const offline = Array.isArray(agents) ? agents.filter(a => a.status !== 'online').length : 0;
        this._setBadge('agentBadge', offline, true);
      }
    } catch { /* silently ignore — server may be starting */ }
  },

  _updateBadgesFromStats(stats) {
    // Called from WebSocket stats message — update incident badge if stats carry incident count
    if (stats?.incidentTotal !== undefined) {
      this._setBadge('incBadge', stats.incidentTotal);
    }
    if (stats?.unacknowledgedAlerts !== undefined) {
      this._setBadge('alertBadge', stats.unacknowledgedAlerts, true);
    }
  },

  // ── Global search ─────────────────────────────────────────
  _globalSearch(q) {
    this.nav('search');
    document.getElementById('globalSearch').value = '';
    setTimeout(() => {
      const sq = document.getElementById('searchQuery');
      if (sq) { sq.value = q; sq.dispatchEvent(new Event('input')); }
    }, 200);
  },
};

document.addEventListener('DOMContentLoaded', () => App.init());
