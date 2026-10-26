/**
 * FortiSIEM Pro — Data Layer
 * All data comes from the real collector server.
 * No mock data. Empty state until server is configured.
 */
const SIEM_DATA = (() => {
  // ── Persistent config ───────────────────────────────────
  function getConfig() {
    try { return JSON.parse(localStorage.getItem('fortisiem_srv') || '{}'); }
    catch { return {}; }
  }
  function setConfig(cfg) {
    localStorage.setItem('fortisiem_srv', JSON.stringify(cfg));
  }

  // ── Server connection ────────────────────────────────────
  let _serverUrl = '';
  let _apiKey    = 'fortisiem-changeme';
  let _connected = false;

  (function loadFromStorage() {
    const c = getConfig();
    _serverUrl = c.url    || '';
    _apiKey    = c.apiKey || 'fortisiem-changeme';
  })();

  // ── Auth token helpers ───────────────────────────────────
  function _getToken() {
    try {
      const a = JSON.parse(localStorage.getItem('fortisiem_auth') || 'null');
      if (a && a.token && a.exp > Math.floor(Date.now() / 1000) + 10) return a.token;
    } catch {}
    return null;
  }

  // ── API fetch ────────────────────────────────────────────
  async function apiFetch(path, opts = {}) {
    if (!_serverUrl) throw new Error('no_server');
    const token = _getToken();
    const authHeader = token
      ? { 'Authorization': 'Bearer ' + token }
      : { 'X-API-Key': _apiKey };
    const r = await fetch(_serverUrl.replace(/\/+$/, '') + path, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        ...authHeader,
        ...(opts.headers || {}),
      },
    });
    if (r.status === 401) {
      localStorage.removeItem('fortisiem_auth');
      window.location.replace('/login.html');
      throw new Error('Unauthorized');
    }
    if (!r.ok) {
      const text = await r.text().catch(() => '');
      throw new Error(`HTTP ${r.status}: ${text.slice(0, 100)}`);
    }
    return r.json();
  }

  // ── Public API methods ───────────────────────────────────
  async function fetchEvents(params = {}) {
    const q = new URLSearchParams(params).toString();
    return apiFetch(`/api/events${q ? '?' + q : ''}`);
  }

  async function fetchAlerts(params = {}) {
    const q = new URLSearchParams(params).toString();
    return apiFetch(`/api/alerts${q ? '?' + q : ''}`);
  }

  async function fetchStats(params = {}) {
    const q = new URLSearchParams(params).toString();
    return apiFetch(`/api/stats${q ? '?' + q : ''}`);
  }

  async function fetchRules() {
    return apiFetch('/api/rules');
  }

  async function updateRule(id, data) {
    return apiFetch(`/api/rules/${id}`, { method: 'PUT', body: JSON.stringify(data) });
  }

  async function testRule(id, params) {
    return apiFetch(`/api/rules/${id}/test`, { method: 'POST', body: JSON.stringify(params) });
  }

  async function fetchAgents() {
    return apiFetch('/api/agents');
  }

  async function fetchConfig() {
    return apiFetch('/api/config');
  }

  async function updateConfig(data) {
    return apiFetch('/api/config', { method:'PUT', body: JSON.stringify(data) });
  }

  async function acknowledgeAlert(id) {
    return apiFetch(`/api/alerts/${id}/acknowledge`, { method:'PUT' });
  }

  async function ping() {
    if (!_serverUrl) return false;
    try {
      const r = await fetch(_serverUrl.replace(/\/+$/, '') + '/api/ping', { signal: AbortSignal.timeout(3000) });
      _connected = r.ok;
      return _connected;
    } catch { _connected = false; return false; }
  }

  // ── Backward-compat stubs (views not yet rewritten) ─────
  function generateRecentEvents(n = 0) { return []; }
  function generateTimeSeriesData(hours = 24) {
    return Array.from({ length: hours }, (_, i) => ({ hour: i, count: 0, ts: new Date(Date.now() - (hours - i) * 3600000).toISOString() }));
  }

  // ── Utility functions (used by views) ────────────────────
  function ts(minsAgo = 0) {
    return new Date(Date.now() - minsAgo * 60000).toISOString().replace('T', ' ').slice(0, 19);
  }

  function rand(a, b) {
    return Math.floor(Math.random() * (b - a + 1)) + a;
  }

  function pick(arr) {
    return arr[Math.floor(Math.random() * arr.length)];
  }

  function fmtNum(n) {
    if (n >= 1e6) return (n / 1e6).toFixed(1) + 'M';
    if (n >= 1e3) return (n / 1e3).toFixed(1) + 'K';
    return String(n);
  }

  function getEPS() {
    // Real EPS comes from WebSocket stats messages; this is the fallback
    return window._siem_eps || 0;
  }

  // ── Empty arrays for views that show real data ────────────
  // Views that need real data call fetchEvents() / fetchAlerts() directly.
  // These empty arrays are for views not yet wired to real data.
  const incidents     = [];
  const events        = [];
  const assets        = [];
  const rules         = [];
  const reportTemplates = [];
  const iocs          = [];
  const uebaAnomalies = [];
  const vulnerabilities = [];
  const collectors    = [];
  const compliance    = {};

  // ── Config accessors ─────────────────────────────────────
  function configure(url, apiKey) {
    _serverUrl = (url || '').replace(/\/+$/, '');
    _apiKey    = apiKey || 'fortisiem-changeme';
    setConfig({ url: _serverUrl, apiKey: _apiKey });
  }

  // ── Shared host filter (persists across tab switches) ────────────
  const hostFilter = { host: '' };
  let _knownHosts  = [];
  async function loadHosts() {
    try {
      const r = await apiFetch('/api/hosts');
      _knownHosts = r.hosts || [];
    } catch { _knownHosts = []; }
  }

  return {
    // Config
    configure,
    get serverUrl()  { return _serverUrl; },
    get apiKey()     { return _apiKey; },
    get connected()  { return _connected; },
    set connected(v) { _connected = v; },

    // Shared host filter
    hostFilter,
    get knownHosts()  { return _knownHosts; },
    loadHosts,

    // API (apiFetch exposed for ad-hoc calls)
    apiFetch,
    fetchEvents,
    fetchAlerts,
    fetchStats,
    fetchRules,
    updateRule,
    testRule,
    fetchAgents,
    fetchConfig,
    updateConfig,
    acknowledgeAlert,
    ping,

    // Utilities
    ts, rand, pick, fmtNum, getEPS,
    generateRecentEvents, generateTimeSeriesData,

    // Empty state (non-real-data views)
    incidents, events, assets, rules, reportTemplates,
    iocs, uebaAnomalies, vulnerabilities, collectors, compliance,
  };
})();
