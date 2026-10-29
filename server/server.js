#!/usr/bin/env node
'use strict';
/**
 * FortiSIEM Pro — Collector Server v2
 * =====================================
 * Protocol : Syslog TCP + UDP (RFC 5424 / RFC 3164)  port 5514
 *            HTTP REST API                            port 8765
 *            WebSocket (live push)                   port 8765/ws
 *
 * Storage  : JSONL files, one per day  →  data/events-YYYY-MM-DD.jsonl
 *                                       data/alerts-YYYY-MM-DD.jsonl
 * Retention: configurable, default 7 days
 */

const http   = require('http');
const https  = require('https');
const dgram  = require('dgram');
const net    = require('net');
const fs     = require('fs');
const path   = require('path');
const os     = require('os');
const { spawn } = require('child_process');
const { WebSocketServer } = require('ws');

// ── Static file server helper ───────────────────────────────────────────────
const DASH_ROOT = path.resolve(__dirname, '..');
const MIME = {
  '.html': 'text/html', '.js': 'application/javascript',
  '.css': 'text/css',   '.json': 'application/json',
  '.png': 'image/png',  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon', '.woff2': 'font/woff2',
};
function serveStatic(req, res, urlPath) {
  // Sanitize: no path traversal
  const rel  = urlPath === '/' ? '/index.html' : urlPath.split('?')[0];
  const safe = path.normalize(rel).replace(/^(\.\.[/\\])+/, '');
  const file = path.join(DASH_ROOT, safe);
  if (!file.startsWith(DASH_ROOT)) { res.writeHead(403); res.end(); return; }
  fs.readFile(file, (err, data) => {
    if (err) { res.writeHead(404); res.end('Not found'); return; }
    const ext  = path.extname(file).toLowerCase();
    const mime = MIME[ext] || 'application/octet-stream';
    res.writeHead(200, { 'Content-Type': mime, 'Access-Control-Allow-Origin': '*' });
    res.end(data);
  });
}

// ── Config ─────────────────────────────────────────────────────────────────
const CFG_FILE = path.join(__dirname, 'server.config.json');
let CONFIG = {
  port:               8765,
  syslog_port:        5514,
  api_key:            'fortisiem-changeme',
  retention_days:     7,
  max_memory_events:  10000,
  cors_origin:        '*',
  discord_webhook:    '',       // paste your Discord webhook URL here or via PUT /api/config
  discord_min_sev:    'high',   // 'high' = high+critical, 'critical' = critical only
};
try { Object.assign(CONFIG, JSON.parse(fs.readFileSync(CFG_FILE, 'utf8'))); } catch {}

const DATA_DIR = path.join(__dirname, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });

// ── JWT auth (pure Node.js crypto — no external packages) ───────────────────
const crypto = require('crypto');
const JWT_SECRET = CONFIG.jwt_secret || (CONFIG.api_key + '-jwt-fortisiem-2026');
const JWT_EXPIRY  = 3600; // 1 hour

function b64url(str) {
  return Buffer.from(str).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
}
function jwtSign(payload) {
  const hdr = b64url(JSON.stringify({ alg:'HS256', typ:'JWT' }));
  const pay = b64url(JSON.stringify(payload));
  const sig = crypto.createHmac('sha256', JWT_SECRET)
    .update(`${hdr}.${pay}`).digest('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
  return `${hdr}.${pay}.${sig}`;
}
function jwtVerify(token) {
  try {
    const [hdr, pay, sig] = token.split('.');
    if (!hdr || !pay || !sig) return null;
    const expected = crypto.createHmac('sha256', JWT_SECRET)
      .update(`${hdr}.${pay}`).digest('base64')
      .replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    if (sig !== expected) return null;
    const payload = JSON.parse(Buffer.from(pay, 'base64').toString('utf8'));
    if (payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}

// ── Users store ──────────────────────────────────────────────────────────────
const USERS_FILE = path.join(DATA_DIR, 'users.json');
function hashPw(pw) {
  return crypto.createHmac('sha256', 'fortisiem-pw-salt-2026').update(pw).digest('hex');
}
function loadUsers() {
  try { return JSON.parse(fs.readFileSync(USERS_FILE, 'utf8')); } catch { return []; }
}
function saveUsers(users) {
  fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
}
// Bootstrap default admin if users.json is missing
(function initUsers() {
  let users = loadUsers();
  if (!users.length) {
    users = [{
      id: 'u-admin',
      username: 'admin',
      password: hashPw('admin'),
      role: 'Super Admin',
      email: 'admin@fortisiem.local',
      status: 'active',
      mfa: false,
      created_at: new Date().toISOString(),
      last_login: null,
    }];
    saveUsers(users);
    console.log('[ INFO ] Created default user: admin / admin  (change the password!)');
  }
})();

// ── Audit log ring buffer ────────────────────────────────────────────────────
const auditRing = [];
const AUDIT_MAX = 10000;
function auditLog(action, user, details, req) {
  const entry = {
    id:      Date.now() + '-' + Math.random().toString(36).slice(2, 6),
    ts:      new Date().toISOString(),
    action,
    user:    user || 'system',
    ip:      req?.socket?.remoteAddress?.replace('::ffff:','') || 'internal',
    details: details || '',
    level:   ['login_fail','unauthorized','error','user_delete'].includes(action) ? 'error'
           : ['login','logout','config_change','user_add','user_edit','pw_change'].includes(action) ? 'warn'
           : 'info',
  };
  auditRing.unshift(entry);
  if (auditRing.length > AUDIT_MAX) auditRing.length = AUDIT_MAX;
  return entry;
}
auditLog('server_start', 'system', `FortiSIEM server started on port ${CONFIG.port}`, null);

// ── Correlation rule definitions (tunable) ───────────────────────────────────
const RULES_FILE = path.join(DATA_DIR, 'rules.json');

// ── FortiSIEM Correlation Rule Definitions ───────────────────────────────────
// Rule ID format: PH_RULE_<CATEGORY>_<NUMBER>
// Categories: SEC (Security), NET (Network), SYS (System), COMP (Compliance),
//             DOCKER (Container), UEBA (User Behavior)
const RULE_DEFAULTS = {
  brute_force: {
    id:          'PH_RULE_SEC_1001',
    internal_id: 'brute_force',
    name:        'Multiple Failed Logins From Same Source',
    enabled:     true,
    threshold:   5,
    window_ms:   60000,
    severity:    'critical',
    exclude_ips: [], exclude_users: [], exclude_hosts: [],
    description: 'Fires when the same source IP generates N failed authentication events within the time window. Indicates brute-force or credential stuffing attack.',
    mitre:       'T1110',
    mitre_tactic:'Credential Access',
    category:    'Security/Authentication',
    phCat:       'Security',
    phSub:       'Authentication',
  },
  priv_esc: {
    id:          'PH_RULE_SEC_1002',
    internal_id: 'priv_esc',
    name:        'Privilege Escalation Via Sudo',
    enabled:     true,
    severity:    'high',
    exclude_users: [], exclude_hosts: [],
    description: 'Fires when a non-root user executes a command as root via sudo. May indicate insider threat or compromised account.',
    mitre:       'T1548.003',
    mitre_tactic:'Privilege Escalation',
    category:    'Security/Identity',
    phCat:       'Security',
    phSub:       'Identity',
  },
  new_account: {
    id:          'PH_RULE_SEC_1003',
    internal_id: 'new_account',
    name:        'New User Account Created',
    enabled:     true,
    severity:    'medium',
    exclude_users: [], exclude_hosts: [],
    description: 'Fires when a new local user account is created. Unauthorized account creation may indicate persistence mechanism.',
    mitre:       'T1136.001',
    mitre_tactic:'Persistence',
    category:    'Security/Identity',
    phCat:       'Security',
    phSub:       'Identity',
  },
  sys_critical: {
    id:          'PH_RULE_SYS_1004',
    internal_id: 'sys_critical',
    name:        'Critical Severity System Event Detected',
    enabled:     true,
    severity:    'critical',
    exclude_hosts: [], exclude_processes: [],
    description: 'Fires on any ingested event classified as severity=critical (OOM kills, kernel panics, segfaults).',
    mitre:       'T1499',
    mitre_tactic:'Impact',
    category:    'System/Resource',
    phCat:       'System',
    phSub:       'Resource',
  },
  after_hours: {
    id:          'PH_RULE_UEBA_1005',
    internal_id: 'after_hours',
    name:        'After-Hours Successful Authentication',
    enabled:     true,
    severity:    'medium',
    hour_start:  22,
    hour_end:    6,
    exclude_users: [], exclude_hosts: [],
    description: 'Fires when a successful login occurs outside defined business hours. Potential indicator of compromised credentials or insider threat.',
    mitre:       'T1078',
    mitre_tactic:'Defense Evasion',
    category:    'Security/Authentication',
    phCat:       'Security',
    phSub:       'Authentication',
  },
  high_flood: {
    id:          'PH_RULE_SEC_1006',
    internal_id: 'high_flood',
    name:        'High-Severity Event Flood From Single Process',
    enabled:     true,
    threshold:   10,
    window_ms:   300000,
    severity:    'high',
    exclude_hosts: [], exclude_processes: [],
    description: 'Fires when a single process generates N+ high/critical events within the time window. May indicate attack tool or misconfigured service.',
    mitre:       'T1499',
    mitre_tactic:'Impact',
    category:    'Security/Impact',
    phCat:       'Security',
    phSub:       'Impact',
  },
  docker_crashloop: {
    id:          'PH_RULE_DOCKER_2001',
    internal_id: 'docker_crashloop',
    name:        'Container Crash Loop Detected',
    enabled:     true,
    severity:    'critical',
    exclude_hosts: [],
    description: 'Fires when a container restarts 5+ times within 5 minutes. Indicates application crash loop, resource starvation, or misconfiguration.',
    mitre:       'T1610',
    mitre_tactic:'Execution',
    category:    'System/Container',
    phCat:       'System',
    phSub:       'Container',
  },
  apparmor_burst: {
    id:          'PH_RULE_SEC_2002',
    internal_id: 'apparmor_burst',
    name:        'AppArmor Policy Violation Burst',
    enabled:     true,
    severity:    'high',
    exclude_hosts: [],
    description: 'Fires when 10+ AppArmor DENIED events occur within 60 seconds on the same host. May indicate container escape attempt or security policy bypass.',
    mitre:       'T1611',
    mitre_tactic:'Privilege Escalation',
    category:    'Security/Policy',
    phCat:       'Security',
    phSub:       'Policy',
  },
  oom_kill: {
    id:          'PH_RULE_SYS_3001',
    internal_id: 'oom_kill',
    name:        'Out-Of-Memory Process Kill',
    enabled:     true,
    severity:    'critical',
    exclude_hosts: [],
    description: 'Fires when the Linux OOM killer terminates a process due to memory exhaustion. Indicates resource starvation or memory leak.',
    mitre:       'T1499.004',
    mitre_tactic:'Impact',
    category:    'System/Resource',
    phCat:       'System',
    phSub:       'Resource',
  },
  segfault: {
    id:          'PH_RULE_SYS_3002',
    internal_id: 'segfault',
    name:        'Process Segmentation Fault',
    enabled:     true,
    severity:    'high',
    exclude_hosts: [],
    description: 'Fires when a process crashes with SIGSEGV (segmentation fault). May indicate exploit attempt, memory corruption, or software bug.',
    mitre:       'T1203',
    mitre_tactic:'Execution',
    category:    'System/Application',
    phCat:       'System',
    phSub:       'Application',
  },
  fw_port_scan: {
    id:          'PH_RULE_NET_4001',
    internal_id: 'fw_port_scan',
    name:        'Firewall Port Scan Detected',
    enabled:     true,
    threshold:   10,
    window_ms:   60000,
    severity:    'high',
    exclude_ips: [], exclude_hosts: [],
    description: 'Fires when the same source IP probes 10+ unique destination ports within 60 seconds (all blocked by firewall). Indicates reconnaissance/port scan.',
    mitre:       'T1046',
    mitre_tactic:'Discovery',
    category:    'Network/Firewall',
    phCat:       'Network',
    phSub:       'Firewall',
  },
  fw_block_flood: {
    id:          'PH_RULE_NET_4002',
    internal_id: 'fw_block_flood',
    name:        'Firewall Block Flood (DoS Indicator)',
    enabled:     true,
    threshold:   30,
    window_ms:   60000,
    severity:    'high',
    exclude_ips: [], exclude_hosts: [],
    description: 'Fires when the same source IP is blocked 30+ times in 60 seconds. Indicates denial-of-service attempt or aggressive scanning.',
    mitre:       'T1498',
    mitre_tactic:'Impact',
    category:    'Network/Firewall',
    phCat:       'Network',
    phSub:       'Firewall',
  },
  fw_ips_threat: {
    id:          'PH_RULE_NET_4003',
    internal_id: 'fw_ips_threat',
    name:        'Firewall IPS/UTM Threat Detected',
    enabled:     true,
    severity:    'high',
    exclude_ips: [], exclude_hosts: [],
    description: 'Fires when the firewall IPS or UTM engine detects a known exploit, intrusion attempt, or malware. Includes antivirus and IPS signature matches.',
    mitre:       'T1190',
    mitre_tactic:'Initial Access',
    category:    'Network/Firewall',
    phCat:       'Network',
    phSub:       'Firewall',
  },
};

let RULES = JSON.parse(JSON.stringify(RULE_DEFAULTS));
try {
  const saved = JSON.parse(fs.readFileSync(RULES_FILE, 'utf8'));
  for (const [id, sr] of Object.entries(saved)) {
    if (RULES[id]) {
      // Merge saved tunable fields onto existing rule
      Object.assign(RULES[id], sr);
    } else if (sr.id && sr.name) {
      // Accept new rules defined only in rules.json
      RULES[id] = { internal_id: id, ...sr };
    }
  }
} catch {}

function saveRules() {
  try { fs.writeFileSync(RULES_FILE, JSON.stringify(RULES, null, 2)); } catch {}
}

// ── SSH Log Collectors ────────────────────────────────────────────────────────
const SSH_CFG_FILE = path.join(DATA_DIR, 'ssh_collectors.json');
let sshCollectors = [];        // persisted config array
const sshProcs    = new Map(); // id → { proc, reconnTimer, linesIn, connectedAt }

function loadSSHCollectors() {
  try { sshCollectors = JSON.parse(fs.readFileSync(SSH_CFG_FILE, 'utf8')); } catch { sshCollectors = []; }
}

function saveSSHCollectors() {
  try { fs.writeFileSync(SSH_CFG_FILE, JSON.stringify(sshCollectors, null, 2)); } catch {}
}

// Parse a journalctl short-iso or plain syslog line into a FortiSIEM event
function parseSSHLine(raw, cfg) {
  const host = cfg.hostname || cfg.host;

  // ── Docker event line: "[DOCKER_EVENT] <unix_ts> <type> <action> <name> image=<img>"
  let m = raw.match(/^\[DOCKER_EVENT\]\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+image=(\S*)$/);
  if (m) {
    const [, unixTs, dtype, action, cname, image] = m;
    const ts  = new Date(parseInt(unixTs) * 1000).toISOString();
    const isDie    = /die|kill|oom/.test(action);
    const isStart  = action === 'start';
    const isRestart= action === 'restart';
    const evType   = isDie ? 'Container Crash' : isStart ? 'Container Started' : isRestart ? 'Container Restarted' : 'Docker Event';
    const sev      = isDie ? 'high' : isStart ? 'low' : 'info';
    const ev = buildSSHEvent(ts, host, 'docker', null, `[${dtype}/${action}] container=${cname} image=${image}`, raw, cfg);
    ev.event_type  = evType;
    ev.severity    = sev;
    ev.container   = cname;
    ev.docker_image= image;
    ev.tags        = ['docker', 'lifecycle'];
    return ev;
  }

  // ── Docker container log line: "[DOCKER:<container>] <iso_ts> <message>"
  m = raw.match(/^\[DOCKER:([^\]]+)\]\s+(\d{4}-\d{2}-\d{2}T[\d:.Z+-]+)\s+([\s\S]*)$/);
  if (m) {
    const [, cname, ts, msg] = m;
    const ev = buildSSHEvent(ts, host, cname, null, msg, raw, cfg);
    ev.container = cname;
    ev.log_type  = 'docker';
    ev.tags      = ['docker', 'container-log'];
    return ev;
  }

  // ── journalctl short-iso: "2026-10-21T14:41:22+05:30 hostname process[pid]: message"
  m = raw.match(/^(\d{4}-\d{2}-\d{2}T[\d:.+-]+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+([\s\S]*)$/);
  if (m) {
    const [, ts, h, proc, pid, msg] = m;
    return buildSSHEvent(ts, h || host, proc, pid || null, msg, raw, cfg);
  }

  // ── Traditional syslog: "Oct 21 14:41:22 hostname process[pid]: message"
  m = raw.match(/^(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+([\s\S]*)$/);
  if (m) {
    const [, ts, h, proc, pid, msg] = m;
    return buildSSHEvent(new Date().getFullYear() + ' ' + ts, h || host, proc, pid || null, msg, raw, cfg);
  }

  return null; // skip unparseable lines
}

// ── FortiSIEM phEventCategory taxonomy ───────────────────────────────────────
// Maps our event_type to FortiSIEM's phEventCategory / phSubCategory fields
function _phCategory(event_type, process) {
  const MAP = {
    // Security / Authentication
    'Failed Login':                { phCat: 'Security',  phSub: 'Authentication' },
    'Authentication Failure':      { phCat: 'Security',  phSub: 'Authentication' },
    'Successful Login':            { phCat: 'Security',  phSub: 'Authentication' },
    'Authentication Success':      { phCat: 'Security',  phSub: 'Authentication' },
    'User Logon':                  { phCat: 'Security',  phSub: 'Authentication' },
    'Session Start':               { phCat: 'Security',  phSub: 'Authentication' },
    'User Logoff':                 { phCat: 'Security',  phSub: 'Authentication' },
    'Session End':                 { phCat: 'Security',  phSub: 'Authentication' },
    // Security / Identity
    'Privilege Escalation':        { phCat: 'Security',  phSub: 'Identity' },
    'Privilege Use (sudo)':        { phCat: 'Security',  phSub: 'Identity' },
    'User Account Created':        { phCat: 'Security',  phSub: 'Identity' },
    'User Account Deleted':        { phCat: 'Security',  phSub: 'Identity' },
    // Security / Policy
    'Security Policy Violation':   { phCat: 'Security',  phSub: 'Policy' },
    'AppArmor Denial':             { phCat: 'Security',  phSub: 'Policy' },
    'IP Banned':                   { phCat: 'Security',  phSub: 'Policy' },
    'IP Unbanned':                 { phCat: 'Security',  phSub: 'Policy' },
    // Network / Access
    'SSH Connection':              { phCat: 'Network',   phSub: 'Access' },
    'SSH Event':                   { phCat: 'Network',   phSub: 'Access' },
    'Network Traffic':             { phCat: 'Network',   phSub: 'Traffic' },
    'Network Event':               { phCat: 'Network',   phSub: 'Traffic' },
    // System / Audit
    'OS Audit Event':              { phCat: 'System',    phSub: 'Audit' },
    'Audit Event':                 { phCat: 'System',    phSub: 'Audit' },
    'Kernel Event':                { phCat: 'System',    phSub: 'Audit' },
    // System / Resource
    'Process Terminated-OOM':      { phCat: 'System',    phSub: 'Resource' },
    'OOM Kill':                    { phCat: 'System',    phSub: 'Resource' },
    'Segfault':                    { phCat: 'System',    phSub: 'Resource' },
    // System / Container
    'Container Restart':           { phCat: 'System',    phSub: 'Container' },
    'Docker Container Restart':    { phCat: 'System',    phSub: 'Container' },
    'Container Crash':             { phCat: 'System',    phSub: 'Container' },
    'Docker Container Crash':      { phCat: 'System',    phSub: 'Container' },
    'Docker Container Start':      { phCat: 'System',    phSub: 'Container' },
    'Docker Container Stop':       { phCat: 'System',    phSub: 'Container' },
    'Docker Container Crash Loop': { phCat: 'System',    phSub: 'Container' },
    'Docker Error':                { phCat: 'System',    phSub: 'Container' },
    'Docker Event':                { phCat: 'System',    phSub: 'Container' },
    'Docker Image Pull':           { phCat: 'System',    phSub: 'Container' },
    // System / General
    'System Error':                { phCat: 'System',    phSub: 'Application' },
    'System Log':                  { phCat: 'System',    phSub: 'Application' },
    'System Event':                { phCat: 'System',    phSub: 'Application' },
    'System Warning':              { phCat: 'System',    phSub: 'Application' },
    // Firewall
    'Firewall Block':              { phCat: 'Network',    phSub: 'Firewall' },
    'Firewall Allow':              { phCat: 'Network',    phSub: 'Firewall' },
    'Firewall Audit':              { phCat: 'Network',    phSub: 'Firewall' },
    'Firewall Event':              { phCat: 'Network',    phSub: 'Firewall' },
    // Scheduled Tasks
    'Cron Job Executed':           { phCat: 'System',     phSub: 'Scheduler' },
    'Cron Session Start':          { phCat: 'System',     phSub: 'Scheduler' },
    'Cron Event':                  { phCat: 'System',     phSub: 'Scheduler' },
    // Compliance / Audit
    'Compliance Event':            { phCat: 'Compliance', phSub: 'Audit' },
  };
  return MAP[event_type] || { phCat: 'System', phSub: 'General' };
}

function buildSSHEvent(ts, host, process, pid, message, raw, cfg) {
  const msg = (message || '').trim();

  // Classify severity from keywords
  let severity = 'info';
  const lmsg = msg.toLowerCase();
  const proc  = (process || '').toLowerCase();

  if (/error|fail|critical|fatal|emerg|alert|crit/.test(lmsg))   severity = 'high';
  if (/warning|warn/.test(lmsg))                                   severity = 'medium';
  if (/denied|blocked|refused|unauthorized|intrusion/.test(lmsg)) severity = 'high';
  if (/accepted publickey|password.*accepted|session opened/.test(lmsg)) severity = 'low';
  // Package installs at runtime are a persistence indicator — medium by default
  if (/status installed/i.test(msg) || /apt.*install|dpkg.*install/i.test(msg)) severity = 'medium';
  if (proc === 'kernel' && /error|oops|panic/.test(lmsg))         severity = 'critical';
  if (proc === 'kernel' && /apparmor.*denied/i.test(lmsg))        severity = 'high';
  if (proc === 'fail2ban' && /ban/i.test(lmsg))                   severity = 'high';
  if (/ufw block/i.test(lmsg))                                    severity = 'medium';
  if (/ufw block/i.test(lmsg) && /dpt=(?:22|23|3389|5900|4444|1433|3306)\b/i.test(msg)) severity = 'high';
  // Docker crash/restart is high severity
  if ((proc === 'dockerd' || proc === 'containerd') && /restart|shim disconnect|cleaning up dead/i.test(lmsg)) severity = 'high';
  if ((proc === 'dockerd' || proc === 'containerd') && /error|fail|panic/i.test(lmsg)) severity = 'high';
  // OOM killer is critical
  if (proc === 'kernel' && /oom.kill|out of memory/i.test(lmsg))  severity = 'critical';
  // Segfault
  if (/segfault|sigsegv/i.test(lmsg))                             severity = 'critical';

  // Classify event type
  let event_type = 'System Log';
  // Auth
  if (/accepted publickey|accepted password/i.test(msg))          event_type = 'Authentication Success';
  else if (/failed password|authentication failure/i.test(msg))   event_type = 'Authentication Failure';
  else if (/session opened/i.test(msg))                           event_type = 'Session Start';
  else if (/session closed/i.test(msg))                           event_type = 'Session End';
  else if (/sudo/i.test(proc) || /sudo:/i.test(msg))             event_type = 'Privilege Use (sudo)';
  else if (/useradd|adduser|usermod/i.test(msg))                  event_type = 'User Account Created';
  else if (/userdel|deluser/i.test(msg))                          event_type = 'User Account Deleted';
  // Fail2ban
  else if (/ban\b/i.test(msg) && proc === 'fail2ban')             event_type = 'IP Banned';
  else if (/unban/i.test(msg) && proc === 'fail2ban')             event_type = 'IP Unbanned';
  // Docker — must come before generic kernel/ssh checks
  else if (proc === 'dockerd' || proc === 'containerd') {
    if (/restart/i.test(msg))                                     event_type = 'Docker Container Restart';
    else if (/shim disconnect|cleaning up dead|task-delete/i.test(msg)) event_type = 'Docker Container Crash';
    else if (/start|creat/i.test(msg))                            event_type = 'Docker Container Start';
    else if (/stop|kill|remov/i.test(msg))                        event_type = 'Docker Container Stop';
    else if (/pull|push|load/i.test(msg))                         event_type = 'Docker Image Pull';
    else if (/error|fail/i.test(lmsg))                            event_type = 'Docker Error';
    else                                                           event_type = 'Docker Event';
  }
  // Systemd docker-scope / docker-netns mounts (from systemd about docker)
  else if (proc === 'systemd' && /docker/i.test(msg))             event_type = 'Docker Event';
  // dpkg — package install / remove (persistence vector)
  else if (/^dpkg$/.test(proc) || /dpkg\[/i.test(msg) || /status installed|status half-conf|trigproc|install |remove /i.test(msg)) {
    if (/status installed/i.test(msg))                            event_type = 'Package Installed';
    else if (/remove|purge/i.test(msg))                           event_type = 'Package Removed';
    else                                                           event_type = 'Package Event';
  }
  // apt / apt-get
  else if (/^apt[\s\[]|^apt-get/i.test(proc) || /apt.*install|apt.*upgrade/i.test(msg))
                                                                   event_type = 'Package Installed';
  // Kernel
  else if (proc === 'kernel') {
    if (/apparmor.*denied/i.test(msg)) {
      event_type = 'AppArmor Denial';
    }
    else if (/oom.kill|out of memory/i.test(lmsg))                event_type = 'OOM Kill';
    else if (/segfault/i.test(lmsg))                              event_type = 'Segfault';
    else if (/audit/i.test(msg))                                  event_type = 'Audit Event';
    else                                                           event_type = 'Kernel Event';
  }
  // UFW firewall events
  else if (/\[UFW /i.test(msg) || proc === 'kernel' && /UFW/i.test(msg)) {
    if (/UFW BLOCK/i.test(msg))                                    event_type = 'Firewall Block';
    else if (/UFW ALLOW/i.test(msg))                               event_type = 'Firewall Allow';
    else if (/UFW AUDIT/i.test(msg))                               event_type = 'Firewall Audit';
    else                                                           event_type = 'Firewall Event';
  }
  // Cron job execution
  else if (/^cron$/i.test(proc) || /\bcron\b/i.test(proc)) {
    if (/CMD/i.test(msg))                                          event_type = 'Cron Job Executed';
    else if (/session opened/i.test(msg))                          event_type = 'Cron Session Start';
    else                                                           event_type = 'Cron Event';
  }
  else if (/sshd|sshd-session/i.test(proc))                       event_type = 'SSH Event';
  else if (proc === 'tailscaled')                                  event_type = 'Network Event';
  else if (/error|fail/i.test(lmsg))                              event_type = 'System Error';

  // Extract source IP
  let source_ip = '';
  const ipM = msg.match(/from\s+([\d.]+)/i) || msg.match(/\b(\d{1,3}(?:\.\d{1,3}){3})\b/);
  if (ipM) source_ip = ipM[1];

  // Extract user
  let user = '';
  const userM = msg.match(/for\s+(\S+)\s+from/i) || msg.match(/user\s+(\S+)/i);
  if (userM) user = userM[1];

  // FortiSIEM phEventCategory / phSubCategory mapping
  const { phCat, phSub } = _phCategory(event_type, proc);

    // Enrich AppArmor denials with structured fields extracted from kernel audit format
  let finalMessage = msg;
  if (event_type === 'AppArmor Denial') {
    const aaOp      = (msg.match(/operation="([^"]+)"/i)  || [])[1] || '';
    const aaProfile = (msg.match(/profile="([^"]+)"/i)    || [])[1] || '';
    const aaFile    = (msg.match(/\bname="([^"]+)"/i)     || [])[1] || '';
    const aaComm    = (msg.match(/\bcomm="([^"]+)"/i)     || [])[1] || '';
    if (aaFile || aaProfile) {
      finalMessage = `AppArmor DENIED — profile:"${aaProfile}" op:"${aaOp}" file:"${aaFile}" proc:"${aaComm}"`;
    }
  }

  // Enrich UFW firewall events with structured fields
  if (event_type === 'Firewall Block' || event_type === 'Firewall Allow') {
    const ufwSrc  = (msg.match(/SRC=([\d.]+)/i)  || [])[1] || '';
    const ufwDst  = (msg.match(/DST=([\d.]+)/i)  || [])[1] || '';
    const ufwSpt  = (msg.match(/SPT=(\d+)/i)     || [])[1] || '';
    const ufwDpt  = (msg.match(/DPT=(\d+)/i)     || [])[1] || '';
    const ufwProto= (msg.match(/PROTO=(\S+)/i)   || [])[1] || '';
    const ufwIn   = (msg.match(/IN=(\S+)/i)      || [])[1] || '';
    if (ufwSrc || ufwDst) {
      if (ufwSrc) source_ip = ufwSrc;
      finalMessage = `UFW ${event_type === 'Firewall Block' ? 'BLOCK' : 'ALLOW'} ${ufwProto} ${ufwSrc}:${ufwSpt} → ${ufwDst}:${ufwDpt} in:${ufwIn}`;
    }
  }

  return {
    id:            makeEvtId(),
    timestamp:     new Date(ts).toISOString(),
    created_at:    Date.now(),
    host,
    process:       process || 'unknown',
    pid:           pid || null,
    severity,
    event_type,
    phEventCategory: phCat,
    phSubCategory:   phSub,
    message:       finalMessage,
    source_ip,
    user,
    log_source:    `ssh:${cfg.user}@${cfg.host}`,
    collector_id:  cfg.id,
    raw_log:       raw,
    tags:          [],
  };
}

function startSSHCollector(cfg) {
  if (sshProcs.has(cfg.id)) return;

  cfg.status = 'connecting';
  cfg.error  = null;

  // Build remote command — read-only, no changes to remote server
  // 1. journalctl (preferred) OR tail of log files
  // 2. If docker enabled: also stream all container logs + docker events
  const syslogCmd = [
    'journalctl -f -o short-iso --no-pager 2>/dev/null',
    `tail -F ${(cfg.log_files || ['/var/log/syslog','/var/log/auth.log','/var/log/kern.log','/var/log/fail2ban.log','/var/log/dpkg.log','/var/log/ufw.log','/var/log/cron.log']).join(' ')} 2>/dev/null`,
  ].join(' || ');

  const dockerCmd = cfg.docker_enabled !== false ? `
( docker events --format '[DOCKER_EVENT] {{.Time}} {{.Type}} {{.Action}} {{.Actor.Attributes.name}} image={{.Actor.Attributes.image}}' 2>/dev/null &
  docker ps --format '{{.Names}}' 2>/dev/null | while read c; do
    docker logs -f --since 1m --timestamps "$c" 2>&1 | sed "s|^|[DOCKER:$c] |" &
  done
  wait ) &` : '';

  // Base64-encode the full script to avoid all shell quoting issues on the remote side
  // (single quotes inside dockerCmd would break bash -c '...' wrappers)
  const fullScript = dockerCmd ? `${dockerCmd}\n${syslogCmd}` : syslogCmd;
  const remoteCmd = `echo ${Buffer.from(fullScript).toString('base64')} | base64 -d | bash`;

  // Resolve identity key: use collector's configured key_path, or
  // fall back to the default user key so the spawn works without an SSH agent.
  const defaultKey = path.join(require('os').homedir(), '.ssh', 'id_ed25519');
  const identityFile = cfg.key_path || (require('fs').existsSync(defaultKey) ? defaultKey : null);

  const sshArgs = [
    '-o', 'StrictHostKeyChecking=no',
    '-o', 'BatchMode=yes',
    '-o', 'ConnectTimeout=10',
    '-o', 'TCPKeepAlive=yes',
    '-o', 'ServerAliveInterval=20',
    '-o', 'ServerAliveCountMax=3',
    '-o', 'ExitOnForwardFailure=yes',
  ];
  if (identityFile) sshArgs.push('-i', identityFile);
  sshArgs.push(`${cfg.user}@${cfg.host}`, remoteCmd);

  const proc = spawn('ssh', sshArgs, {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, SSH_AUTH_SOCK: process.env.SSH_AUTH_SOCK || '' },
  });

  let buf = '';
  let linesIn = 0;

  proc.stdout.on('data', chunk => {
    if (cfg.status !== 'connected') {
      cfg.status = 'connected';
      cfg.connected_at = new Date().toISOString();
      log.ok(`[SSH:${cfg.id}] connected to ${cfg.user}@${cfg.host}`);
    }
    buf += chunk.toString('utf8');
    const lines = buf.split('\n');
    buf = lines.pop();
    for (const line of lines) {
      if (!line.trim()) continue;
      const ev = parseSSHLine(line.trim(), cfg);
      if (ev) { ingestEvent(ev); linesIn++; }
    }
    cfg.lines_in   = (cfg.lines_in || 0) + linesIn;
    cfg.last_event = new Date().toISOString();
    linesIn = 0;
  });

  proc.stderr.on('data', d => {
    const msg = d.toString().trim();
    if (msg) { cfg.error = msg.slice(0, 200); log.warn(`[SSH:${cfg.id}]`, msg.slice(0, 100)); }
  });

  proc.on('close', code => {
    cfg.status = 'disconnected';
    sshProcs.delete(cfg.id);
    log.warn(`[SSH:${cfg.id}] exited (${code}), retrying in 60s`);
    const t = setTimeout(() => {
      sshProcs.delete(cfg.id); // clear timer entry so startSSHCollector guard passes
      const still = sshCollectors.find(c => c.id === cfg.id);
      if (still && still.enabled !== false) startSSHCollector(still);
    }, 60000);
    sshProcs.set(cfg.id, { proc: null, reconnTimer: t });
  });

  sshProcs.set(cfg.id, { proc, reconnTimer: null });
}

function stopSSHCollector(id) {
  const entry = sshProcs.get(id);
  if (!entry) return;
  clearTimeout(entry.reconnTimer);
  if (entry.proc) { try { entry.proc.kill('SIGTERM'); } catch {} }
  sshProcs.delete(id);
  const cfg = sshCollectors.find(c => c.id === id);
  if (cfg) cfg.status = 'stopped';
}

function makeSSHId() { return 'ssh-' + Date.now().toString(36); }

// ── Logger ──────────────────────────────────────────────────────────────────
const C = { cyan:'\x1b[36m', green:'\x1b[32m', yellow:'\x1b[33m', red:'\x1b[31m', reset:'\x1b[0m' };
const log = {
  info:  (...a) => console.log(`${C.cyan}[INFO]${C.reset}`, new Date().toLocaleTimeString(), ...a),
  ok:    (...a) => console.log(`${C.green}[ OK ]${C.reset}`, new Date().toLocaleTimeString(), ...a),
  warn:  (...a) => console.log(`${C.yellow}[WARN]${C.reset}`, new Date().toLocaleTimeString(), ...a),
  error: (...a) => console.error(`${C.red}[ERR ]${C.reset}`, new Date().toLocaleTimeString(), ...a),
};

// ── In-memory state ─────────────────────────────────────────────────────────
const eventRing    = [];   // ring buffer, last MAX_MEMORY_EVENTS events
const alertRing    = [];   // ring buffer, last 500 alerts
const incidentRing = [];   // ring buffer, last 200 incidents
const agents       = new Map();  // agentId → agent object
let   fpSuppressions = [];       // false-positive suppression rules

// Stats counters (reset at midnight)
let statsToday   = newDayStats();
let statsPrev    = newDayStats();  // yesterday snapshot

// EPS tracking: timestamps of events in last 60 seconds
const epsWindow  = [];

// Brute-force window: sourceIp → [{ts}]
const bfWindow   = new Map();
// High-severity flood window: "host:process" → [timestamps]
const highWindow = new Map();

function newDayStats() {
  return {
    total:        0,
    bySeverity:   { critical:0, high:0, medium:0, low:0, info:0 },
    bySource:     {},
    byEventType:  {},
    hourly:       {},   // "YYYY-MM-DDTHH" → count
  };
}

// ── File helpers ─────────────────────────────────────────────────────────────
const pad2 = n => String(n).padStart(2, '0');

function todayStr() {
  const d = new Date();
  return `${d.getFullYear()}-${pad2(d.getMonth()+1)}-${pad2(d.getDate())}`;
}

function eventsFile(date = todayStr())    { return path.join(DATA_DIR, `events-${date}.jsonl`); }
function alertsFile(date = todayStr())    { return path.join(DATA_DIR, `alerts-${date}.jsonl`); }
function incidentsFile(date = todayStr()) { return path.join(DATA_DIR, `incidents-${date}.jsonl`); }

// ── Incident status overrides (survives restarts) ─────────────────────────────
// Stores mutable fields that change after an incident is created.
// JSONL files are append-only so status changes must be persisted separately.
const INC_OVERRIDES_FILE = path.join(DATA_DIR, 'incident_overrides.json');
let incOverrides = {}; // { [incidentId]: { status, notes, assigned_to, false_positive, fp_reason, updated_at } }

function loadIncOverrides() {
  try { incOverrides = JSON.parse(fs.readFileSync(INC_OVERRIDES_FILE, 'utf8')); } catch { incOverrides = {}; }
}
function saveIncOverrides() {
  try { fs.writeFileSync(INC_OVERRIDES_FILE, JSON.stringify(incOverrides, null, 2)); } catch {}
}
function applyIncOverride(inc) {
  const ov = incOverrides[inc.id];
  if (ov) Object.assign(inc, ov);
  return inc;
}
loadIncOverrides();

// ── Ticket Storage ────────────────────────────────────────────────────────────
const ticketsFile = path.join(DATA_DIR, 'tickets.json');
let ticketStore   = [];
let _ticketSeq    = 1;

function loadTickets() {
  try {
    ticketStore = JSON.parse(fs.readFileSync(ticketsFile, 'utf8'));
    const maxN = ticketStore.reduce((m, t) => {
      const n = parseInt((t.id || '').replace('TKT-', '')) || 0;
      return Math.max(m, n);
    }, 0);
    _ticketSeq = maxN + 1;
  } catch { ticketStore = []; _ticketSeq = 1; }
}

function saveTickets() {
  try { fs.writeFileSync(ticketsFile, JSON.stringify(ticketStore, null, 2)); } catch {}
}

function nextTicketId() {
  return `TKT-${String(_ticketSeq++).padStart(4, '0')}`;
}

const fpSuppressionsFile = path.join(DATA_DIR, 'fp_suppressions.json');
function saveFpSuppressions() {
  try { fs.writeFileSync(fpSuppressionsFile, JSON.stringify(fpSuppressions, null, 2)); } catch {}
}
function loadFpSuppressions() {
  try { fpSuppressions = JSON.parse(fs.readFileSync(fpSuppressionsFile, 'utf8')); } catch { fpSuppressions = []; }
}
function isSuppressed(rule_id, host, container) {
  return fpSuppressions.some(s =>
    s.rule_id === rule_id &&
    (!s.host      || s.host === host) &&
    (!s.container || s.container === container)
  );
}

function appendLine(file, obj) {
  try { fs.appendFileSync(file, JSON.stringify(obj) + '\n'); }
  catch (e) { log.error('appendLine:', e.message); }
}

function readDayFile(file) {
  if (!fs.existsSync(file)) return [];
  try {
    return fs.readFileSync(file, 'utf8')
      .split('\n').filter(Boolean)
      .map(l => { try { return JSON.parse(l); } catch { return null; } })
      .filter(Boolean);
  } catch { return []; }
}

function lastNDates(n) {
  const dates = [];
  for (let i = 0; i < n; i++) {
    const d = new Date();
    d.setDate(d.getDate() - i);
    dates.push(`${d.getFullYear()}-${pad2(d.getMonth()+1)}-${pad2(d.getDate())}`);
  }
  return dates;
}

function cleanupOldFiles() {
  const keep = new Set();
  lastNDates(CONFIG.retention_days).forEach(d => { keep.add(`events-${d}.jsonl`); keep.add(`alerts-${d}.jsonl`); });
  try {
    for (const f of fs.readdirSync(DATA_DIR)) {
      if ((f.startsWith('events-') || f.startsWith('alerts-')) && f.endsWith('.jsonl') && !keep.has(f)) {
        fs.unlinkSync(path.join(DATA_DIR, f));
        log.info('Purged old file:', f);
      }
    }
  } catch (e) { log.error('Cleanup error:', e.message); }
}

// ── Save/load agents ─────────────────────────────────────────────────────────
const agentsFile = path.join(DATA_DIR, 'agents.json');
function saveAgents() {
  try { fs.writeFileSync(agentsFile, JSON.stringify([...agents.values()], null, 2)); } catch {}
}
function loadAgents() {
  try {
    const arr = JSON.parse(fs.readFileSync(agentsFile, 'utf8'));
    arr.forEach(a => agents.set(a.id, a));
    log.info(`Loaded ${agents.size} agents from disk`);
  } catch {}
}

// ── Syslog parser ─────────────────────────────────────────────────────────────
const SYSLOG_SEV = { 0:'critical', 1:'critical', 2:'critical', 3:'high', 4:'medium', 5:'medium', 6:'low', 7:'info' };
const SEV_COLOR  = { critical:'#ff3b3b', high:'#ff8c42', medium:'#ffd166', low:'#00d4a0', info:'#8b97a8' };

// RFC 5424: <PRI>1 TIMESTAMP HOST APP PID MSGID SD MSG
const RE5424 = /^<(\d+)>1\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+(?:\S+)\s+(.+)$/;
// RFC 3164: <PRI>TIMESTAMP HOST TAG[PID]: MSG  or  <PRI>TIMESTAMP HOST TAG: MSG
const RE3164 = /^<(\d+)>(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+([^\[:]+)(?:\[(\d+)\])?\s*:\s*(.+)$/;
// Syslog without PRI (plain syslog from some sources)
const REPLAIN= /^(\w{3}\s+\d+\s+\d+:\d+:\d+)\s+(\S+)\s+([^\[:]+)(?:\[(\d+)\])?\s*:\s*(.+)$/;

// Event classification patterns
const PATTERNS = [
  { re: /Failed\s+(password|publickey)\s+for(\s+invalid\s+user)?\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i,
    map: m => ({ event_type:'Authentication Failure', severity:'high', user:m[3], source_ip:m[4], tags:['ssh','T1110'] }) },
  { re: /Accepted\s+(password|publickey)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/i,
    map: m => ({ event_type:'Authentication Success', severity:'low',  user:m[2], source_ip:m[3], tags:['ssh'] }) },
  { re: /Invalid\s+user\s+(\S+)\s+from\s+(\S+)/i,
    map: m => ({ event_type:'Invalid User Login Attempt', severity:'high', user:m[1], source_ip:m[2], tags:['ssh','T1110'] }) },
  { re: /Disconnected\s+from\s+(invalid\s+user\s+)?(\S+)?\s*([\d.]+)/i,
    map: m => ({ event_type:'SSH Disconnect', severity:'info', source_ip:m[3]||'', tags:['ssh'] }) },
  { re: /sudo:\s+(\S+)\s*:.*COMMAND=(.*)/i,
    map: m => ({ event_type:'Privilege Use (sudo)', severity: m[2].includes('root') ? 'high' : 'medium', user:m[1], tags:['sudo','T1078'] }) },
  { re: /new\s+user:\s+name=(\S+)/i,
    map: m => ({ event_type:'User Account Created', severity:'medium', user:m[1], tags:['T1136'] }) },
  { re: /delete\s+user\s+['"']?(\S+)/i,
    map: m => ({ event_type:'User Account Deleted', severity:'medium', user:m[1], tags:['T1136'] }) },
  { re: /session\s+(opened|closed)\s+for\s+user\s+(\S+)/i,
    map: m => ({ event_type: m[1]==='opened' ? 'Session Opened' : 'Session Closed', severity:'info', user:m[2], tags:['pam'] }) },
  { re: /kernel:\s*(.*)/i,
    map: m => ({ event_type:'Kernel Event', severity:'info', tags:['kernel'] }) },
  { re: /segfault|oom\s+killer|out\s+of\s+memory/i,
    map: () => ({ event_type:'System Error', severity:'high', tags:['kernel'] }) },
  { re: /CRON\[/i,
    map: () => ({ event_type:'Cron Job Executed', severity:'info', tags:['cron'] }) },
  { re: /systemd.*[Ss]tarted\s+(.+)/i,
    map: m => ({ event_type:'Service Started', severity:'info', tags:['systemd'] }) },
  { re: /systemd.*[Ss]topped\s+(.+)/i,
    map: m => ({ event_type:'Service Stopped', severity:'low', tags:['systemd'] }) },
  { re: /error|fail(ed)?|critical/i,
    map: () => ({ event_type:'System Error', severity:'high', tags:[] }) },
  { re: /warning/i,
    map: () => ({ event_type:'System Warning', severity:'medium', tags:[] }) },
];

function classifyMessage(msg) {
  for (const p of PATTERNS) {
    const m = msg.match(p.re);
    if (m) return p.map(m);
  }
  return { event_type:'System Event', severity:'info', tags:[] };
}

let _idCounter = 0;
// ── FortiSIEM-style ID generators ─────────────────────────────────────────────
// Counters per type, reset on server restart (sequence continues from last stored)
const _seq = { EVT: 0, ALT: 0, INC: 0, TKT: 0 };

function _dateTag() {
  const d = new Date();
  return `${d.getFullYear()}${String(d.getMonth()+1).padStart(2,'0')}${String(d.getDate()).padStart(2,'0')}`;
}

function makeId(prefix) {
  // Legacy internal use (fp, ssh ids, etc.) — keep short form
  return `${prefix}-${Date.now()}-${(++_idCounter % 9999).toString().padStart(4,'0')}`;
}

function makeEvtId()  { return `EVT-${_dateTag()}-${String(++_seq.EVT).padStart(6,'0')}`; }
function makeAltId()  { return `ALT-${_dateTag()}-${String(++_seq.ALT).padStart(5,'0')}`; }
function makeIncId()  { return `INC-${_dateTag()}-${String(++_seq.INC).padStart(4,'0')}`; }
function makeTktId()  { return `TKT-${String(++_seq.TKT).padStart(4,'0')}`; }

function parseSyslog(raw) {
  let pri = 14, ts = new Date().toISOString(), host = os.hostname(), app = '-', pid = '', msg = raw;

  let m;
  if ((m = raw.match(RE5424))) {
    pri  = parseInt(m[1]);
    ts   = new Date(m[2]).toISOString();   // normalize to UTC ISO
    host = m[3] === '-' ? os.hostname() : m[3];
    app  = m[4] === '-' ? '' : m[4];
    pid  = m[5] === '-' ? '' : m[5];
    msg  = m[6];
  } else if ((m = raw.match(RE3164))) {
    pri  = parseInt(m[1]);
    const year = new Date().getFullYear();
    ts   = new Date(`${m[2]} ${year}`).toISOString();
    host = m[3];
    app  = m[4].trim();
    pid  = m[5] || '';
    msg  = m[6];
  } else if ((m = raw.match(REPLAIN))) {
    const year = new Date().getFullYear();
    ts   = new Date(`${m[1]} ${year}`).toISOString();
    host = m[2];
    app  = m[3].trim();
    pid  = m[4] || '';
    msg  = m[5];
  }

  const severity  = SYSLOG_SEV[pri & 7] || 'info';
  const classified = classifyMessage(msg);

  return {
    id:              makeEvtId(),
    timestamp:       ts,
    severity:        classified.severity || severity,
    event_type:      classified.event_type || 'System Event',
    phEventCategory: _phCategory(classified.event_type || 'System Event', app).phCat,
    phSubCategory:   _phCategory(classified.event_type || 'System Event', app).phSub,
    host:            host,
    process:         app,
    pid:             pid,
    user:            classified.user || '',
    source_ip:       classified.source_ip || '',
    message:         msg.slice(0, 512),
    raw_log:         raw.slice(0, 1024),
    log_source:      'syslog',
    collector_id:    'syslog',
    tags:            classified.tags || [],
    created_at:      Date.now(),
  };
}

// ── Firewall Sources Registry ────────────────────────────────────────────────
const FW_SOURCES_FILE = path.join(DATA_DIR, 'firewall_sources.json');
let fwSources = [];  // [{id, ip, name, type, enabled, added_at}]

function loadFwSources() {
  try { fwSources = JSON.parse(fs.readFileSync(FW_SOURCES_FILE, 'utf8')); } catch { fwSources = []; }
}
function saveFwSources() {
  try { fs.writeFileSync(FW_SOURCES_FILE, JSON.stringify(fwSources, null, 2)); } catch {}
}
loadFwSources();

// Resolve sender IP → registered firewall name (fallback = IP itself)
function fwDeviceName(senderIp) {
  const s = fwSources.find(f => f.enabled !== false && f.ip === senderIp);
  return s ? s.name : senderIp;
}

// ── Firewall Syslog Parsers ───────────────────────────────────────────────────
// kv() extracts key=value OR key="value" from FortiGate/FortiOS log lines
function kv(str) {
  const out = {};
  const re  = /(\w+)=(?:"([^"]*)"|(\S+))/g;
  let m;
  while ((m = re.exec(str)) !== null) out[m[1]] = m[2] !== undefined ? m[2] : m[3];
  return out;
}

const FW_SEV_MAP = { emergency:'critical', alert:'critical', critical:'critical',
                     error:'high', warning:'medium', notice:'low',
                     information:'info', debug:'info', info:'info' };

// ── FortiGate (FortiOS) log parser ───────────────────────────────────────────
// FortiGate sends: date=YYYY-MM-DD time=HH:MM:SS devname="X" type="traffic" ...
function parseFortiGate(raw, senderIp) {
  // Must contain FortiOS-specific keys
  if (!/\btype=(?:")?(?:traffic|utm|event|system)/.test(raw)) return null;

  // Strip RFC3164/5424 prefix if present
  const body = raw.replace(/^<\d+>(?:1\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+\S+\s+)?/, '')
                   .replace(/^<\d+>\w{3}\s+\d+\s+\d+:\d+:\d+\s+\S+\s+/, '');

  const f    = kv(body);
  const type = f.type || 'event';
  const sub  = f.subtype || '';

  // Timestamp
  let ts = new Date().toISOString();
  if (f.date && f.time) {
    try { ts = new Date(`${f.date}T${f.time}`).toISOString(); } catch {}
  } else if (f.eventtime) {
    try { ts = new Date(parseInt(f.eventtime) * 1000).toISOString(); } catch {}
  }

  const devName   = f.devname || fwDeviceName(senderIp);
  const srcIp     = f.srcip   || f.remip  || '';
  const dstIp     = f.dstip   || '';
  const srcPort   = f.srcport || '';
  const dstPort   = f.dstport || '';
  const action    = f.action  || f.status || '';
  const proto     = f.proto   || f.service || '';
  const user      = f.user    || f.unauthuser || '';
  const policy    = f.policyid || '';
  const intf      = f.srcintf  || f.devid || '';

  // Classify event_type
  let event_type = 'Firewall Event';
  let severity   = 'info';
  let mitre      = '';
  let tags       = ['firewall'];

  if (type === 'traffic') {
    const blocked = /deny|block/i.test(action);
    event_type = blocked ? 'Firewall Block' : 'Firewall Allow';
    severity   = blocked ? 'medium' : 'info';
    // Sensitive destination ports
    const sensitivePorts = new Set(['22','23','3389','5900','4444','1433','3306','1521','6379','27017']);
    if (blocked && sensitivePorts.has(String(dstPort))) { severity = 'high'; mitre = 'T1190'; }
    tags = ['firewall', 'traffic', sub];
  } else if (type === 'utm') {
    const sev = (f.severity || f.level || 'info').toLowerCase();
    severity   = FW_SEV_MAP[sev] || 'medium';
    if (sub === 'ips') {
      event_type = 'IPS Threat Detected';
      mitre      = 'T1190';
      tags       = ['firewall', 'ips', 'utm'];
    } else if (sub === 'webfilter') {
      event_type = 'Web Filter Block';
      tags       = ['firewall', 'webfilter'];
    } else if (sub === 'antivirus') {
      event_type = 'Antivirus Alert';
      severity   = 'high';
      mitre      = 'T1566';
      tags       = ['firewall', 'av'];
    } else if (sub === 'app-ctrl') {
      event_type = 'Application Control';
      tags       = ['firewall', 'appcrl'];
    } else {
      event_type = 'UTM Event';
      tags       = ['firewall', 'utm', sub];
    }
  } else if (type === 'event') {
    if (sub === 'vpn') {
      const failed = /auth-failed|tunnel-down/i.test(f.action || f.msg || '');
      event_type = failed ? 'VPN Authentication Failure' : 'VPN Event';
      severity   = failed ? 'high' : 'low';
      tags       = ['firewall', 'vpn'];
    } else if (sub === 'system') {
      event_type = 'Firewall System Event';
      severity   = FW_SEV_MAP[(f.level||'info').toLowerCase()] || 'info';
      tags       = ['firewall', 'system'];
    } else if (sub === 'user') {
      event_type = /logon|login/i.test(f.action||'') ? 'Firewall Admin Login' : 'Firewall User Event';
      severity   = 'medium';
      tags       = ['firewall', 'user'];
    } else {
      event_type = 'Firewall Event';
      tags       = ['firewall', 'event', sub];
    }
  } else if (type === 'system') {
    event_type = 'Firewall System Event';
    severity   = FW_SEV_MAP[(f.level||'info').toLowerCase()] || 'info';
    tags       = ['firewall', 'system'];
  }

  const { phCat, phSub } = _phCategory(event_type, 'firewall');

  // Build human-readable message
  let message = '';
  if (type === 'traffic') {
    message = `${action.toUpperCase()} ${proto} ${srcIp}:${srcPort} → ${dstIp}:${dstPort}`;
    if (f.service)  message += ` [${f.service}]`;
    if (policy)     message += ` policy=${policy}`;
  } else if (type === 'utm') {
    message = `[${(sub||'utm').toUpperCase()}] ${f.attack||f.url||f.filename||f.app||'threat'} | src=${srcIp} dst=${dstIp} action=${action}`;
  } else if (type === 'event') {
    message = f.msg || `${sub} event: ${f.action||''} user=${user} src=${srcIp}`;
  } else {
    message = f.msg || body.slice(0, 300);
  }

  return {
    id:               makeEvtId(),
    timestamp:        ts,
    severity,
    event_type,
    phEventCategory:  phCat,
    phSubCategory:    phSub,
    host:             devName,
    process:          'firewall',
    pid:              '',
    user,
    source_ip:        srcIp,
    dst_ip:           dstIp,
    dst_port:         dstPort,
    src_port:         srcPort,
    protocol:         proto,
    fw_action:        action,
    fw_policy:        policy,
    fw_interface:     intf,
    fw_type:          type,
    fw_subtype:       sub,
    message:          message.trim().slice(0, 512),
    raw_log:          raw.slice(0, 1024),
    log_source:       `fw-syslog:${senderIp}`,
    collector_id:     'fw-syslog',
    tags,
    mitre,
    created_at:       Date.now(),
  };
}

// ── pfSense / OPNsense filterlog parser ──────────────────────────────────────
// Format: <PRI>timestamp host filterlog: CSV,...
function parsePfSense(raw) {
  const m = raw.match(/filterlog:\s*(.+)$/i);
  if (!m) return null;
  const parts = m[1].split(',');
  if (parts.length < 18) return null;

  const action  = parts[6] === 'pass' ? 'accept' : 'block';
  const dir     = parts[7];   // in/out
  const proto   = parts[16] || parts[8] || '';
  const srcIp   = parts[18]  || '';
  const dstIp   = parts[19]  || '';
  const srcPort = parts[20]  || '';
  const dstPort = parts[21]  || '';
  const intf    = parts[4]   || '';

  const blocked  = action === 'block';
  const sensitivePorts = new Set(['22','23','3389','5900','4444','1433','3306']);
  const severity = blocked ? (sensitivePorts.has(String(dstPort)) ? 'high' : 'medium') : 'info';
  const event_type = blocked ? 'Firewall Block' : 'Firewall Allow';
  const { phCat, phSub } = _phCategory(event_type, 'pfsense');

  // Pull host from syslog prefix
  const hm = raw.match(/^(?:<\d+>)?(?:\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+filterlog/i);
  const host = hm ? hm[1] : 'pfsense';

  return {
    id: makeEvtId(),
    timestamp:       new Date().toISOString(),
    severity,
    event_type,
    phEventCategory: phCat,
    phSubCategory:   phSub,
    host,
    process:         'filterlog',
    pid:             '',
    user:            '',
    source_ip:       srcIp,
    dst_ip:          dstIp,
    dst_port:        dstPort,
    src_port:        srcPort,
    protocol:        proto,
    fw_action:       action,
    fw_interface:    intf,
    fw_direction:    dir,
    fw_type:         'traffic',
    fw_subtype:      'forward',
    message:         `pfSense ${action.toUpperCase()} ${proto} ${srcIp}:${srcPort} → ${dstIp}:${dstPort} [${intf}]`,
    raw_log:         raw.slice(0, 1024),
    log_source:      'fw-syslog:pfsense',
    collector_id:    'fw-syslog',
    tags:            ['firewall', 'pfsense', 'traffic'],
    mitre:           blocked ? 'T1190' : '',
    created_at:      Date.now(),
  };
}

// ── Cisco ASA / FTD parser ────────────────────────────────────────────────────
// Format: %ASA-level-msgnum: message
function parseCiscoASA(raw) {
  const m = raw.match(/%ASA-(\d)-(\d{6,7}):\s*(.+)$/i)
           || raw.match(/%FTD-(\d)-(\d{6,7}):\s*(.+)$/i);
  if (!m) return null;

  const level   = parseInt(m[1]);
  const msgid   = m[2];
  const msg     = m[3];
  const severity = SYSLOG_SEV[level] || 'info';

  // Extract src/dst from Cisco ASA built/teardown messages
  const connM = msg.match(/(\d+\.\d+\.\d+\.\d+)\/(\d+).*?(\d+\.\d+\.\d+\.\d+)\/(\d+)/);
  const srcIp  = connM ? connM[1] : '';
  const srcPort= connM ? connM[2] : '';
  const dstIp  = connM ? connM[3] : '';
  const dstPort= connM ? connM[4] : '';

  let event_type = 'Firewall Event';
  // Common Cisco ASA message IDs
  if (/^1060(10|20|23|30)$/.test(msgid)) event_type = 'Firewall Block';      // denied
  else if (/^1060(00|01|02|15)$/.test(msgid)) event_type = 'Firewall Allow'; // built connection
  else if (/^7100(01)$/.test(msgid)) event_type = 'IPS Threat Detected';
  else if (/^7130(16|17)$/.test(msgid)) event_type = 'Antivirus Alert';
  else if (/^7131(01)$/.test(msgid)) event_type = 'Web Filter Block';
  else if (msg.match(/deny|block/i)) event_type = 'Firewall Block';
  else if (msg.match(/permit|allow|built/i)) event_type = 'Firewall Allow';

  const { phCat, phSub } = _phCategory(event_type, 'cisco-asa');
  const hm = raw.match(/^(?:<\d+>)?(?:\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+/);
  const host = hm ? hm[1] : 'cisco-asa';

  return {
    id: makeEvtId(),
    timestamp:       new Date().toISOString(),
    severity,
    event_type,
    phEventCategory: phCat,
    phSubCategory:   phSub,
    host,
    process:         'asa',
    pid:             '',
    user:            '',
    source_ip:       srcIp,
    dst_ip:          dstIp,
    dst_port:        dstPort,
    src_port:        srcPort,
    protocol:        '',
    fw_action:       event_type.includes('Block') ? 'deny' : 'allow',
    fw_type:         'traffic',
    fw_subtype:      msgid,
    message:         `[ASA-${level}-${msgid}] ${msg.slice(0, 300)}`,
    raw_log:         raw.slice(0, 1024),
    log_source:      'fw-syslog:cisco-asa',
    collector_id:    'fw-syslog',
    tags:            ['firewall', 'cisco', 'asa'],
    mitre:           '',
    created_at:      Date.now(),
  };
}

// ── Master firewall syslog dispatcher ────────────────────────────────────────
// Called with raw syslog line + optional sender IP from UDP
function parseFirewallSyslog(raw, senderIp = '') {
  // 1. FortiGate (has type=traffic/utm/event key)
  const fg = parseFortiGate(raw, senderIp);
  if (fg) return fg;

  // 2. pfSense filterlog
  if (/filterlog:/i.test(raw)) {
    const pf = parsePfSense(raw);
    if (pf) return pf;
  }

  // 3. Cisco ASA / FTD
  if (/%(?:ASA|FTD)-\d-\d{6}/i.test(raw)) {
    const ca = parseCiscoASA(raw);
    if (ca) return ca;
  }

  // 4. Check-Point / Palo Alto / generic kv firewall
  if (/action=(?:drop|deny|accept|allow|permit)\b/i.test(raw) && /src=/i.test(raw)) {
    const f = kv(raw);
    const action    = f.action || f.rule_action || 'unknown';
    const blocked   = /drop|deny|block/i.test(action);
    const srcIp     = f.src || f.srcip || f.from || '';
    const dstIp     = f.dst || f.dstip || f.to   || '';
    const dstPort   = f.dport || f.dst_port || '';
    const proto     = f.proto || f.protocol || '';
    const sensitivePorts = new Set(['22','23','3389','5900','4444','1433','3306']);
    const severity  = blocked ? (sensitivePorts.has(String(dstPort)) ? 'high':'medium') : 'info';
    const event_type= blocked ? 'Firewall Block' : 'Firewall Allow';
    const { phCat, phSub } = _phCategory(event_type, 'firewall');
    const hm = raw.match(/^(?:<\d+>)?(?:\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s/);
    const host = f.hostname || f.devname || (hm ? hm[1] : fwDeviceName(senderIp));

    return {
      id: makeEvtId(),
      timestamp:       new Date().toISOString(),
      severity, event_type,
      phEventCategory: phCat, phSubCategory: phSub,
      host,  process: 'firewall', pid: '', user: f.user || '',
      source_ip: srcIp, dst_ip: dstIp, dst_port: dstPort, src_port: f.sport || '',
      protocol: proto, fw_action: action, fw_type: 'traffic', fw_subtype: '',
      message: `${action.toUpperCase()} ${proto} ${srcIp} → ${dstIp}:${dstPort}`,
      raw_log: raw.slice(0,1024), log_source: `fw-syslog:${senderIp}`,
      collector_id: 'fw-syslog', tags: ['firewall'], mitre: blocked ? 'T1190':'',
      created_at: Date.now(),
    };
  }

  return null; // not recognised as a firewall format
}

// ── Firewall correlation windows ──────────────────────────────────────────────
// Port-scan: track unique dst ports per src IP (60-second window)
const fwPortScanWindow = new Map(); // srcIp → { ports: Set, timestamps: [] }
// Block flood: track block timestamps per src IP (60-second window)
const fwBlockWindow    = new Map(); // srcIp → [timestamps]

function correlateFwEvent(ev) {
  if (!ev || !ev.source_ip || !ev.fw_action) return null;

  const srcIp = ev.source_ip;
  const now   = Date.now();
  const WINDOW = 60000;

  // ── FW_RULE_NET_4001: Port Scan Detection ─────────────────────────────────
  if (ev.fw_action && /deny|block|drop/i.test(ev.fw_action) && ev.dst_port) {
    const entry = fwPortScanWindow.get(srcIp) || { ports: new Set(), timestamps: [] };
    entry.ports.add(ev.dst_port);
    entry.timestamps.push(now);
    // Prune timestamps older than window
    entry.timestamps = entry.timestamps.filter(t => now - t < WINDOW);
    // Prune ports that don't correspond to recent timestamps (rough approximation)
    if (entry.timestamps.length === 0) entry.ports.clear();
    fwPortScanWindow.set(srcIp, entry);

    if (entry.ports.size >= 10 && entry.timestamps.length >= 10) {
      const rule = RULES.fw_port_scan;
      if (rule && rule.enabled !== false && !isSuppressed(rule.id, ev.host, '')) {
        // Clear window to avoid repeat alert every event
        entry.ports.clear(); entry.timestamps = [];
        return createAlert('fw_port_scan', rule.name, 'high',
          `[${rule.id}] Port scan detected: ${srcIp} probed ${entry.ports.size || '10+'} ports in 60s on ${ev.host}`,
          srcIp, '', ev.host, 'T1046', ev.id);
      }
    }
  }

  // ── FW_RULE_NET_4002: Block Flood (DoS indicator) ─────────────────────────
  if (/deny|block|drop/i.test(ev.fw_action || '')) {
    const ts = fwBlockWindow.get(srcIp) || [];
    ts.push(now);
    const recent = ts.filter(t => now - t < WINDOW);
    fwBlockWindow.set(srcIp, recent);

    if (recent.length === 30) {
      const rule = RULES.fw_block_flood;
      if (rule && rule.enabled !== false && !isSuppressed(rule.id, ev.host, '')) {
        return createAlert('fw_block_flood', rule.name, 'high',
          `[${rule.id}] Block flood: ${srcIp} blocked ${recent.length}× in 60s on ${ev.host} — possible DoS`,
          srcIp, '', ev.host, 'T1498', ev.id);
      }
    }
  }

  // ── FW_RULE_NET_4003: IPS / UTM Threat ───────────────────────────────────
  if (ev.event_type === 'IPS Threat Detected' || ev.event_type === 'Antivirus Alert') {
    const rule = RULES.fw_ips_threat;
    if (rule && rule.enabled !== false && !isSuppressed(rule.id, ev.host, '')) {
      const sev = ev.severity === 'critical' ? 'critical' : 'high';
      return createAlert('fw_ips_threat', rule.name, sev,
        `[${rule.id}] ${ev.event_type} from ${srcIp} → ${ev.dst_ip || '?'} on ${ev.host}: ${ev.message}`,
        srcIp, ev.user || '', ev.host, 'T1190', ev.id);
    }
  }

  return null;
}

// ── CTI (Cyber Threat Intelligence) Engine ───────────────────────────────────
const zlib = require('zlib');

const CTI_SOURCES = [
  { id:'thehackernews', name:'The Hacker News',   url:'https://feeds.feedburner.com/TheHackersNews',                      type:'rss', interval:30 },
  { id:'bleepingcomp',  name:'BleepingComputer',  url:'https://www.bleepingcomputer.com/feed/',                           type:'rss', interval:30 },
  { id:'securityweek',  name:'SecurityWeek',       url:'https://feeds.feedburner.com/securityweek',                        type:'rss', interval:30 },
  { id:'krebs',         name:'Krebs on Security',  url:'https://krebsonsecurity.com/feed/',                                type:'rss', interval:60 },
  { id:'sans',          name:'SANS ISC',            url:'https://isc.sans.edu/rssfeed_full.xml',                            type:'rss', interval:30 },
  { id:'cisa_alerts',   name:'CISA Alerts',         url:'https://www.cisa.gov/uscert/ncas/alerts.xml',                     type:'rss', interval:60 },
  { id:'cisa_kev',      name:'CISA KEV',             url:'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', type:'cisa_kev', interval:120 },
  { id:'nvd',           name:'NVD Recent CVEs',     url:'https://services.nvd.nist.gov/rest/json/cves/2.0',                type:'nvd',  interval:120 },
  { id:'hackernews',    name:'Hacker News (Security)',url:'https://hacker-news.firebaseio.com/v0/topstories.json',         type:'hn',   interval:60  },
];

const ctiCache = {
  items:       [],    // merged + sorted items
  sources:     {},    // id → { name, lastFetch, status, count, error }
  lastRefresh: 0,
  refreshing:  false,
};

// Initialise source status
CTI_SOURCES.forEach(s => { ctiCache.sources[s.id] = { name: s.name, lastFetch: 0, status: 'pending', count: 0, error: '' }; });

// ── HTTP fetch with redirect + gzip support ───────────────────────────────────
function ctiRequest(url, depth = 0) {
  if (depth > 4) return Promise.reject(new Error('too many redirects'));
  return new Promise((resolve, reject) => {
    let parsed;
    try { parsed = new URL(url); } catch(e) { return reject(e); }
    const mod = parsed.protocol === 'https:' ? https : http;
    const req = mod.get({
      hostname: parsed.hostname,
      path:     parsed.pathname + parsed.search,
      port:     parsed.port || (parsed.protocol === 'https:' ? 443 : 80),
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; FortiSIEM-CTI/2.0)',
        'Accept': 'application/xml,application/rss+xml,application/json,text/xml,*/*;q=0.8',
        'Accept-Encoding': 'gzip, deflate',
        'Cache-Control': 'no-cache',
        'Connection': 'close',
      },
      timeout: 18000,
    }, res => {
      const loc = res.headers.location;
      if ([301,302,303,307,308].includes(res.statusCode) && loc) {
        req.destroy();
        const next = loc.startsWith('http') ? loc : `${parsed.origin}${loc}`;
        return resolve(ctiRequest(next, depth + 1));
      }
      if (res.statusCode !== 200) { req.destroy(); return reject(new Error(`HTTP ${res.statusCode} ${url}`)); }
      const chunks = [];
      const enc = (res.headers['content-encoding'] || '').toLowerCase();
      let stream = res;
      if (enc === 'gzip') stream = res.pipe(zlib.createGunzip());
      else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
      stream.on('data', c => chunks.push(c));
      stream.on('end',  () => resolve(Buffer.concat(chunks).toString('utf8')));
      stream.on('error', reject);
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error',   reject);
  });
}

// ── Minimal RSS/Atom parser ───────────────────────────────────────────────────
function parseRSS(xml, sourceId, sourceName) {
  const unescape = s => (s == null ? '' : String(s))
    .replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"')
    .replace(/&#39;/g,"'").replace(/&nbsp;/g,' ').replace(/&#(\d+);/g,(_,n)=>String.fromCharCode(n))
    .replace(/<[^>]+>/g,'').trim();

  const pick = (block, ...tags) => {
    for (const tag of tags) {
      const m = block.match(new RegExp(`<${tag}[^>]*>(?:<!\\[CDATA\\[)?([\\s\\S]*?)(?:\\]\\]>)?<\\/${tag}>`, 'i'));
      if (m) return unescape(m[1]);
    }
    return '';
  };

  const getLink = block => {
    let m = block.match(/<link\s+(?:[^>]*\s+)?href="([^"]+)"/i);
    if (m) return m[1];
    m = block.match(/<link[^>]*>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/link>/i);
    return m ? unescape(m[1]) : '';
  };

  const items = [];
  const isAtom = xml.includes('<entry');
  const re = isAtom ? /<entry[^>]*>([\s\S]*?)<\/entry>/gi : /<item[^>]*>([\s\S]*?)<\/item>/gi;
  let match;
  while ((match = re.exec(xml)) !== null) {
    const blk   = match[1];
    const title = pick(blk, 'title');
    const link  = getLink(blk) || pick(blk, 'guid');
    const desc  = pick(blk, 'description', 'summary', 'content\\:encoded', 'content');
    const pub   = pick(blk, 'pubDate', 'published', 'updated', 'dc:date');
    if (!title) continue;

    const text = (title + ' ' + desc).toLowerCase();
    let sev = 'info';
    if (/critical|zero.?day|0day|actively exploit|ransomware|apt |nation.state|supply.chain/i.test(text)) sev = 'critical';
    else if (/rce|remote code|unauthenticated|privilege escal|backdoor|high.sever/i.test(text)) sev = 'high';
    else if (/medium|xss|csrf|injection|bypass|disclosure|moderately/i.test(text)) sev = 'medium';

    const cves = [...(title+' '+desc).matchAll(/CVE-\d{4}-\d{4,}/gi)].map(c=>c[0].toUpperCase());
    const tags = [];
    if (cves.length) tags.push('CVE');
    if (/ransomware/i.test(text)) tags.push('Ransomware');
    if (/\bapt\b|nation.state|state.sponsor/i.test(text)) tags.push('APT');
    if (/\bpatch\b|advisory|update.*fix|fix.*update/i.test(text)) tags.push('Patch');
    if (/exploit|poc|proof.of.concept/i.test(text)) tags.push('Exploit');
    if (/phish/i.test(text)) tags.push('Phishing');
    if (/malware|trojan|\brat\b|stealer|infostealer/i.test(text)) tags.push('Malware');
    if (/docker|container|kubernetes|k8s/i.test(text)) tags.push('Container');
    if (/linux|ubuntu|debian|centos|fedora/i.test(text)) tags.push('Linux');
    if (/windows|microsoft/i.test(text)) tags.push('Windows');
    if (/cisco|fortinet|juniper|paloalto/i.test(text)) tags.push('Network');

    let pubISO = '';
    try { pubISO = pub ? new Date(pub).toISOString() : new Date().toISOString(); } catch { pubISO = new Date().toISOString(); }

    items.push({ id:`${sourceId}-${items.length}`, source_id:sourceId, source:sourceName,
      title, link, description:desc.slice(0,500), published:pubISO, severity:sev, cves:[...new Set(cves)], tags });
    if (items.length >= 30) break;
  }
  return items;
}

// ── CISA KEV parser ───────────────────────────────────────────────────────────
function parseCISAKEV(json) {
  const data = JSON.parse(json);
  const vulns = (data.vulnerabilities || []).slice(0, 50);
  return vulns.map((v, i) => ({
    id:          `cisa_kev-${i}`,
    source_id:   'cisa_kev',
    source:      'CISA KEV',
    title:       `[${v.cveID}] ${v.vulnerabilityName} — ${v.vendorProject} ${v.product}`,
    link:        `https://www.cisa.gov/known-exploited-vulnerabilities-catalog`,
    description: `${v.shortDescription || ''} | Required action: ${v.requiredAction || ''} | Due: ${v.dueDate || ''}`,
    published:   v.dateAdded ? new Date(v.dateAdded).toISOString() : new Date().toISOString(),
    severity:    'critical',
    cves:        [v.cveID],
    tags:        ['KEV','Exploit','CISA', v.vendorProject],
  }));
}

// ── NVD CVE parser ────────────────────────────────────────────────────────────
function parseNVD(json) {
  const data = JSON.parse(json);
  const vulns = (data.vulnerabilities || []).slice(0, 30);
  return vulns.map((v, i) => {
    const cve   = v.cve;
    const desc  = (cve.descriptions || []).find(d => d.lang === 'en')?.value || '';
    const score = cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore
               || cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore
               || cve.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore || 0;
    let sev = 'info';
    if (score >= 9) sev = 'critical'; else if (score >= 7) sev = 'high';
    else if (score >= 4) sev = 'medium'; else if (score > 0) sev = 'low';
    const cweIds = (cve.weaknesses||[]).flatMap(w=>w.description||[]).map(d=>d.value).filter(Boolean);
    const tags = ['CVE','NVD'];
    if (sev === 'critical' || sev === 'high') tags.push('High Impact');
    return {
      id:          `nvd-${i}`,
      source_id:   'nvd',
      source:      'NVD CVEs',
      title:       `[${cve.id}] CVSS ${score.toFixed(1)} — ${desc.slice(0,120)}`,
      link:        `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      description: `${desc} | CWE: ${cweIds.join(', ')||'—'} | CVSS: ${score}`,
      published:   cve.published ? new Date(cve.published).toISOString() : new Date().toISOString(),
      severity:    sev,
      cves:        [cve.id],
      tags,
    };
  });
}

// ── Hacker News security story filter ────────────────────────────────────────
const HN_SEC_RE = /hack|vuln|cve|exploit|breach|malware|ransomware|zero.?day|security|phish|apt |backdoor|attack|infosec|cybersec|threat/i;
async function fetchHN() {
  const ids  = JSON.parse(await ctiRequest('https://hacker-news.firebaseio.com/v0/topstories.json'));
  const top  = ids.slice(0, 200);
  const items = [];
  for (const id of top) {
    if (items.length >= 15) break;
    try {
      const story = JSON.parse(await ctiRequest(`https://hacker-news.firebaseio.com/v0/item/${id}.json`));
      if (!story || story.type !== 'story') continue;
      if (!HN_SEC_RE.test(story.title || '')) continue;
      const text = (story.title||'').toLowerCase();
      const cves = [...(story.title||'').matchAll(/CVE-\d{4}-\d{4,}/gi)].map(c=>c[0].toUpperCase());
      let sev = 'info';
      if (/zero.?day|ransomware|nation.state|actively exploit/i.test(text)) sev = 'critical';
      else if (/breach|exploit|rce|remote code/i.test(text)) sev = 'high';
      else if (/vuln|cve-|attack|malware/i.test(text)) sev = 'medium';
      items.push({
        id:          `hackernews-${story.id}`,
        source_id:   'hackernews',
        source:      'Hacker News',
        title:       story.title,
        link:        story.url || `https://news.ycombinator.com/item?id=${story.id}`,
        description: `${story.score} points · ${story.descendants||0} comments`,
        published:   story.time ? new Date(story.time * 1000).toISOString() : new Date().toISOString(),
        severity:    sev,
        cves,
        tags:        ['HN', ...(cves.length?['CVE']:[])],
      });
    } catch {}
  }
  return items;
}

// ── Main CTI refresh function ─────────────────────────────────────────────────
async function refreshCTI() {
  if (ctiCache.refreshing) return;
  ctiCache.refreshing = true;
  log.info('CTI refresh started');

  const allItems = [];
  const now = Date.now();

  for (const src of CTI_SOURCES) {
    const status = ctiCache.sources[src.id];
    const minAge = src.interval * 60 * 1000;
    if (now - status.lastFetch < minAge) {
      // Use cached items for this source
      allItems.push(...ctiCache.items.filter(i => i.source_id === src.id));
      continue;
    }

    try {
      let items = [];
      if (src.type === 'rss') {
        const xml = await ctiRequest(src.url);
        items = parseRSS(xml, src.id, src.name);
      } else if (src.type === 'cisa_kev') {
        const json = await ctiRequest(src.url);
        items = parseCISAKEV(json);
      } else if (src.type === 'nvd') {
        const since = new Date(Date.now() - 7 * 24 * 3600 * 1000).toISOString().replace(/\.\d+Z$/, '.000%2B00:00');
        const json  = await ctiRequest(`${src.url}?pubStartDate=${since}&resultsPerPage=30`);
        items = parseNVD(json);
      } else if (src.type === 'hn') {
        items = await fetchHN();
      }
      status.lastFetch = now;
      status.status    = 'ok';
      status.count     = items.length;
      status.error     = '';
      allItems.push(...items);
      log.info(`CTI ${src.name}: ${items.length} items`);
    } catch (e) {
      status.status = 'error';
      status.error  = e.message;
      log.warn(`CTI ${src.name} failed: ${e.message}`);
      // Keep old items from this source
      allItems.push(...ctiCache.items.filter(i => i.source_id === src.id));
    }
    // Small delay between fetches to be polite
    await new Promise(r => setTimeout(r, 800));
  }

  // Dedupe by title+source, sort newest first
  const seen = new Set();
  ctiCache.items = allItems
    .filter(i => { const k = `${i.source_id}:${i.title}`; if (seen.has(k)) return false; seen.add(k); return true; })
    .sort((a, b) => new Date(b.published) - new Date(a.published));
  ctiCache.lastRefresh  = now;
  ctiCache.refreshing   = false;
  log.info(`CTI refresh done — ${ctiCache.items.length} total items`);
  wsBroadcast({ type: 'cti_refresh', payload: { total: ctiCache.items.length, lastRefresh: now }, ts: now });
}

// Kick off first refresh on startup and then every 30 minutes
setTimeout(() => refreshCTI(), 8000);
setInterval(() => refreshCTI(), 30 * 60 * 1000);

// ── Discord notifications ─────────────────────────────────────────────────────
const DISCORD_COLOR = { critical: 0xED4245, high: 0xFEE75C, medium: 0x5865F2, low: 0x57F287 };
const DISCORD_EMOJI = { critical: '🚨', high: '⚠️', medium: '🔶', low: '🔵' };

function sendDiscordAlert(alert) {
  const webhookUrl = CONFIG.discord_webhook || '';
  if (!webhookUrl || webhookUrl.includes('REPLACE')) return;

  // Respect minimum severity threshold
  const sevRank = { critical:4, high:3, medium:2, low:1, info:0 };
  const minRank = sevRank[CONFIG.discord_min_sev] ?? 3;
  if ((sevRank[alert.severity] ?? 0) < minRank) return;

  const color   = DISCORD_COLOR[alert.severity] || 0xAAAAAA;
  const emoji   = DISCORD_EMOJI[alert.severity] || '🔔';
  const ts      = new Date(alert.timestamp).toLocaleString();

  const payload = JSON.stringify({
    username:   'FortiSIEM',
    avatar_url: 'https://cdn-icons-png.flaticon.com/512/2716/2716652.png',
    embeds: [{
      title:       `${emoji} ${alert.severity.toUpperCase()}: ${alert.rule_name}`,
      description: alert.description,
      color,
      fields: [
        alert.host      && { name: '🖥 Host',      value: `\`${alert.host}\``,      inline: true },
        alert.source_ip && { name: '🌐 Source IP', value: `\`${alert.source_ip}\``, inline: true },
        alert.user      && { name: '👤 User',      value: `\`${alert.user}\``,      inline: true },
        alert.mitre     && { name: '🎯 MITRE',     value: `\`${alert.mitre}\``,     inline: true },
        { name: '🕐 Time', value: ts, inline: true },
        { name: '🆔 Alert ID', value: `\`${alert.id}\``, inline: true },
      ].filter(Boolean),
      footer: { text: 'FortiSIEM Security Platform' },
      timestamp: alert.timestamp,
    }],
  });

  try {
    const u    = new URL(webhookUrl);
    const mod  = u.protocol === 'https:' ? https : http;
    const req  = mod.request({
      hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80),
      path: u.pathname + u.search, method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) },
    }, res => {
      if (res.statusCode >= 400) log.warn(`Discord webhook returned ${res.statusCode}`);
    });
    req.on('error', e => log.warn('Discord webhook error:', e.message));
    req.write(payload);
    req.end();
    log.ok(`Discord notified → ${alert.severity.toUpperCase()} — ${alert.rule_name}`);
  } catch (e) {
    log.warn('Discord webhook failed:', e.message);
  }
}

// ── Correlation engine ────────────────────────────────────────────────────────
function runCorrelation(event) {
  const { event_type, source_ip, user, host, message, severity } = event;

  // PH_RULE_SEC_1001 — Multiple Failed Logins From Same Source
  const r1 = RULES.brute_force;
  if (r1 && r1.enabled && (event_type === 'Authentication Failure' || event_type === 'Failed Login') && source_ip) {
    if (!(r1.exclude_ips||[]).includes(source_ip) &&
        !(r1.exclude_users||[]).includes(user) &&
        !(r1.exclude_hosts||[]).includes(host)) {
      const now  = Date.now();
      const wins = bfWindow.get(source_ip) || [];
      wins.push(now);
      const recent = wins.filter(t => now - t < r1.window_ms);
      bfWindow.set(source_ip, recent);
      if (recent.length === r1.threshold) {
        return createAlert('brute_force', r1.name, r1.severity,
          `[${r1.id}] Source IP ${source_ip} generated ${recent.length} failed logins in ${r1.window_ms/1000}s on host ${host}`,
          source_ip, user, host, r1.mitre, event.id);
      }
    }
  }

  // PH_RULE_SEC_1002 — Privilege Escalation Via Sudo
  const r2 = RULES.priv_esc;
  if (r2 && r2.enabled && (event_type === 'Privilege Use (sudo)' || event_type === 'Privilege Escalation') && (message||'').toLowerCase().includes('root')) {
    if (!(r2.exclude_users||[]).includes(user) && !(r2.exclude_hosts||[]).includes(host)) {
      return createAlert('priv_esc', r2.name, r2.severity,
        `[${r2.id}] User "${user}" escalated to root via sudo on ${host}`,
        source_ip, user, host, r2.mitre, event.id);
    }
  }

  // PH_RULE_SEC_1003 — New User Account Created
  const r3 = RULES.new_account;
  if (r3 && r3.enabled && event_type === 'User Account Created') {
    if (!(r3.exclude_users||[]).includes(user) && !(r3.exclude_hosts||[]).includes(host)) {
      return createAlert('new_account', r3.name, r3.severity,
        `[${r3.id}] New local account "${user}" created on ${host}`,
        source_ip, user, host, r3.mitre, event.id);
    }
  }

  // PH_RULE_SYS_1004 — Critical Severity System Event
  const r4 = RULES.sys_critical;
  if (r4 && r4.enabled && severity === 'critical') {
    if (!(r4.exclude_hosts||[]).includes(host) && !(r4.exclude_processes||[]).includes(event.process)) {
      return createAlert('sys_critical', r4.name, r4.severity,
        `[${r4.id}] Critical event on ${host} (${event.process}): ${(message||'').slice(0,120)}`,
        source_ip, user, host, r4.mitre, event.id);
    }
  }

  // PH_RULE_UEBA_1005 — After-Hours Successful Authentication
  const r5 = RULES.after_hours;
  if (r5 && r5.enabled && (event_type === 'Authentication Success' || event_type === 'Successful Login')) {
    if (!(r5.exclude_users||[]).includes(user) && !(r5.exclude_hosts||[]).includes(host)) {
      const hour = new Date(event.timestamp).getUTCHours();
      const afterHours = r5.hour_start > r5.hour_end
        ? (hour >= r5.hour_start || hour < r5.hour_end)
        : (hour >= r5.hour_start && hour < r5.hour_end);
      if (afterHours) {
        return createAlert('after_hours', r5.name, r5.severity,
          `[${r5.id}] User "${user}" authenticated at ${new Date(event.timestamp).toISOString().slice(11,19)} UTC (outside business hours) on ${host}`,
          source_ip, user, host, r5.mitre, event.id);
      }
    }
  }

  // PH_RULE_SEC_1006 — High-Severity Event Flood From Single Process
  const r6 = RULES.high_flood;
  if (r6 && r6.enabled && (severity === 'high' || severity === 'critical')) {
    if (!(r6.exclude_hosts||[]).includes(host) && !(r6.exclude_processes||[]).includes(event.process)) {
      const key = `${host}:${event.process}`;
      const now = event.created_at || Date.now();
      const wins = highWindow.get(key) || [];
      wins.push(now);
      const recent = wins.filter(t => now - t < r6.window_ms);
      highWindow.set(key, recent);
      if (recent.length === r6.threshold) {
        return createAlert('high_flood', r6.name, r6.severity,
          `[${r6.id}] Process "${event.process}" on ${host} generated ${recent.length} high-severity events in ${r6.window_ms/60000}m`,
          source_ip, user, host, r6.mitre, event.id);
      }
    }
  }

  // Rule 7 — PH_RULE_DOCKER_2001: Container Crash Loop
  if (/^docker container (restart|crash)$/i.test(event_type)) {
    const r7   = RULES.docker_crashloop;
    if (!r7 || r7.enabled === false) return null;
    const key  = `docker:crashloop:${host}`;
    const now  = Date.now();
    const wins = (bfWindow.get(key) || []);
    wins.push(now);
    const recent = wins.filter(t => now - t < 300000);
    bfWindow.set(key, recent);
    const cidM = (message || '').match(/container[=\s]+([a-f0-9]{8,12})/i);
    const cid  = cidM ? cidM[1] : 'unknown';
    if (recent.length === 5) {
      return createAlert('docker_crashloop',
        RULE_DEFAULTS.docker_crashloop.name, 'critical',
        `[${RULE_DEFAULTS.docker_crashloop.id}] Container ${cid} has crashed/restarted ${recent.length}× in 5min on ${host}`,
        '', '', host, 'T1610', event.id);
    }
  }

  // Rule 8 — PH_RULE_SEC_2002: AppArmor Denial Burst
  if (event_type === 'AppArmor Denial') {
    const r8   = RULES.apparmor_burst;
    if (!r8 || r8.enabled === false) return null;
    const key  = `apparmor:${host}`;
    const now  = Date.now();
    const wins = (highWindow.get(key) || []);
    wins.push(now);
    const recent = wins.filter(t => now - t < 60000);
    highWindow.set(key, recent);
    if (recent.length === 10) {
      return createAlert('apparmor_burst',
        RULE_DEFAULTS.apparmor_burst.name, 'high',
        `[${RULE_DEFAULTS.apparmor_burst.id}] ${recent.length}+ AppArmor DENIED events in 60s on ${host}`,
        '', '', host, 'T1611', event.id);
    }
  }

  // Rule 9 — PH_RULE_SYS_3001: OOM Kill
  if (event_type === 'OOM Kill') {
    const r9   = RULES.oom_kill;
    if (!r9 || r9.enabled === false) return null;
    const procM = (message || '').match(/Killed process \d+ \(([^)]+)\)/i)
               || (message || '').match(/process (\S+)/i);
    const killed = procM ? procM[1] : event.process || 'unknown';
    return createAlert('oom_kill',
      RULE_DEFAULTS.oom_kill.name, 'critical',
      `[${RULE_DEFAULTS.oom_kill.id}] OOM killer terminated process "${killed}" on ${host} — memory exhaustion`,
      '', '', host, 'T1499.004', event.id);
  }

  // Rule 10 — PH_RULE_SYS_3002: Segfault
  if (event_type === 'Segfault') {
    const r10   = RULES.segfault;
    if (!r10 || r10.enabled === false) return null;
    const procM = (message || '').match(/^(\S+)\[/);
    const crashed = procM ? procM[1] : event.process || 'unknown';
    return createAlert('segfault',
      RULE_DEFAULTS.segfault.name, 'high',
      `[${RULE_DEFAULTS.segfault.id}] Process "${crashed}" crashed with SIGSEGV on ${host}`,
      '', '', host, 'T1203', event.id);
  }

  return null;
}

function createAlert(ruleInternalId, ruleName, severity, description, sourceIp, user, host, mitre, eventId) {
  // Look up the FortiSIEM rule ID from internal ID
  const ruleDef   = Object.values(RULE_DEFAULTS).find(r => r.internal_id === ruleInternalId || r.id === ruleInternalId);
  const phRuleId  = ruleDef?.id || ruleInternalId;
  const phCat     = ruleDef?.phCat || 'Security';
  const phSub     = ruleDef?.phSub || 'General';
  const mitreTactic = ruleDef?.mitre_tactic || '';

  return {
    id:            makeAltId(),
    rule_id:       phRuleId,
    rule_internal: ruleInternalId,
    rule_name:     ruleName,
    severity,
    description,
    source_ip:     sourceIp   || '',
    user:          user       || '',
    host:          host       || '',
    mitre:         mitre      || '',
    mitre_tactic:  mitreTactic,
    phEventCategory: phCat,
    phSubCategory:   phSub,
    event_id:      eventId,
    acknowledged:  false,
    created_at:    Date.now(),
    timestamp:     new Date().toISOString(),
  };
}

// ── Incident engine ───────────────────────────────────────────────────────────
const incidentWindows = new Map(); // dedup key → last fired ms

function createIncident(data) {
  // False-positive suppression check
  if (isSuppressed(data.rule_id, data.host || '', data.container || '')) return null;

  // Dedup: same rule+host fires at most once per 5 minutes
  const dedupKey = `${data.rule_id}:${data.host}`;
  const now = Date.now();
  const last = incidentWindows.get(dedupKey) || 0;
  if (now - last < 5 * 60 * 1000) return null;
  incidentWindows.set(dedupKey, now);

  // Enrich from RULE_DEFAULTS if available
  const ruleDef = Object.values(RULE_DEFAULTS).find(
    r => r.id === data.rule_id || r.internal_id === data.rule_id
  );

  const inc = {
    id:               makeIncId(),
    title:            data.title,
    description:      data.description,
    severity:         data.severity,
    status:           'open',
    category:         data.category || 'Anomaly',
    rule_id:          ruleDef?.id          || data.rule_id  || '',
    rule_internal:    ruleDef?.internal_id || data.rule_internal || '',
    rule_name:        ruleDef?.name        || data.rule_name || data.title || '',
    host:             data.host      || '',
    source_ip:        data.source_ip || '',
    user:             data.user      || '',
    container:        data.container || '',
    mitre:            ruleDef?.mitre        || data.mitre     || '',
    mitre_tactic:     ruleDef?.mitre_tactic || data.mitre_tactic || '',
    phEventCategory:  ruleDef?.phCat        || data.phEventCategory || '',
    phSubCategory:    ruleDef?.phSub        || data.phSubCategory  || '',
    tags:             data.tags      || [],
    alert_id:         data.alert_id  || '',
    event_id:         data.event_id  || '',
    created_at:       now,
    updated_at:       now,
    timestamp:        new Date().toISOString(),
    notes:            '',
    assigned_to:      '',
    priority:         data.priority  || '',
    affected_assets:  data.affected_assets || [],
    raw_log:          data.raw_log   || '',
    raw_events:       data.raw_events || [],
  };

  incidentRing.push(inc);
  if (incidentRing.length > 200) incidentRing.shift();
  appendLine(incidentsFile(), inc);
  wsBroadcast({ type: 'incident', payload: inc, ts: now });
  log.warn(`[INCIDENT] ${inc.severity.toUpperCase()} — ${inc.title}`);
  return inc;
}

// ── Docker-specific detection windows ─────────────────────────────────────────
const dockerRestartWindow  = new Map(); // container → [timestamps]
const dockerErrorWindow    = new Map(); // container → [timestamps]
const webErrorWindow       = new Map(); // container → {ts, count5xx, countTotal}

function analyzeDockerEvent(ev) {
  const msg       = (ev.message || '').toLowerCase();
  const container = ev.container || ev.process || '';
  const host      = ev.host || '';
  const now       = ev.created_at || Date.now();
  const raw_log   = ev.raw_line || ev.message || '';
  const raw_events = [{ ts: ev.timestamp, message: ev.message, source: ev.log_source }];

  // ── Docker lifecycle anomalies ───────────────────────────────────────────
  // Container crash / OOM kill
  if (ev.event_type === 'Container Crash' || /oom.kill|out of memory|killed process|memory.limit/i.test(msg)) {
    createIncident({
      rule_id:     'docker_oom',
      title:       `Container OOM / Crash: ${container}`,
      description: `Container "${container}" was killed (OOM or crash) on ${host}. ${ev.message.slice(0,200)}`,
      severity:    'critical',
      category:    'Docker / Container',
      host, container,
      mitre:       'T1499',
      tags:        ['docker','oom','crash'],
      event_id:    ev.id,
      raw_log, raw_events,
    });
    return;
  }

  // Container restart loop
  if (ev.event_type === 'Container Restarted' || /restarting.*\d+\s*second|restart.*policy|back.?off/i.test(msg)) {
    const wins = dockerRestartWindow.get(container) || [];
    wins.push(now);
    const recent = wins.filter(t => now - t < 5 * 60 * 1000);
    dockerRestartWindow.set(container, recent);
    if (recent.length >= 3) {
      createIncident({
        rule_id:     'docker_restart_loop',
        title:       `Restart Loop Detected: ${container}`,
        description: `Container "${container}" has restarted ${recent.length} times in 5 minutes on ${host}.`,
        severity:    'high',
        category:    'Docker / Container',
        host, container,
        mitre:       'T1499',
        tags:        ['docker','restart-loop'],
        event_id:    ev.id,
      raw_log, raw_events,
      });
    }
    return;
  }

  // Privileged / dangerous container flags
  if (/privileged|--privileged|cap_add.*sys_admin|securitycontext.*privileged.*true/i.test(msg)) {
    createIncident({
      rule_id:     'docker_privileged',
      title:       `Privileged Container Started: ${container}`,
      description: `A privileged container "${container}" was started on ${host}. This grants root-level access to the host.`,
      severity:    'critical',
      category:    'Docker / Container',
      host, container,
      mitre:       'T1611',
      tags:        ['docker','privileged','escalation'],
      event_id:    ev.id,
      raw_log, raw_events,
    });
    return;
  }

  // New unexpected container start
  if (ev.event_type === 'Container Started' && /\bstart\b/i.test(msg)) {
    createIncident({
      rule_id:     'docker_new_container',
      title:       `New Container Started: ${container}`,
      description: `Container "${container}" started on ${host}. Verify this is expected.`,
      severity:    'low',
      category:    'Docker / Container',
      host, container,
      mitre:       'T1610',
      tags:        ['docker','new-container'],
      event_id:    ev.id,
      raw_log, raw_events,
    });
    return;
  }

  // ── Web app error spike (Nginx / Apache / app logs) ──────────────────────
  const is5xx = /\b5\d{2}\b/.test(ev.message);
  const isReq = /\b[245]\d{2}\b/.test(ev.message);
  if (isReq) {
    const key = container || host;
    const w   = webErrorWindow.get(key) || { ts: now, count5xx: 0, total: 0 };
    if (now - w.ts > 60 * 1000) { w.ts = now; w.count5xx = 0; w.total = 0; }
    if (is5xx) w.count5xx++;
    w.total++;
    webErrorWindow.set(key, w);
    if (w.count5xx >= 10) {
      createIncident({
        rule_id:     'web_error_spike',
        title:       `HTTP 5xx Error Spike: ${container || host}`,
        description: `${w.count5xx} HTTP 5xx errors in the last minute from "${container || host}" on ${host}.`,
        severity:    'high',
        category:    'Web Application',
        host, container,
        mitre:       'T1499.002',
        tags:        ['web','5xx','error-spike'],
        event_id:    ev.id,
      raw_log, raw_events,
      });
      w.count5xx = 0; // reset after firing
    }
  }

  // ── Container error log spike ─────────────────────────────────────────────
  if (/\berror\b|\bfatal\b|\bpanic\b|\bexception\b/i.test(msg)) {
    const wins = dockerErrorWindow.get(container) || [];
    wins.push(now);
    const recent = wins.filter(t => now - t < 60 * 1000);
    dockerErrorWindow.set(container, recent);
    if (recent.length === 20) {
      createIncident({
        rule_id:     'docker_error_flood',
        title:       `Error Flood in Container: ${container}`,
        description: `20+ error/fatal/panic log lines in 60s from container "${container}" on ${host}.`,
        severity:    'medium',
        category:    'Docker / Container',
        host, container,
        mitre:       'T1499',
        tags:        ['docker','error-flood'],
        event_id:    ev.id,
      raw_log, raw_events,
      });
    }
  }

  // ── Suspicious user activity (from auth/system logs) ─────────────────────
  if (/sudo.*root|su -|passwd.*changed|visudo/i.test(ev.message)) {
    createIncident({
      rule_id:     'user_priv_activity',
      title:       `Privilege Activity: ${ev.user || 'unknown'} on ${host}`,
      description: `Suspicious privilege operation by "${ev.user || 'unknown'}" on ${host}: ${ev.message.slice(0,150)}`,
      severity:    'high',
      category:    'User Behaviour',
      host,
      user:        ev.user || '',
      source_ip:   ev.source_ip || '',
      mitre:       'T1548.003',
      tags:        ['user','privilege','sudo'],
      event_id:    ev.id,
      raw_log, raw_events,
    });
    return;
  }

  // Unauthorized access attempt
  if (/permission denied|access denied|unauthorized|403 forbidden/i.test(msg)) {
    createIncident({
      rule_id:     'access_denied_spike',
      title:       `Access Denied: ${ev.user || ev.source_ip || container}`,
      description: `Unauthorized access attempt on ${host}: ${ev.message.slice(0,150)}`,
      severity:    'medium',
      category:    'Access Control',
      host, container,
      user:        ev.user || '',
      source_ip:   ev.source_ip || '',
      mitre:       'T1078',
      tags:        ['access','denied','unauthorized'],
      event_id:    ev.id,
      raw_log, raw_events,
    });
  }
}

// ── Event pipeline ────────────────────────────────────────────────────────────
function ingestEvent(event) {
  // Ring buffer
  eventRing.push(event);
  if (eventRing.length > CONFIG.max_memory_events) eventRing.shift();

  // Persist to disk
  appendLine(eventsFile(), event);

  // Update stats
  statsToday.total++;
  statsToday.bySeverity[event.severity] = (statsToday.bySeverity[event.severity] || 0) + 1;
  statsToday.bySource[event.process]    = (statsToday.bySource[event.process]    || 0) + 1;
  statsToday.byEventType[event.event_type] = (statsToday.byEventType[event.event_type] || 0) + 1;
  const hourKey = new Date(event.timestamp).toISOString().slice(0, 13);  // always UTC "YYYY-MM-DDTHH"
  statsToday.hourly[hourKey] = (statsToday.hourly[hourKey] || 0) + 1;

  // EPS window
  epsWindow.push(Date.now());

  // Correlation → alert
  const alert = runCorrelation(event);
  if (alert) {
    alertRing.push(alert);
    if (alertRing.length > 500) alertRing.shift();
    appendLine(alertsFile(), alert);
    wsBroadcast({ type: 'alert', payload: alert, ts: Date.now() });
    sendDiscordAlert(alert);

    // High/critical alerts → auto incident
    if (alert.severity === 'critical' || alert.severity === 'high') {
      createIncident({
        rule_id:     alert.rule_id,
        title:       alert.rule_name,
        description: alert.description,
        severity:    alert.severity,
        category:    'Correlation Alert',
        host:        alert.host,
        source_ip:   alert.source_ip,
        user:        alert.user,
        mitre:       alert.mitre,
        tags:        ['auto','correlation'],
        alert_id:    alert.id,
        event_id:    alert.event_id,
      });
    }
  }

  // Docker / user behavioural anomaly analysis
  if (event.log_source && event.log_source.startsWith('ssh:')) {
    analyzeDockerEvent(event);
  }

  // WebSocket push
  wsBroadcast({ type: 'event', payload: event, ts: Date.now() });
}

// ── EPS calculation ───────────────────────────────────────────────────────────
function getEPS() {
  const now = Date.now();
  // Remove timestamps older than 60 seconds
  while (epsWindow.length && now - epsWindow[0] > 60000) epsWindow.shift();
  return parseFloat((epsWindow.length / 60).toFixed(2));
}

// ── Stats builder ─────────────────────────────────────────────────────────────
function buildStats(fromMs, toMs) {
  const eps = getEPS();
  const now = Date.now();
  const ranged = (fromMs != null || toMs != null);

  // When a time range is given, scan events from disk + memory
  let rangedEvents = [];
  if (ranged) {
    const fMs = fromMs ?? 0;
    const tMs = toMs   ?? now;
    const dates = lastNDates(CONFIG.retention_days);
    for (const date of dates) {
      const dayEvts = date === todayStr() ? [...eventRing] : readDayFile(eventsFile(date));
      for (const ev of dayEvts) {
        // Prefer actual log timestamp over ingestion time so replayed SSH events land correctly
        const ts = new Date(ev.timestamp).getTime() || ev.created_at || 0;
        if (ts >= fMs && ts <= tMs) rangedEvents.push(ev);
      }
    }
  }

  // Build hourly buckets — number of buckets and bucket size depend on range width
  const rangeMs  = ranged ? ((toMs ?? now) - (fromMs ?? now - 86400000)) : 86400000;
  const buckets  = rangeMs <= 3600000    ? 60   // 1h  → per-minute buckets
                 : rangeMs <= 86400000   ? 24   // 24h → per-hour buckets
                 : rangeMs <= 604800000  ? 7*24 // 7d  → per-hour buckets (168)
                 : 30;                           // 30d → per-day buckets
  const bucketMs = rangeMs / buckets;
  const startMs  = ranged ? (fromMs ?? now - 86400000) : now - 86400000;

  const hourly = [];
  for (let i = 0; i < buckets; i++) {
    const bStart = startMs + i * bucketMs;
    const bEnd   = bStart + bucketMs;
    let count = 0;
    if (ranged) {
      count = rangedEvents.filter(e => {
        // Use actual log timestamp for bucketing — matches how statsToday.hourly is keyed
        const ts = new Date(e.timestamp).getTime() || e.created_at || 0;
        return ts >= bStart && ts < bEnd;
      }).length;
    } else {
      // Default: use pre-computed hourly map
      const key = new Date(bStart).toISOString().slice(0, 13);
      count = statsToday.hourly[key] || 0;
    }
    hourly.push({ hour: new Date(bStart).toISOString(), count, bucketMs });
  }

  // bySeverity, topSources, topEventTypes — from ranged events or today's stats
  let bySeverity, topSources, topEventTypes, total;
  if (ranged) {
    bySeverity = { critical:0, high:0, medium:0, low:0, info:0 };
    const srcMap = {}, typeMap = {};
    for (const ev of rangedEvents) {
      bySeverity[ev.severity] = (bySeverity[ev.severity] || 0) + 1;
      srcMap[ev.process]   = (srcMap[ev.process]   || 0) + 1;
      typeMap[ev.event_type] = (typeMap[ev.event_type] || 0) + 1;
    }
    topSources    = Object.entries(srcMap) .sort((a,b)=>b[1]-a[1]).slice(0,10).map(([name,count])=>({name,count}));
    topEventTypes = Object.entries(typeMap).sort((a,b)=>b[1]-a[1]).slice(0,10).map(([name,count])=>({name,count}));
    total = rangedEvents.length;
  } else {
    bySeverity    = { ...statsToday.bySeverity };
    topSources    = Object.entries(statsToday.bySource)    .sort((a,b)=>b[1]-a[1]).slice(0,10).map(([name,count])=>({name,count}));
    topEventTypes = Object.entries(statsToday.byEventType) .sort((a,b)=>b[1]-a[1]).slice(0,10).map(([name,count])=>({name,count}));
    total = statsToday.total;
  }

  // Total all-time estimate (used only in non-ranged mode)
  let totalAllTime = statsToday.total;
  if (!ranged) {
    try {
      for (const f of fs.readdirSync(DATA_DIR)) {
        if (f.startsWith('events-') && f.endsWith('.jsonl') && !f.includes(todayStr())) {
          const size = fs.statSync(path.join(DATA_DIR, f)).size;
          totalAllTime += Math.floor(size / 150);
        }
      }
    } catch {}
  }

  return {
    eps,
    total:        ranged ? total : totalAllTime,
    today:        statsToday.total,
    bySeverity,
    topSources,
    topEventTypes,
    hourly,
    agentCount:   agents.size + sshCollectors.filter(c => c.enabled !== false).length,
    onlineAgents: [...agents.values()].filter(a => a.status === 'online').length +
                  sshCollectors.filter(c => c.enabled !== false && c.status === 'connected').length,
    uptime:       process.uptime(),
    retentionDays: CONFIG.retention_days,
  };
}

// ── WebSocket server ──────────────────────────────────────────────────────────
const wsClients = new Set();

function wsBroadcast(msg) {
  const data = JSON.stringify(msg);
  for (const ws of wsClients) {
    try { if (ws.readyState === 1) ws.send(data); } catch {}
  }
}

// ── HTTP API ──────────────────────────────────────────────────────────────────
function corsHeaders() {
  return {
    'Access-Control-Allow-Origin':  CONFIG.cors_origin,
    'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type,X-API-Key,X-Agent-ID',
    'Content-Type': 'application/json',
  };
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on('data', c => chunks.push(c));
    req.on('end', () => {
      try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
      catch { resolve({}); }
    });
    req.on('error', reject);
  });
}

function authCheck(req) {
  // 1. JWT Bearer token (web dashboard login)
  const auth = req.headers['authorization'];
  if (auth && auth.startsWith('Bearer ')) {
    const payload = jwtVerify(auth.slice(7));
    if (payload) { req._jwt = payload; return true; }
  }
  // 2. Legacy API key (agents, curl, backward compat)
  if (req.headers['x-api-key'] === CONFIG.api_key) {
    req._jwt = { sub: 'api_key', role: 'Super Admin' };
    return true;
  }
  return false;
}
function reqUser(req) { return req._jwt?.sub || 'unknown'; }

function qs(url) {
  const u = new URL(url, 'http://x');
  return u.searchParams;
}

function queryEvents(params) {
  const limit    = Math.min(parseInt(params.get('limit') || '50'), 500);
  const offset   = parseInt(params.get('offset') || '0');
  const severity = params.get('severity') || '';
  const search   = (params.get('search') || '').toLowerCase();
  const from     = params.get('from');
  const to       = params.get('to');
  const source   = params.get('source') || '';

  // Determine which dates to scan
  const dates = lastNDates(CONFIG.retention_days);
  let all = [];

  for (const date of dates) {
    // Skip dates outside requested range
    if (from && date < from.slice(0,10)) continue;
    if (to   && date > to.slice(0,10))   continue;

    const dayEvts = date === todayStr()
      ? [...eventRing]  // today — use in-memory for speed
      : readDayFile(eventsFile(date));

    all = all.concat(dayEvts);
  }

  const host       = (params.get('host') || '').toLowerCase();
  const event_type = (params.get('event_type') || '').toLowerCase();

  // Time range filter by actual timestamp
  const fromMs = from ? new Date(from).getTime() : null;
  const toMs   = to   ? new Date(to).getTime()   : null;
  if (fromMs || toMs) {
    all = all.filter(e => {
      const ts = new Date(e.timestamp).getTime();
      if (fromMs && ts < fromMs) return false;
      if (toMs   && ts > toMs)   return false;
      return true;
    });
  }

  // Apply filters
  if (severity)   all = all.filter(e => e.severity === severity);
  if (source)     all = all.filter(e => e.process  === source || e.log_source === source);
  if (host)       all = all.filter(e => (e.host||'').toLowerCase().includes(host) || (e.log_source||'').toLowerCase().includes(host));
  if (event_type) all = all.filter(e => (e.event_type||'').toLowerCase().includes(event_type));
  if (search) {
    all = all.filter(e =>
      (e.message||'').toLowerCase().includes(search) ||
      (e.host||'').toLowerCase().includes(search)    ||
      (e.source_ip||'').includes(search)             ||
      (e.user||'').toLowerCase().includes(search)    ||
      (e.event_type||'').toLowerCase().includes(search) ||
      (e.process||'').toLowerCase().includes(search)
    );
  }

  // Sort newest first
  all.sort((a,b) => (b.created_at||0) - (a.created_at||0));

  return {
    events: all.slice(offset, offset + limit),
    total:  all.length,
    limit,
    offset,
  };
}

function queryAlerts(params) {
  const limit  = Math.min(parseInt(params.get('limit') || '50'), 200);
  const offset = parseInt(params.get('offset') || '0');
  const ackStr = params.get('acknowledged');
  const fromMs = params.get('from') ? new Date(params.get('from')).getTime() : null;
  const toMs   = params.get('to')   ? new Date(params.get('to')).getTime()   : null;

  const dates = lastNDates(CONFIG.retention_days);
  let all = [];
  for (const date of dates) {
    if (fromMs && date < new Date(fromMs).toISOString().slice(0,10)) continue;
    if (toMs   && date > new Date(toMs).toISOString().slice(0,10))   continue;
    const dayAlerts = date === todayStr()
      ? [...alertRing]
      : readDayFile(alertsFile(date));
    all = all.concat(dayAlerts);
  }

  if (fromMs) all = all.filter(a => (a.created_at || 0) >= fromMs);
  if (toMs)   all = all.filter(a => (a.created_at || 0) <= toMs);

  const alertHost = (params.get('host') || '').toLowerCase();
  if (alertHost) all = all.filter(a => (a.host||'').toLowerCase().includes(alertHost));

  if (ackStr !== null && ackStr !== undefined) {
    const ackBool = ackStr === 'true';
    all = all.filter(a => !!a.acknowledged === ackBool);
  }

  all.sort((a,b) => (b.created_at||0) - (a.created_at||0));

  return {
    alerts:          all.slice(offset, offset + limit),
    total:           all.length,
    unacknowledged:  all.filter(a => !a.acknowledged).length,
    limit,
    offset,
  };
}

const httpServer = http.createServer(async (req, res) => {
  const url = req.url;

  // CORS preflight
  if (req.method === 'OPTIONS') {
    res.writeHead(204, corsHeaders()); res.end(); return;
  }

  const headers = corsHeaders();

  // Dashboard — serve static files from the dashboard root
  if (req.method === 'GET' && !url.startsWith('/api/') && !url.startsWith('/ws')) {
    serveStatic(req, res, url);
    return;
  }

  // ── Public endpoints (no auth required) ─────────────────────────────────
  if (req.method === 'GET' && url === '/api/ping') {
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, version:'2.0', syslog_port: CONFIG.syslog_port }));
    return;
  }

  // POST /api/auth/login
  if (req.method === 'POST' && url === '/api/auth/login') {
    const body = await readBody(req);
    const users = loadUsers();
    const user = users.find(u => u.username === (body.username||'').trim() && u.status === 'active');
    if (!user || user.password !== hashPw(body.password || '')) {
      auditLog('login_fail', body.username || '?', `Failed login attempt from ${req.socket?.remoteAddress?.replace('::ffff:','')}`, req);
      res.writeHead(401, headers);
      res.end(JSON.stringify({ error: 'Invalid credentials' })); return;
    }
    const now = Math.floor(Date.now() / 1000);
    const token = jwtSign({ sub: user.username, role: user.role, iat: now, exp: now + JWT_EXPIRY });
    // Update last_login
    user.last_login = new Date().toISOString();
    saveUsers(users);
    auditLog('login', user.username, `Successful login`, req);
    res.writeHead(200, headers);
    res.end(JSON.stringify({ token, username: user.username, role: user.role, exp: now + JWT_EXPIRY })); return;
  }

  // POST /api/auth/logout  (client just discards token; we log it)
  if (req.method === 'POST' && url === '/api/auth/logout') {
    const auth = req.headers['authorization'];
    let username = 'unknown';
    if (auth?.startsWith('Bearer ')) {
      const p = jwtVerify(auth.slice(7));
      if (p) username = p.sub;
    }
    auditLog('logout', username, 'User logged out', req);
    res.writeHead(200, headers); res.end(JSON.stringify({ ok: true })); return;
  }

  // GET /api/auth/verify  — check if current token is valid
  if (req.method === 'GET' && url === '/api/auth/verify') {
    const auth = req.headers['authorization'];
    if (auth?.startsWith('Bearer ')) {
      const p = jwtVerify(auth.slice(7));
      if (p) {
        res.writeHead(200, headers);
        res.end(JSON.stringify({ ok: true, username: p.sub, role: p.role, exp: p.exp })); return;
      }
    }
    res.writeHead(401, headers); res.end(JSON.stringify({ ok: false, error: 'invalid_token' })); return;
  }

  // ── Auth check for all other endpoints ───────────────────────────────────
  if (!authCheck(req)) {
    auditLog('unauthorized', '?', `${req.method} ${url.split('?')[0]}`, req);
    res.writeHead(401, headers);
    res.end(JSON.stringify({ error:'Unauthorized' })); return;
  }

  const p = qs(url);

  // GET /api/events/:id  — single event lookup
  if (req.method === 'GET' && url.match(/^\/api\/events\/[^?]+/) && !url.startsWith('/api/events?')) {
    const evId = url.split('/')[3].split('?')[0];
    let found = eventRing.find(e => e.id === evId);
    if (!found) {
      // Search disk files
      for (const date of lastNDates(CONFIG.retention_days)) {
        const day = readDayFile(eventsFile(date));
        found = day.find(e => e.id === evId);
        if (found) break;
      }
    }
    if (found) { res.writeHead(200, headers); res.end(JSON.stringify(found)); }
    else        { res.writeHead(404, headers); res.end(JSON.stringify({ error:'not_found' })); }
    return;
  }

  // GET /api/events
  if (req.method === 'GET' && url.startsWith('/api/events')) {
    res.writeHead(200, headers);
    res.end(JSON.stringify(queryEvents(p))); return;
  }

  // GET /api/alerts
  if (req.method === 'GET' && url.startsWith('/api/alerts')) {
    res.writeHead(200, headers);
    res.end(JSON.stringify(queryAlerts(p))); return;
  }

  // PUT /api/alerts/:id/acknowledge
  if (req.method === 'PUT' && url.match(/^\/api\/alerts\/([^/]+)\/acknowledge$/)) {
    const id = url.split('/')[3];
    const a = alertRing.find(x => x.id === id);
    if (a) a.acknowledged = true;
    // Also update on disk (best effort — rewrite today's file)
    const todayAlerts = readDayFile(alertsFile());
    const updated = todayAlerts.map(x => x.id === id ? { ...x, acknowledged: true } : x);
    try { fs.writeFileSync(alertsFile(), updated.map(x => JSON.stringify(x)).join('\n') + '\n'); } catch {}
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true })); return;
  }

  // GET /api/stats  (optional ?from=ISO&to=ISO for time-ranged stats)
  if (req.method === 'GET' && url.startsWith('/api/stats')) {
    res.writeHead(200, headers);
    const fromMs = p.get('from') ? new Date(p.get('from')).getTime() : null;
    const toMs   = p.get('to')   ? new Date(p.get('to')).getTime()   : null;
    res.end(JSON.stringify(buildStats(fromMs, toMs))); return;
  }

  // GET /api/proxy/:service/* — proxy to local monitoring stack (avoids browser CORS)
  if (req.method === 'GET' && url.startsWith('/api/proxy/')) {
    const PROXY = {
      grafana:      { host:'127.0.0.1', port:3000, auth:'admin:MonitorTest#26' },
      prometheus:   { host:'127.0.0.1', port:9090 },
      loki:         { host:'127.0.0.1', port:3100 },
      alertmanager: { host:'127.0.0.1', port:9093 },
      blackbox:     { host:'127.0.0.1', port:9115 },
    };
    const after  = url.slice('/api/proxy/'.length);       // e.g. "prometheus/api/v1/targets?..."
    const slash  = after.indexOf('/');
    const svc    = slash === -1 ? after.split('?')[0] : after.slice(0, slash);
    const rest   = slash === -1 ? '/' : after.slice(slash);  // includes query string
    const target = PROXY[svc];
    if (!target) { res.writeHead(404, headers); res.end(JSON.stringify({error:'unknown_service'})); return; }
    const opts = {
      hostname: target.host,
      port:     target.port,
      path:     rest || '/',
      method:   'GET',
      headers:  target.auth ? { Authorization: 'Basic ' + Buffer.from(target.auth).toString('base64') } : {},
    };
    const upstream = require('http').request(opts, up => {
      const chunks = [];
      up.on('data', c => chunks.push(c));
      up.on('end', () => {
        res.writeHead(up.statusCode, {
          ...headers,
          'Content-Type': up.headers['content-type'] || 'application/json',
        });
        res.end(Buffer.concat(chunks));
      });
    });
    upstream.on('error', () => {
      res.writeHead(503, headers);
      res.end(JSON.stringify({ error: 'service_unavailable' }));
    });
    upstream.end();
    return;
  }

  // GET /api/rules — return all rules with live stats
  if (req.method === 'GET' && url === '/api/rules') {
    const allAlerts = alertRing.concat(
      ...lastNDates(CONFIG.retention_days).filter(d => d !== todayStr()).map(d => readDayFile(alertsFile(d)))
    );
    const counts = {};
    const lastTriggered = {};
    for (const a of allAlerts) {
      counts[a.rule_id] = (counts[a.rule_id] || 0) + 1;
      if (!lastTriggered[a.rule_id] || a.created_at > lastTriggered[a.rule_id]) {
        lastTriggered[a.rule_id] = a.created_at;
      }
    }
    const result = Object.values(RULES).map(r => ({
      ...r,
      // Normalise id field: rules.json may use internal key as id
      id: r.internal_id || r.id,
      status: r.enabled ? 'enabled' : 'disabled',
      confidence: r.confidence || 80,
      author: r.author || 'FortiSIEM',
      mitre_technique: r.mitre || r.mitre_technique || 'T0000',
      mitre_tactic: r.mitre_tactic || r.category || 'Unknown',
      platform: r.platform || ['linux'],
      event_ids: r.event_ids || [],
      log_source: r.log_source || 'syslog',
      logic: r.logic || `event_type MATCHES "${r.name}" | threshold ${r.threshold||1} in ${Math.round((r.window_ms||60000)/1000)}s`,
      actions: r.actions || ['Create Incident','Email Alert'],
      false_positives: r.false_positives || 0,
      created: r.created || '2026-01-01T00:00:00Z',
      trigger_count: counts[r.internal_id || r.id] || counts[r.id] || 0,
      recent_count: alertRing.filter(a => a.rule_id === (r.internal_id || r.id)).length,
      last_triggered: lastTriggered[r.internal_id || r.id]
        ? new Date(lastTriggered[r.internal_id || r.id]).toISOString()
        : '—',
    }));
    res.writeHead(200, headers);
    res.end(JSON.stringify(result)); return;
  }

  // PUT /api/rules/:id — update a rule's tunable parameters
  if (req.method === 'PUT' && url.match(/^\/api\/rules\/[^/]+$/)) {
    const ruleId = url.split('/')[3];
    if (!RULES[ruleId]) { res.writeHead(404, headers); res.end(JSON.stringify({error:'not_found'})); return; }
    const body = await readBody(req);
    const allowed = ['enabled','threshold','window_ms','severity','hour_start','hour_end',
                     'exclude_ips','exclude_users','exclude_hosts','exclude_processes'];
    for (const k of allowed) {
      if (body[k] !== undefined) RULES[ruleId][k] = body[k];
    }
    saveRules();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, rule: RULES[ruleId] })); return;
  }

  // POST /api/rules/:id/test — simulate rule against historical events
  if (req.method === 'POST' && url.match(/^\/api\/rules\/[^/]+\/test$/)) {
    const ruleId = url.split('/')[3];
    if (!RULES[ruleId]) { res.writeHead(404, headers); res.end(JSON.stringify({error:'not_found'})); return; }
    const body = await readBody(req);
    // Merge test params over current rule without saving
    const testRule = { ...RULES[ruleId], ...body };

    // Scan last 7 days of events and count simulated fires
    let simFires = 0; let scanned = 0;
    const simBf = new Map(); const simHf = new Map();
    const days = lastNDates(Math.min(CONFIG.retention_days, 7));
    for (const date of days) {
      const events = date === todayStr() ? [...eventRing] : readDayFile(eventsFile(date));
      for (const ev of events) {
        scanned++;
        const { event_type, source_ip, user, host, message, severity } = ev;
        if (ruleId === 'brute_force' && event_type === 'Authentication Failure' && source_ip) {
          if (!testRule.exclude_ips.includes(source_ip) && !testRule.exclude_hosts.includes(host)) {
            const now = ev.created_at || 0;
            const ws = simBf.get(source_ip) || [];
            ws.push(now);
            const r = ws.filter(t => now - t < testRule.window_ms);
            simBf.set(source_ip, r);
            if (r.length === testRule.threshold) simFires++;
          }
        } else if (ruleId === 'high_flood' && (severity === 'high' || severity === 'critical')) {
          if (!testRule.exclude_hosts.includes(host) && !testRule.exclude_processes.includes(ev.process)) {
            const key = `${host}:${ev.process}`;
            const now = ev.created_at || 0;
            const ws = simHf.get(key) || [];
            ws.push(now);
            const r = ws.filter(t => now - t < testRule.window_ms);
            simHf.set(key, r);
            if (r.length === testRule.threshold) simFires++;
          }
        } else if (ruleId === 'priv_esc' && event_type === 'Privilege Use (sudo)' && (message||'').toLowerCase().includes('root')) {
          if (!testRule.exclude_users.includes(user) && !testRule.exclude_hosts.includes(host)) simFires++;
        } else if (ruleId === 'new_account' && event_type === 'User Account Created') {
          if (!testRule.exclude_users.includes(user) && !testRule.exclude_hosts.includes(host)) simFires++;
        } else if (ruleId === 'sys_critical' && severity === 'critical') {
          if (!testRule.exclude_hosts.includes(host) && !testRule.exclude_processes.includes(ev.process)) simFires++;
        } else if (ruleId === 'after_hours' && event_type === 'Authentication Success') {
          if (!testRule.exclude_users.includes(user) && !testRule.exclude_hosts.includes(host)) {
            const hr = new Date(ev.timestamp||0).getHours();
            const ah = testRule.hour_start > testRule.hour_end
              ? (hr >= testRule.hour_start || hr < testRule.hour_end)
              : (hr >= testRule.hour_start && hr < testRule.hour_end);
            if (ah) simFires++;
          }
        }
      }
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({ simFires, scanned, days: days.length })); return;
  }

  // GET /api/agents
  if (req.method === 'GET' && url.startsWith('/api/agents')) {
    res.writeHead(200, headers);
    res.end(JSON.stringify({ agents: [...agents.values()] })); return;
  }

  // DELETE /api/agents/:id
  if (req.method === 'DELETE' && url.startsWith('/api/agents/')) {
    const id = url.split('/')[3];
    agents.delete(id);
    saveAgents();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true })); return;
  }

  // GET /api/config
  if (req.method === 'GET' && url === '/api/config') {
    const safe = { ...CONFIG };
    delete safe.api_key;
    res.writeHead(200, headers);
    res.end(JSON.stringify(safe)); return;
  }

  // PUT /api/config
  if (req.method === 'PUT' && url === '/api/config') {
    const body = await readBody(req);
    const prev = { discord_webhook: CONFIG.discord_webhook, discord_min_sev: CONFIG.discord_min_sev };
    const allowed = ['retention_days', 'max_memory_events', 'discord_webhook', 'discord_min_sev'];
    for (const k of allowed) {
      if (body[k] !== undefined) CONFIG[k] = k === 'retention_days' || k === 'max_memory_events' ? parseInt(body[k]) || CONFIG[k] : body[k];
    }
    try { fs.writeFileSync(CFG_FILE, JSON.stringify(CONFIG, null, 2)); } catch {}
    if (prev.discord_webhook !== CONFIG.discord_webhook)
      auditLog('config_change', reqUser(req), `Discord webhook updated`, req);
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, config: CONFIG })); return;
  }

  // ── Admin: Audit Logs ─────────────────────────────────────────────────────
  // GET /api/admin/logs
  if (req.method === 'GET' && url.startsWith('/api/admin/logs')) {
    const p2 = qs(url);
    const level  = p2.get('level')  || '';
    const action = p2.get('action') || '';
    const search = (p2.get('search') || '').toLowerCase();
    const limit  = Math.min(parseInt(p2.get('limit') || '200'), 1000);
    const offset = parseInt(p2.get('offset') || '0');
    let rows = auditRing;
    if (level)  rows = rows.filter(r => r.level === level);
    if (action) rows = rows.filter(r => r.action === action);
    if (search) rows = rows.filter(r =>
      r.user.toLowerCase().includes(search) ||
      r.action.toLowerCase().includes(search) ||
      r.details.toLowerCase().includes(search) ||
      r.ip.includes(search));
    const total = rows.length;
    res.writeHead(200, headers);
    res.end(JSON.stringify({ logs: rows.slice(offset, offset + limit), total, limit, offset })); return;
  }

  // ── Admin: User Management ────────────────────────────────────────────────
  // GET /api/admin/users
  if (req.method === 'GET' && url === '/api/admin/users') {
    const users = loadUsers().map(u => { const { password: _, ...safe } = u; return safe; });
    res.writeHead(200, headers); res.end(JSON.stringify({ users })); return;
  }

  // POST /api/admin/users — create user
  if (req.method === 'POST' && url === '/api/admin/users') {
    const body = await readBody(req);
    if (!body.username || !body.password) {
      res.writeHead(400, headers); res.end(JSON.stringify({ error:'username and password required' })); return;
    }
    const users = loadUsers();
    if (users.find(u => u.username === body.username)) {
      res.writeHead(409, headers); res.end(JSON.stringify({ error:'username already exists' })); return;
    }
    const newUser = {
      id: 'u-' + Date.now().toString(36),
      username: body.username.trim(),
      password: hashPw(body.password),
      role: body.role || 'SOC Analyst L1',
      email: body.email || '',
      status: 'active',
      mfa: false,
      created_at: new Date().toISOString(),
      last_login: null,
    };
    users.push(newUser);
    saveUsers(users);
    auditLog('user_add', reqUser(req), `Created user "${newUser.username}" (${newUser.role})`, req);
    const { password: _, ...safe } = newUser;
    res.writeHead(200, headers); res.end(JSON.stringify({ ok:true, user: safe })); return;
  }

  // PUT /api/admin/users/:id — update user (role, email, status, password)
  if (req.method === 'PUT' && url.startsWith('/api/admin/users/')) {
    const uid  = url.split('/')[4];
    const body = await readBody(req);
    const users = loadUsers();
    const user  = users.find(u => u.id === uid);
    if (!user) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    if (body.role)   user.role   = body.role;
    if (body.email)  user.email  = body.email;
    if (body.status) user.status = body.status;
    if (body.password) { user.password = hashPw(body.password); auditLog('pw_change', reqUser(req), `Password changed for "${user.username}"`, req); }
    saveUsers(users);
    auditLog('user_edit', reqUser(req), `Edited user "${user.username}"`, req);
    const { password: _, ...safe } = user;
    res.writeHead(200, headers); res.end(JSON.stringify({ ok:true, user: safe })); return;
  }

  // DELETE /api/admin/users/:id — delete user (cannot delete last admin)
  if (req.method === 'DELETE' && url.startsWith('/api/admin/users/')) {
    const uid   = url.split('/')[4];
    let users   = loadUsers();
    const user  = users.find(u => u.id === uid);
    if (!user) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    if (user.username === 'admin') { res.writeHead(400, headers); res.end(JSON.stringify({ error:'Cannot delete default admin' })); return; }
    users = users.filter(u => u.id !== uid);
    saveUsers(users);
    auditLog('user_delete', reqUser(req), `Deleted user "${user.username}"`, req);
    res.writeHead(200, headers); res.end(JSON.stringify({ ok:true })); return;
  }

  // POST /api/register  (from Python/PS agents)
  if (req.method === 'POST' && url === '/api/register') {
    const body = await readBody(req);
    const id = req.headers['x-agent-id'] || body.id;
    if (!id) { res.writeHead(400, headers); res.end(JSON.stringify({error:'Missing agent ID'})); return; }
    const agent = { ...body, id, status:'online', lastSeen: Date.now(), registeredAt: Date.now() };
    agents.set(id, agent);
    saveAgents();
    wsBroadcast({ type:'agent_update', payload: agent, ts: Date.now() });
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, agent })); return;
  }

  // POST /api/logs  (from Python/PS agents)
  if (req.method === 'POST' && url === '/api/logs') {
    const body = await readBody(req);
    const agentId = req.headers['x-agent-id'] || 'agent';
    const logs = body.logs || [];
    logs.forEach(ev => {
      ev.agent_id = agentId;
      ev.id = ev.id || makeId('evt');
      ev.created_at = ev.created_at || Date.now();
      ingestEvent(ev);
    });
    // Update agent stats
    if (agents.has(agentId)) {
      agents.get(agentId).lastSeen = Date.now();
      agents.get(agentId).eps      = body.eps || 0;
      agents.get(agentId).status   = 'online';
      saveAgents();
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, received: logs.length })); return;
  }

  // POST /api/heartbeat
  if (req.method === 'POST' && url === '/api/heartbeat') {
    const body = await readBody(req);
    const agentId = req.headers['x-agent-id'];
    if (agentId && agents.has(agentId)) {
      const a = agents.get(agentId);
      a.lastSeen = Date.now();
      a.eps      = body.eps || 0;
      a.status   = 'online';
      wsBroadcast({ type:'agent_update', payload: a, ts: Date.now() });
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true })); return;
  }

  // ── Incidents API ──────────────────────────────────────────────────────────

  // GET /api/incidents
  if (req.method === 'GET' && url.startsWith('/api/incidents') && !url.match(/\/api\/incidents\/.+/)) {
    const limit  = parseInt(p.get('limit') || '100');
    const offset = parseInt(p.get('offset') || '0');
    const status = p.get('status') || '';
    const severity = p.get('severity') || '';
    const search   = (p.get('search') || '').toLowerCase();
    const incHost = (p.get('host') || '').toLowerCase();
    const incCat  = (p.get('category') || '').toLowerCase();
    const fpOnly  = p.get('fp') === 'true';
    const fromMs  = p.get('from') ? new Date(p.get('from')).getTime() : null;
    const toMs    = p.get('to')   ? new Date(p.get('to')).getTime()   : null;

    // Load from retention days if time range extends beyond today's ring
    let all;
    if (fromMs && fromMs < Date.now() - 86400000) {
      all = [];
      for (const date of lastNDates(CONFIG.retention_days)) {
        if (fromMs && date < new Date(fromMs).toISOString().slice(0,10)) continue;
        if (toMs   && date > new Date(toMs).toISOString().slice(0,10))   continue;
        const dayInc = date === todayStr()
          ? [...incidentRing]
          : readDayFile(incidentsFile(date)).map(applyIncOverride);
        all = all.concat(dayInc);
      }
      all = all.filter((v,i,a) => a.findIndex(x=>x.id===v.id)===i); // dedupe
      all.sort((a,b) => (b.created_at||0) - (a.created_at||0));
    } else {
      all = [...incidentRing].reverse();
    }

    // Time range filter
    if (fromMs) all = all.filter(i => (i.created_at || new Date(i.timestamp).getTime()) >= fromMs);
    if (toMs)   all = all.filter(i => (i.created_at || new Date(i.timestamp).getTime()) <= toMs);
    // By default exclude false_positive incidents; show only when fp=true
    if (fpOnly) {
      all = all.filter(i => i.status === 'false_positive' || i.false_positive === true);
    } else {
      // First: auto-mark any un-flagged incident that now matches a suppression rule
      for (const inc of all) {
        if (!inc.false_positive && isSuppressed(inc.rule_id, inc.host || '', inc.container || '')) {
          inc.status         = 'false_positive';
          inc.false_positive = true;
          inc.fp_reason      = inc.fp_reason || 'Auto-suppressed — matches FP rule';
          inc.updated_at     = Date.now();
        }
      }
      // Exclude all FP incidents and CTI alerts from the active incidents list
      all = all.filter(i =>
        i.status !== 'false_positive' &&
        !i.false_positive &&
        i.category !== 'CTI' &&
        i.rule_id  !== 'PH_RULE_CTI_MATCH'
      );
      if (status) all = all.filter(i => i.status === status);
    }
    if (severity) all = all.filter(i => i.severity === severity);
    if (incCat)   all = all.filter(i => (i.category||'').toLowerCase().includes(incCat));
    if (incHost)  all = all.filter(i => (i.host||'').toLowerCase().includes(incHost) || (i.container||'').toLowerCase().includes(incHost));
    if (search)   all = all.filter(i =>
      (i.title||'').toLowerCase().includes(search) ||
      (i.description||'').toLowerCase().includes(search) ||
      (i.rule_id||'').toLowerCase().includes(search) ||
      (i.host||'').toLowerCase().includes(search) ||
      (i.container||'').toLowerCase().includes(search)
    );
    // Enrich historical incidents with RULE_DEFAULTS fields that may be missing
    const enriched = all.slice(offset, offset + limit).map(inc => {
      if (inc.rule_internal && inc.mitre_tactic) return inc; // already enriched
      const rd = Object.values(RULE_DEFAULTS).find(r => r.id === inc.rule_id || r.internal_id === inc.rule_id);
      if (!rd) return inc;
      return Object.assign({}, inc, {
        rule_internal:   inc.rule_internal   || rd.internal_id || '',
        rule_name:       inc.rule_name       || rd.name        || '',
        mitre:           inc.mitre           || rd.mitre       || '',
        mitre_tactic:    inc.mitre_tactic    || rd.mitre_tactic || '',
        phEventCategory: inc.phEventCategory || rd.phCat       || '',
        phSubCategory:   inc.phSubCategory   || rd.phSub       || '',
      });
    });
    res.writeHead(200, headers);
    res.end(JSON.stringify({
      incidents: enriched,
      total: all.length, limit, offset,
    })); return;
  }

  // GET /api/incidents/:id
  if (req.method === 'GET' && url.match(/^\/api\/incidents\/[^?/]+/)) {
    const id  = url.split('/')[3].split('?')[0];
    const inc = incidentRing.find(i => i.id === id);
    if (!inc) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    res.writeHead(200, headers);
    res.end(JSON.stringify(inc)); return;
  }

  // POST /api/incidents — manual creation
  if (req.method === 'POST' && url === '/api/incidents') {
    const body = await readBody(req);
    if (!body.title) { res.writeHead(400, headers); res.end(JSON.stringify({ error:'title required' })); return; }
    const inc = {
      id:          makeId('inc'),
      title:       body.title,
      description: body.description || '',
      severity:    body.severity || 'medium',
      status:      body.status || 'open',
      category:    body.category || (body.rule_id === 'PH_RULE_CTI_MATCH' ? 'CTI' : 'Manual'),
      rule_id:     body.rule_id || 'manual',
      host:        body.host || '',
      source_ip:   body.source_ip || '',
      user:        body.user || '',
      container:   body.container || '',
      mitre:       body.mitre || '',
      tags:        body.tags || [],
      alert_id:    body.alert_id || '',
      event_id:    body.event_id || '',
      notes:       body.notes || '',
      assigned_to: body.assigned_to || '',
      created_at:  Date.now(),
      updated_at:  Date.now(),
      timestamp:   new Date().toISOString(),
    };
    incidentRing.push(inc);
    if (incidentRing.length > 200) incidentRing.shift();
    appendLine(incidentsFile(), inc);
    wsBroadcast({ type: 'incident', payload: inc, ts: Date.now() });
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, incident: inc })); return;
  }

  // PUT /api/incidents/:id — update status / notes / assignment
  if (req.method === 'PUT' && url.match(/^\/api\/incidents\/[^?/]+/)) {
    const id   = url.split('/')[3].split('?')[0];
    const body = await readBody(req);
    const inc  = incidentRing.find(i => i.id === id);
    if (!inc) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    const allowed = ['status','severity','notes','assigned_to','title','description','category','false_positive','fp_reason'];
    for (const k of allowed) { if (body[k] !== undefined) inc[k] = body[k]; }
    // Restoring from FP: clear FP flags
    if (body.false_positive === false) { inc.false_positive = false; inc.fp_reason = ''; inc.fp_rule = ''; }
    inc.updated_at = Date.now();
    // Persist mutable fields so status survives server restart
    incOverrides[id] = {
      status:        inc.status,
      severity:      inc.severity,
      notes:         inc.notes,
      assigned_to:   inc.assigned_to,
      false_positive:inc.false_positive,
      fp_reason:     inc.fp_reason,
      updated_at:    inc.updated_at,
    };
    saveIncOverrides();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, incident: inc })); return;
  }

  // DELETE /api/incidents/:id
  if (req.method === 'DELETE' && url.match(/^\/api\/incidents\/[^?/]+/)) {
    const id = url.split('/')[3].split('?')[0];
    const idx = incidentRing.findIndex(i => i.id === id);
    if (idx !== -1) incidentRing.splice(idx, 1);
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true })); return;
  }

  // GET /api/fp-suppressions
  if (req.method === 'GET' && url === '/api/fp-suppressions') {
    res.writeHead(200, headers);
    res.end(JSON.stringify({ suppressions: fpSuppressions })); return;
  }

  // POST /api/fp-suppressions — create suppression rule
  if (req.method === 'POST' && url === '/api/fp-suppressions') {
    const body = await readBody(req);
    if (!body.rule_id) { res.writeHead(400, headers); res.end(JSON.stringify({ error:'rule_id required' })); return; }
    const sup = {
      id:         makeId('fp'),
      rule_id:    body.rule_id,
      host:       body.host       || '',
      container:  body.container  || '',
      reason:     body.reason     || '',
      created_at: new Date().toISOString(),
      created_by: body.created_by || 'analyst',
    };
    fpSuppressions.push(sup);
    saveFpSuppressions();
    // Broadcast to all connected clients so their incident lists auto-clear
    wsBroadcast({ type: 'fp_suppressed', payload: { suppression: sup }, ts: Date.now() });
    // Remove open incident for same rule+host if requested
    if (body.close_incident_id) {
      const inc = incidentRing.find(i => i.id === body.close_incident_id);
      if (inc) {
        inc.status         = 'false_positive';
        inc.false_positive = true;
        inc.fp_reason      = sup.reason || 'Marked as false positive';
        inc.fp_rule        = sup.id;
        inc.notes          = (inc.notes ? inc.notes + '\n' : '') + `[FP] ${inc.fp_reason}`;
        inc.updated_at     = Date.now();
      }
    }
    // Also retroactively mark ALL existing open incidents with same rule+host+container as FP
    for (const inc of incidentRing) {
      if (inc.rule_id === sup.rule_id && inc.status !== 'false_positive' &&
          (!sup.host      || (inc.host||'')      === sup.host) &&
          (!sup.container || (inc.container||'') === sup.container)) {
        inc.status         = 'false_positive';
        inc.false_positive = true;
        inc.fp_reason      = inc.fp_reason || sup.reason || 'Marked as false positive';
        inc.fp_rule        = sup.id;
        inc.updated_at     = Date.now();
      }
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, suppression: sup })); return;
  }

  // DELETE /api/fp-suppressions/:id
  if (req.method === 'DELETE' && url.match(/^\/api\/fp-suppressions\/[^?/]+/)) {
    const id  = url.split('/')[3].split('?')[0];
    const idx = fpSuppressions.findIndex(s => s.id === id);
    if (idx !== -1) fpSuppressions.splice(idx, 1);
    saveFpSuppressions();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true })); return;
  }

  // GET /api/hosts — known hosts (SSH collectors + recent event sources)
  if (req.method === 'GET' && url === '/api/hosts') {
    const seen = new Set();
    sshCollectors.forEach(c => { if (c.hostname) seen.add(c.hostname); if (c.host) seen.add(c.host); });
    eventRing.forEach(e => { if (e.host && e.host !== '-' && e.host !== 'localhost') seen.add(e.host); });
    res.writeHead(200, headers);
    res.end(JSON.stringify({ hosts: [...seen].sort() })); return;
  }

  // GET /api/sources — all log sources with status (SSH collectors + local)
  if (req.method === 'GET' && url.startsWith('/api/sources')) {
    const sources = [];
    // SSH collectors
    for (const c of sshCollectors) {
      const hostnames = [...new Set([c.hostname, c.host].filter(Boolean))];
      sources.push({
        id:         c.id,
        type:       'ssh',
        label:      c.hostname || c.host,
        hostnames,
        status:     c.status || 'unknown',
        last_event: c.last_event || null,
        lines_in:   c.lines_in  || 0,
        error:      c.error     || null,
      });
    }
    // Local rsyslog source (any events whose log_source is not an SSH collector)
    const sshHosts = new Set(sshCollectors.flatMap(c => [c.hostname, c.host].filter(Boolean)));
    const localHosts = new Set(
      eventRing.filter(e => e.host && !sshHosts.has(e.host) && !sshHosts.has(e.log_source))
               .map(e => e.host)
    );
    if (localHosts.size) {
      sources.push({
        id:       'local',
        type:     'rsyslog',
        label:    'Local (rsyslog)',
        hostnames: [...localHosts],
        status:   'online',
        last_event: null,
        lines_in: eventRing.filter(e => localHosts.has(e.host)).length,
        error:    null,
      });
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify({ sources })); return;
  }

  // ── Prometheus target management ───────────────────────────────────────────
  // GET /api/monitoring/targets — read current node targets from hosts.yml
  if (req.method === 'GET' && url === '/api/monitoring/targets') {
    const hostsFile = require('path').join(__dirname, '../../monitoring/prometheus/targets/hosts.yml');
    try {
      const raw = require('fs').readFileSync(hostsFile, 'utf8');
      // Parse YAML target blocks (simple regex, enough for our format)
      const targets = [];
      const blocks = raw.split(/^- targets:/m).slice(1);
      for (const block of blocks) {
        const tMatch  = block.match(/"([^"]+)"/);
        const hMatch  = block.match(/host:\s*"([^"]+)"/);
        const eMatch  = block.match(/environment:\s*"([^"]+)"/);
        const cMatch  = block.match(/cloud:\s*"([^"]+)"/);
        if (tMatch) targets.push({
          target: tMatch[1],
          host:   hMatch?.[1] || tMatch[1].split(':')[0],
          environment: eMatch?.[1] || 'unknown',
          cloud:  cMatch?.[1] || 'unknown',
        });
      }
      res.writeHead(200, headers);
      res.end(JSON.stringify({ targets })); return;
    } catch(e) {
      res.writeHead(500, headers);
      res.end(JSON.stringify({ error: e.message })); return;
    }
  }

  // POST /api/monitoring/targets — add a server to prometheus hosts.yml
  if (req.method === 'POST' && url === '/api/monitoring/targets') {
    const body = await readBody(req);
    if (!body.target) { res.writeHead(400, headers); res.end(JSON.stringify({error:'target required'})); return; }
    const hostsFile = require('path').join(__dirname, '../../monitoring/prometheus/targets/hosts.yml');
    try {
      const existing = require('fs').readFileSync(hostsFile, 'utf8');
      if (existing.includes('"' + body.target + '"')) {
        res.writeHead(409, headers); res.end(JSON.stringify({error:'target already exists'})); return;
      }
      const entry = `\n- targets: ["${body.target}"]\n  labels:\n    host: "${body.host || body.target.split(':')[0]}"\n    environment: "${body.environment || 'production'}"\n    cloud: "${body.cloud || 'remote'}"\n`;
      require('fs').appendFileSync(hostsFile, entry);
      res.writeHead(200, headers);
      res.end(JSON.stringify({ ok: true, target: body.target })); return;
    } catch(e) {
      res.writeHead(500, headers);
      res.end(JSON.stringify({ error: e.message })); return;
    }
  }

  // DELETE /api/monitoring/targets — remove a server from prometheus hosts.yml
  if (req.method === 'DELETE' && url.startsWith('/api/monitoring/targets/')) {
    const target = decodeURIComponent(url.slice('/api/monitoring/targets/'.length));
    const hostsFile = require('path').join(__dirname, '../../monitoring/prometheus/targets/hosts.yml');
    try {
      let raw = require('fs').readFileSync(hostsFile, 'utf8');
      // Remove the block that contains this target
      raw = raw.replace(new RegExp(`\\n- targets: \\["${target.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')}"\\][\\s\\S]*?(?=\\n- targets:|$)`, 'g'), '');
      require('fs').writeFileSync(hostsFile, raw);
      res.writeHead(200, headers);
      res.end(JSON.stringify({ ok: true })); return;
    } catch(e) {
      res.writeHead(500, headers);
      res.end(JSON.stringify({ error: e.message })); return;
    }
  }

  // GET /api/ssh-collectors
  if (req.method === 'GET' && url === '/api/ssh-collectors') {
    res.writeHead(200, headers);
    res.end(JSON.stringify({ collectors: sshCollectors })); return;
  }

  // POST /api/ssh-collectors — add a new SSH log source
  if (req.method === 'POST' && url === '/api/ssh-collectors') {
    const body = await readBody(req);
    if (!body.host || !body.user) {
      res.writeHead(400, headers); res.end(JSON.stringify({ error:'host and user required' })); return;
    }
    const cfg = {
      id:             makeSSHId(),
      host:           body.host,
      user:           body.user,
      hostname:       body.hostname || body.host,
      key_path:       body.key_path || null,
      log_files:      body.log_files || ['/var/log/syslog','/var/log/auth.log','/var/log/kern.log','/var/log/fail2ban.log','/var/log/dpkg.log','/var/log/ufw.log','/var/log/cron.log'],
      docker_enabled: body.docker_enabled !== false,
      enabled:        true,
      status:         'pending',
      lines_in:       0,
      created_at:     new Date().toISOString(),
      last_event:     null,
      error:          null,
    };
    sshCollectors.push(cfg);
    saveSSHCollectors();
    startSSHCollector(cfg);
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, collector: cfg })); return;
  }

  // GET /api/ssh-collectors/:id/metrics — read-only SSH system metrics
  // Runs: /proc/stat (×2 with 1s sleep for CPU delta), /proc/meminfo, df -P, /proc/loadavg,
  //       /proc/uptime, ps -e count, who count, uname -sr.
  // Zero writes, zero installs, zero service changes on the remote server.
  if (req.method === 'GET' && url.match(/^\/api\/ssh-collectors\/[^/]+\/metrics/)) {
    const id  = url.split('/')[3];
    const cfg = sshCollectors.find(c => c.id === id);
    if (!cfg) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }

    // Cache 30s to avoid hammering the remote server
    const now = Date.now();
    const cached = (global._sshMetricsCache || {})[id];
    if (cached && now - cached.ts < 30000) {
      res.writeHead(200, headers); res.end(JSON.stringify(cached.data)); return;
    }

    // Single SSH command — all read-only, no writes to remote
    const cmd = [
      "printf 'UPTIME:'; cat /proc/uptime;",
      "printf 'MEM:'; grep -E '^(MemTotal|MemAvailable|SwapTotal|SwapFree):' /proc/meminfo | tr '\\n' ' '; printf '\\n';",
      "printf 'DISK:'; df -P / 2>/dev/null | tail -1;",
      "printf 'LOAD:'; cat /proc/loadavg;",
      "printf 'PROCS:'; ps -e 2>/dev/null | tail -n +2 | wc -l;",
      "printf 'USERS:'; who 2>/dev/null | wc -l;",
      "printf 'OS:'; uname -sr;",
      "printf 'CPU1:'; awk '/^cpu /{for(i=2;i<=NF;i++)t+=$i;print t,$5;exit}' /proc/stat;",
      "sleep 1;",
      "printf 'CPU2:'; awk '/^cpu /{for(i=2;i<=NF;i++)t+=$i;print t,$5;exit}' /proc/stat;",
      "printf 'NETDEV:'; cat /proc/net/dev | awk 'NR>2 && !/lo/{printf \"%s %s %s\\n\",$1,$2,$10}';",
    ].join(' ');

    try {
      const output = await new Promise((resolve, reject) => {
        const proc = spawn('ssh', [
          '-o','StrictHostKeyChecking=no','-o','BatchMode=yes','-o','ConnectTimeout=10',
          '-o','TCPKeepAlive=yes','-o','ServerAliveInterval=55','-o','ServerAliveCountMax=2',
          `${cfg.user}@${cfg.host}`, cmd,
        ], { stdio:['ignore','pipe','pipe'] });
        let out = '';
        proc.stdout.on('data', d => { out += d.toString(); });
        proc.on('close', () => resolve(out));
        proc.on('error', reject);
        setTimeout(() => { try { proc.kill(); } catch {} reject(new Error('ssh timeout')); }, 15000);
      });

      // ── Parse output ──────────────────────────────────────────────────────
      const lines = output.split('\n');
      const get = prefix => (lines.find(l => l.startsWith(prefix)) || '').slice(prefix.length).trim();

      // CPU delta
      const c1 = get('CPU1:').split(' ').map(Number);
      const c2 = get('CPU2:').split(' ').map(Number);
      const cpu = (c1.length >= 2 && c2.length >= 2 && c2[0] > c1[0])
        ? Math.max(0, (1 - (c2[1] - c1[1]) / (c2[0] - c1[0])) * 100) : null;

      // Memory
      const memLine = get('MEM:');
      const memTotal = parseInt((memLine.match(/MemTotal:\s*(\d+)/) || [])[1]);
      const memAvail = parseInt((memLine.match(/MemAvailable:\s*(\d+)/) || [])[1]);
      const swapTotal = parseInt((memLine.match(/SwapTotal:\s*(\d+)/) || [])[1]) || 0;
      const swapFree  = parseInt((memLine.match(/SwapFree:\s*(\d+)/) || [])[1]) || 0;
      const mem     = (memTotal && memAvail != null) ? (1 - memAvail / memTotal) * 100 : null;
      const memUsedMB  = memTotal ? Math.round((memTotal - memAvail) / 1024) : null;
      const memTotalMB = memTotal ? Math.round(memTotal / 1024) : null;
      const swapPct = swapTotal ? ((swapTotal - swapFree) / swapTotal) * 100 : 0;

      // Disk
      const dp = get('DISK:').split(/\s+/);
      const disk      = dp[4] ? parseInt(dp[4]) : null;
      const diskUsed  = dp[2] || null;
      const diskTotal = dp[1] || null;
      const diskAvail = dp[3] || null;

      // Load
      const lp    = get('LOAD:').split(' ');
      const load1 = parseFloat(lp[0]) || null;
      const load5 = parseFloat(lp[1]) || null;

      // Uptime
      const uptimeSecs = parseFloat(get('UPTIME:').split(' ')[0]) || null;
      const uptimeDays = uptimeSecs ? uptimeSecs / 86400 : null;

      // Procs / users / OS
      const procs = parseInt(get('PROCS:')) || null;
      const users = parseInt(get('USERS:')) || null;
      const os    = get('OS:');

      // Network interfaces
      const netIfaces = lines
        .filter(l => l.startsWith('NETDEV:'))
        .map(l => {
          const p = l.slice('NETDEV:'.length).trim().split(' ');
          return { iface: p[0]?.replace(':',''), rxBytes: parseInt(p[1])||0, txBytes: parseInt(p[2])||0 };
        });

      const data = {
        ok: true, id, host: cfg.host, label: cfg.hostname || cfg.host,
        cpu, mem, memUsedMB, memTotalMB, swapPct,
        disk, diskUsed, diskTotal, diskAvail,
        load1, load5, uptimeDays, procs, users, os, netIfaces,
        collectedAt: Date.now(),
      };

      if (!global._sshMetricsCache) global._sshMetricsCache = {};
      global._sshMetricsCache[id] = { ts: now, data };

      res.writeHead(200, headers); res.end(JSON.stringify(data)); return;
    } catch (e) {
      const data = { ok: false, id, host: cfg.host, label: cfg.hostname || cfg.host, error: e.message };
      res.writeHead(200, headers); res.end(JSON.stringify(data)); return;
    }
  }

  // GET /api/ssh-collectors/:id/containers — live docker ps via SSH
  if (req.method === 'GET' && url.match(/^\/api\/ssh-collectors\/[^/]+\/containers/)) {
    const id  = url.split('/')[3];
    const cfg = sshCollectors.find(c => c.id === id);
    if (!cfg) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    try {
      const result = await new Promise((resolve, reject) => {
        const proc = spawn('ssh', [
          '-o','StrictHostKeyChecking=no','-o','BatchMode=yes','-o','ConnectTimeout=10',
          '-o','TCPKeepAlive=yes','-o','ServerAliveInterval=55','-o','ServerAliveCountMax=2',
          `${cfg.user}@${cfg.host}`,
          'docker ps --format "{{.Names}}\\t{{.Image}}\\t{{.Status}}\\t{{.Ports}}" 2>/dev/null',
        ], { stdio:['ignore','pipe','pipe'] });
        let out = '';
        proc.stdout.on('data', d => { out += d.toString(); });
        proc.on('close', () => {
          const containers = out.trim().split('\n').filter(Boolean).map(line => {
            const [name, image, status, ports] = line.split('\t');
            return { name, image, status, ports: ports||'' };
          });
          resolve(containers);
        });
        proc.on('error', reject);
        setTimeout(() => { try { proc.kill(); } catch {} reject(new Error('timeout')); }, 12000);
      });
      res.writeHead(200, headers);
      res.end(JSON.stringify({ containers: result })); return;
    } catch (e) {
      res.writeHead(200, headers);
      res.end(JSON.stringify({ containers: [], error: e.message })); return;
    }
  }

  // PATCH /api/ssh-collectors/:id — enable/disable
  if (req.method === 'PATCH' && url.startsWith('/api/ssh-collectors/')) {
    const id   = url.split('/')[3];
    const body = await readBody(req);
    const cfg  = sshCollectors.find(c => c.id === id);
    if (!cfg) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    if (body.enabled === false) {
      cfg.enabled = false;
      stopSSHCollector(id);
    } else if (body.enabled === true) {
      cfg.enabled = true;
      startSSHCollector(cfg);
    }
    saveSSHCollectors();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true, collector: cfg })); return;
  }

  // DELETE /api/ssh-collectors/:id
  if (req.method === 'DELETE' && url.startsWith('/api/ssh-collectors/')) {
    const id = url.split('/')[3];
    stopSSHCollector(id);
    sshCollectors = sshCollectors.filter(c => c.id !== id);
    saveSSHCollectors();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok:true })); return;
  }

  // ── Tickets API ────────────────────────────────────────────────────────────
  // GET /api/tickets
  if (req.method === 'GET' && url.startsWith('/api/tickets') && !url.match(/\/api\/tickets\/.+/)) {
    const p      = new URLSearchParams(url.includes('?') ? url.split('?')[1] : '');
    const status = p.get('status') || '';
    const prio   = p.get('priority') || '';
    const search = (p.get('search') || '').toLowerCase();
    const limit  = Math.min(parseInt(p.get('limit') || '50'), 200);
    const offset = parseInt(p.get('offset') || '0');
    let all = [...ticketStore];
    all.sort((a, b) => b.created_at - a.created_at);
    if (status) all = all.filter(t => t.status === status);
    if (prio)   all = all.filter(t => t.priority === prio);
    if (search) all = all.filter(t =>
      t.title.toLowerCase().includes(search) ||
      (t.description || '').toLowerCase().includes(search) ||
      t.id.toLowerCase().includes(search) ||
      (t.assignee || '').toLowerCase().includes(search)
    );
    const total = all.length;
    res.writeHead(200, headers);
    res.end(JSON.stringify({ tickets: all.slice(offset, offset + limit), total })); return;
  }

  // GET /api/tickets/:id
  if (req.method === 'GET' && url.match(/^\/api\/tickets\/[^?/]+(\?.*)?$/)) {
    const tid = url.split('/')[3].split('?')[0];
    const t   = ticketStore.find(x => x.id === tid);
    if (!t) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    res.writeHead(200, headers); res.end(JSON.stringify(t)); return;
  }

  // POST /api/tickets — create
  if (req.method === 'POST' && url === '/api/tickets') {
    const body = await readBody(req);
    if (!body.title) { res.writeHead(400, headers); res.end(JSON.stringify({ error:'title required' })); return; }
    const SLA_HRS = { critical: 4, high: 8, medium: 24, low: 72 };
    const prio = body.priority || 'medium';
    const now  = Date.now();
    const t = {
      id:           nextTicketId(),
      title:        body.title,
      description:  body.description || '',
      status:       'open',
      priority:     prio,
      category:     body.category || 'security',
      assignee:     body.assignee || '',
      created_by:   body.created_by || 'System',
      incident_id:  body.incident_id || '',
      tags:         body.tags || [],
      created_at:   now,
      updated_at:   now,
      resolved_at:  null,
      closed_at:    null,
      sla_deadline: now + (SLA_HRS[prio] || 24) * 3600000,
      escalation_tier:   0,
      escalated_to:      '',
      escalation_reason: '',
      resolution:        '',
      resolution_notes:  '',
      comments: [{
        id:     'c0',
        type:   'created',
        author: body.created_by || 'System',
        text:   `Ticket created${body.incident_id ? ` from incident ${body.incident_id}` : ''}.`,
        ts:     now,
      }],
    };
    ticketStore.unshift(t);
    saveTickets();
    wsBroadcast({ type: 'ticket', payload: t });
    res.writeHead(201, headers); res.end(JSON.stringify(t)); return;
  }

  // PUT /api/tickets/:id — update status / fields / assignment
  if (req.method === 'PUT' && url.match(/^\/api\/tickets\/[^?/]+(\?.*)?$/)) {
    const tid  = url.split('/')[3].split('?')[0];
    const t    = ticketStore.find(x => x.id === tid);
    if (!t) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    const body = await readBody(req);
    const now  = Date.now();
    const prevStatus = t.status;

    const allowed = ['title','description','priority','category','assignee','tags','resolution','resolution_notes'];
    for (const k of allowed) { if (body[k] !== undefined) t[k] = body[k]; }

    if (body.status && body.status !== t.status) {
      t.status = body.status;
      if (body.status === 'resolved' && !t.resolved_at) t.resolved_at = now;
      if (body.status === 'closed') {
        t.closed_at   = now;
        if (!t.resolved_at) t.resolved_at = now; // direct close without resolve step
      }
      if (body.status === 'open' || body.status === 'in_progress') {
        t.resolved_at = null; t.closed_at = null;
      }
      t.comments.push({
        id: `c${Date.now()}`, type: 'status_change',
        author: body.actor || 'Analyst',
        text: `Status changed from ${prevStatus} → ${body.status}${body.note ? ': ' + body.note : ''}.`,
        ts: now,
      });
    }

    if (body.action === 'escalate') {
      t.escalation_tier   = (t.escalation_tier || 0) + 1;
      t.escalated_to      = body.escalated_to || 'L3 Security';
      t.escalation_reason = body.escalation_reason || '';
      t.status            = 'escalated';
      t.comments.push({
        id: `c${Date.now()}`, type: 'escalation',
        author: body.actor || 'Analyst',
        text: `Escalated to Tier ${t.escalation_tier} (${t.escalated_to}). Reason: ${t.escalation_reason || 'No reason given'}.`,
        ts: now,
      });
    }

    if (body.action === 'assign') {
      const prev = t.assignee;
      t.assignee = body.assignee || '';
      if (t.status === 'open') t.status = 'in_progress';
      t.comments.push({
        id: `c${Date.now()}`, type: 'assignment',
        author: body.actor || 'Analyst',
        text: `Assigned to ${t.assignee || 'unassigned'} (was: ${prev || 'unassigned'}).`,
        ts: now,
      });
    }

    if (body.comment) {
      t.comments.push({
        id: `c${Date.now()}`, type: 'comment',
        author: body.actor || 'Analyst',
        text: body.comment,
        ts: now,
      });
    }

    t.updated_at = now;
    saveTickets();

    // ── Sync linked incident status ───────────────────────────────────────────
    // When a ticket is resolved or closed, push that status back to the incident
    if (t.incident_id && ['resolved','closed'].includes(t.status)) {
      const linkedInc = incidentRing.find(i => i.id === t.incident_id);
      if (linkedInc && !['false_positive'].includes(linkedInc.status)) {
        linkedInc.status     = t.status;
        linkedInc.updated_at = now;
        incOverrides[t.incident_id] = { ...incOverrides[t.incident_id], status: t.status, updated_at: now };
        saveIncOverrides();
        wsBroadcast({ type: 'incident_update', payload: linkedInc, ts: now });
      }
    }
    // When a ticket is reopened, reopen the incident too
    if (t.incident_id && ['open','in_progress'].includes(t.status)) {
      const linkedInc = incidentRing.find(i => i.id === t.incident_id);
      if (linkedInc && ['resolved','closed'].includes(linkedInc.status)) {
        linkedInc.status     = 'open';
        linkedInc.updated_at = now;
        incOverrides[t.incident_id] = { ...incOverrides[t.incident_id], status: 'open', updated_at: now };
        saveIncOverrides();
        wsBroadcast({ type: 'incident_update', payload: linkedInc, ts: now });
      }
    }

    wsBroadcast({ type: 'ticket_update', payload: t });
    res.writeHead(200, headers); res.end(JSON.stringify(t)); return;
  }

  // DELETE /api/tickets/:id
  if (req.method === 'DELETE' && url.match(/^\/api\/tickets\/[^?/]+(\?.*)?$/)) {
    const tid = url.split('/')[3].split('?')[0];
    const idx = ticketStore.findIndex(x => x.id === tid);
    if (idx === -1) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    ticketStore.splice(idx, 1);
    saveTickets();
    res.writeHead(200, headers); res.end(JSON.stringify({ ok: true })); return;
  }

  // GET /api/threat-intel
  if (req.method === 'GET' && url.startsWith('/api/threat-intel')) {
    const qs     = new URLSearchParams(url.includes('?') ? url.split('?')[1] : '');
    const source = qs.get('source') || '';
    const sev    = qs.get('severity') || '';
    const search = (qs.get('search') || '').toLowerCase();
    const tag    = qs.get('tag') || '';
    const limit  = Math.min(parseInt(qs.get('limit') || '100', 10), 200);
    const offset = parseInt(qs.get('offset') || '0', 10);

    let items = ctiCache.items;
    if (source) items = items.filter(i => i.source_id === source);
    if (sev)    items = items.filter(i => i.severity === sev);
    if (tag)    items = items.filter(i => (i.tags||[]).some(t => t.toLowerCase() === tag.toLowerCase()));
    if (search) items = items.filter(i =>
      (i.title||'').toLowerCase().includes(search) ||
      (i.description||'').toLowerCase().includes(search) ||
      (i.cves||[]).some(c => c.toLowerCase().includes(search))
    );

    const page = items.slice(offset, offset + limit);
    res.writeHead(200, headers);
    res.end(JSON.stringify({
      items:       page,
      total:       items.length,
      sources:     ctiCache.sources,
      lastRefresh: ctiCache.lastRefresh,
      refreshing:  ctiCache.refreshing,
    }));
    return;
  }

  // POST /api/threat-intel/refresh — manual trigger
  if (req.method === 'POST' && url === '/api/threat-intel/refresh') {
    // Force-reset all source lastFetch so everything re-fetches
    Object.values(ctiCache.sources).forEach(s => { s.lastFetch = 0; });
    refreshCTI().catch(e => log.warn('CTI manual refresh error: ' + e.message));
    res.writeHead(202, headers);
    res.end(JSON.stringify({ ok: true, message: 'CTI refresh triggered' }));
    return;
  }

  // ── Firewall Sources CRUD ─────────────────────────────────────────────────
  // GET /api/firewall-sources
  if (req.method === 'GET' && url === '/api/firewall-sources') {
    res.writeHead(200, headers);
    res.end(JSON.stringify({ sources: fwSources }));
    return;
  }

  // POST /api/firewall-sources
  if (req.method === 'POST' && url === '/api/firewall-sources') {
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      try {
        const d = JSON.parse(body);
        if (!d.ip) { res.writeHead(400, headers); res.end(JSON.stringify({ error:'ip required' })); return; }
        // Prevent duplicate IPs
        if (fwSources.find(f => f.ip === d.ip)) {
          res.writeHead(409, headers);
          res.end(JSON.stringify({ error:'IP already registered' }));
          return;
        }
        const entry = {
          id:       'fw-' + Date.now().toString(36),
          ip:       d.ip.trim(),
          name:     (d.name || d.ip).trim(),
          type:     d.type || 'fortigate',
          enabled:  d.enabled !== false,
          added_at: new Date().toISOString(),
        };
        fwSources.push(entry);
        saveFwSources();
        res.writeHead(201, headers);
        res.end(JSON.stringify({ ok: true, source: entry }));
      } catch { res.writeHead(400, headers); res.end(JSON.stringify({ error:'Invalid JSON' })); }
    });
    return;
  }

  // PUT /api/firewall-sources/:id
  if (req.method === 'PUT' && url.startsWith('/api/firewall-sources/')) {
    const fwId = url.split('/')[3];
    let body = '';
    req.on('data', c => { body += c; });
    req.on('end', () => {
      try {
        const d   = JSON.parse(body);
        const idx = fwSources.findIndex(f => f.id === fwId);
        if (idx === -1) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
        fwSources[idx] = { ...fwSources[idx], ...d, id: fwId };
        saveFwSources();
        res.writeHead(200, headers);
        res.end(JSON.stringify({ ok: true, source: fwSources[idx] }));
      } catch { res.writeHead(400, headers); res.end(JSON.stringify({ error:'Invalid JSON' })); }
    });
    return;
  }

  // DELETE /api/firewall-sources/:id
  if (req.method === 'DELETE' && url.startsWith('/api/firewall-sources/')) {
    const fwId = url.split('/')[3];
    const idx  = fwSources.findIndex(f => f.id === fwId);
    if (idx === -1) { res.writeHead(404, headers); res.end(JSON.stringify({ error:'Not found' })); return; }
    fwSources.splice(idx, 1);
    saveFwSources();
    res.writeHead(200, headers);
    res.end(JSON.stringify({ ok: true }));
    return;
  }

  res.writeHead(404, headers);
  res.end(JSON.stringify({ error:'Not found' }));
});

// ── WebSocket upgrade ─────────────────────────────────────────────────────────
const wss = new WebSocketServer({ server: httpServer });

wss.on('connection', ws => {
  wsClients.add(ws);

  // Send initial state
  ws.send(JSON.stringify({
    type: 'init',
    payload: {
      stats:   buildStats(),
      recent:  eventRing.slice(-100),
      alerts:  alertRing.slice(-20),
      agents:  [...agents.values()],
      config:  { retention_days: CONFIG.retention_days, syslog_port: CONFIG.syslog_port },
    },
    ts: Date.now(),
  }));

  ws.on('close', () => wsClients.delete(ws));
  ws.on('error', () => wsClients.delete(ws));

  // Ping to keep alive
  const ping = setInterval(() => {
    if (ws.readyState === 1) ws.ping();
    else { clearInterval(ping); wsClients.delete(ws); }
  }, 30000);
});

// ── Syslog TCP server ─────────────────────────────────────────────────────────
const tcpClients = new Map();

const tcpServer = net.createServer(socket => {
  tcpClients.set(socket, '');
  const tcpSenderIp = socket.remoteAddress || '';

  socket.on('data', chunk => {
    let buf = (tcpClients.get(socket) || '') + chunk.toString('utf8', 0, Math.min(chunk.length, 65536));
    let nl;
    let count = 0;
    while ((nl = buf.indexOf('\n')) >= 0 && count < 200) {
      const line = buf.slice(0, nl).replace(/\r$/, '').trim();
      buf = buf.slice(nl + 1);
      if (line.length > 3) {
        try {
          const fwEv = parseFirewallSyslog(line, tcpSenderIp);
          if (fwEv) {
            ingestEvent(fwEv);
            const alert = correlateFwEvent(fwEv);
            if (alert) ingestEvent(alert);
          } else {
            ingestEvent(parseSyslog(line));
          }
        } catch(e) { log.warn('Parse error:', e.message); }
      }
      count++;
    }
    // Guard against buffer explosion from a bad client
    tcpClients.set(socket, buf.length > 65536 ? '' : buf);
  });

  socket.on('close', () => tcpClients.delete(socket));
  socket.on('error', () => { tcpClients.delete(socket); });
});

// ── Syslog UDP server ─────────────────────────────────────────────────────────
const udpServer = dgram.createSocket('udp4');

udpServer.on('message', (msg, rinfo) => {
  const line     = msg.toString('utf8', 0, Math.min(msg.length, 65536)).trim();
  const senderIp = rinfo ? rinfo.address : '';
  if (line.length > 3) {
    try {
      // Try firewall parsers first; fall back to generic syslog
      const fwEv = parseFirewallSyslog(line, senderIp);
      if (fwEv) {
        ingestEvent(fwEv);
        const alert = correlateFwEvent(fwEv);
        if (alert) ingestEvent(alert);
      } else {
        ingestEvent(parseSyslog(line));
      }
    } catch {}
  }
});

// ── Broadcast stats every 5 seconds ──────────────────────────────────────────
setInterval(() => {
  if (wsClients.size > 0) {
    wsBroadcast({ type:'stats', payload: buildStats(), ts: Date.now() });
  }
}, 5000);

// ── Daily midnight reset + cleanup ───────────────────────────────────────────
function scheduleMidnightReset() {
  const now  = new Date();
  const next = new Date(now);
  next.setDate(next.getDate() + 1);
  next.setHours(0, 0, 5, 0);
  const msUntil = next.getTime() - now.getTime();
  setTimeout(() => {
    log.info('Midnight reset — rotating stats');
    statsPrev = { ...statsToday };
    statsToday = newDayStats();
    cleanupOldFiles();
    scheduleMidnightReset();
  }, msUntil);
}

// ── Agent offline detection ───────────────────────────────────────────────────
setInterval(() => {
  const now = Date.now();
  for (const [id, agent] of agents) {
    const wasOnline = agent.status === 'online';
    agent.status = now - agent.lastSeen < 90000 ? 'online' : 'offline';
    if (wasOnline && agent.status === 'offline') {
      wsBroadcast({ type:'agent_update', payload: agent, ts: now });
      log.warn(`Agent went offline: ${agent.name || id}`);
    }
  }
}, 30000);

// ── Bootstrap ─────────────────────────────────────────────────────────────────
function start() {
  loadAgents();
  loadSSHCollectors();
  cleanupOldFiles();
  scheduleMidnightReset();

  // Rebuild today's stats from today's events file
  log.info('Loading today\'s events into memory...');
  const todayEvts = readDayFile(eventsFile());
  let loaded = 0;
  for (let ev of todayEvts) {
    // Reclassify events stored with old generic type from SSH sources
    if (ev.log_source && ev.log_source.startsWith('ssh:') && ev.event_type === 'System Log') {
      const proc = (ev.process || '').toLowerCase();
      const msg  = (ev.message || ev.raw_log || '').toLowerCase();
      if (proc === 'dockerd' || proc === 'containerd') {
        if (/restart/i.test(msg))                                          ev = { ...ev, event_type: 'Docker Container Restart', severity: 'high' };
        else if (/shim disconnect|cleaning up dead|task.delete/i.test(msg)) ev = { ...ev, event_type: 'Docker Container Crash', severity: 'high' };
        else if (/start|creat/i.test(msg))                                 ev = { ...ev, event_type: 'Docker Container Start' };
        else if (/stop|kill|remov/i.test(msg))                             ev = { ...ev, event_type: 'Docker Container Stop' };
        else if (/error|fail/i.test(msg))                                  ev = { ...ev, event_type: 'Docker Error', severity: 'high' };
        else                                                                ev = { ...ev, event_type: 'Docker Event' };
      } else if (proc === 'systemd' && /docker/i.test(msg)) {
        ev = { ...ev, event_type: 'Docker Event' };
      } else if (proc === 'kernel') {
        if (/apparmor.*denied/i.test(msg))     ev = { ...ev, event_type: 'AppArmor Denial', severity: 'high' };
        else if (/oom.kill|out of memory/i.test(msg)) ev = { ...ev, event_type: 'OOM Kill', severity: 'critical' };
        else if (/segfault/i.test(msg))        ev = { ...ev, event_type: 'Segfault', severity: 'critical' };
        else if (/audit/i.test(msg))           ev = { ...ev, event_type: 'Audit Event' };
      } else if (proc === 'tailscaled') {
        ev = { ...ev, event_type: 'Network Event' };
      } else if (/error|fail/i.test(msg)) {
        ev = { ...ev, event_type: 'System Error' };
      }
    }
    eventRing.push(ev);
    statsToday.total++;
    statsToday.bySeverity[ev.severity] = (statsToday.bySeverity[ev.severity] || 0) + 1;
    statsToday.bySource[ev.process]    = (statsToday.bySource[ev.process]    || 0) + 1;
    statsToday.byEventType[ev.event_type] = (statsToday.byEventType[ev.event_type] || 0) + 1;
    const hourKey = ev.timestamp ? new Date(ev.timestamp).toISOString().slice(0,13) : '';
    if (hourKey) statsToday.hourly[hourKey] = (statsToday.hourly[hourKey] || 0) + 1;
    loaded++;
    if (eventRing.length > CONFIG.max_memory_events) eventRing.shift();
  }
  log.info(`Loaded ${loaded} events from today's log`);

  // Load false-positive suppressions
  loadFpSuppressions();
  loadTickets();
  log.info(`Loaded ${fpSuppressions.length} FP suppression rule(s)`);

  // Load today's + yesterday's incidents — apply persisted status overrides
  const datesToLoad = [todayStr()];
  // Also load yesterday so "Last 24h" view is populated on fresh start
  const yest = new Date(); yest.setDate(yest.getDate() - 1);
  datesToLoad.push(`${yest.getFullYear()}-${String(yest.getMonth()+1).padStart(2,'0')}-${String(yest.getDate()).padStart(2,'0')}`);

  let loadedCount = 0;
  for (const date of datesToLoad) {
    const dayInc = readDayFile(incidentsFile(date));
    dayInc.forEach(i => {
      applyIncOverride(i); // restore persisted status/notes/assignment
      if (!i.false_positive && isSuppressed(i.rule_id, i.host || '', i.container || '')) {
        i.status         = 'false_positive';
        i.false_positive = true;
        i.fp_reason      = i.fp_reason || 'Auto-suppressed — matches FP rule';
      }
      // Avoid duplicates if same incident appears in both day files
      if (!incidentRing.find(x => x.id === i.id)) incidentRing.push(i);
      loadedCount++;
    });
  }
  log.info(`Loaded ${loadedCount} incidents (today + yesterday) with ${Object.keys(incOverrides).length} status override(s)`);

  // Load today's alerts from disk, then replay any events that didn't produce alerts
  const todayAlerts = readDayFile(alertsFile());
  todayAlerts.forEach(a => alertRing.push(a));

  // If no alerts on disk, replay events through correlation to rebuild alertRing
  if (alertRing.length === 0 && eventRing.length > 0) {
    log.info(`Replaying ${eventRing.length} events through correlation engine…`);
    let replayed = 0;
    for (const ev of eventRing) {
      const alert = runCorrelation(ev);
      if (alert) {
        alertRing.push(alert);
        if (alertRing.length > 500) alertRing.shift();
        appendLine(alertsFile(), alert);
        replayed++;
      }
    }
    if (replayed > 0) log.info(`Correlation replay produced ${replayed} alerts`);
  }

  // HTTP + WebSocket
  httpServer.on('error', e => {
    if (e.code === 'EADDRINUSE') {
      log.error(`Port ${CONFIG.port} is already in use.`);
      log.error(`Run: kill -9 $(lsof -ti :${CONFIG.port}) then restart.`);
    } else {
      log.error('HTTP server error:', e.message);
    }
    process.exit(1);
  });
  httpServer.listen(CONFIG.port, () => {
    log.ok(`HTTP/WS server  → http://localhost:${CONFIG.port}`);
  });

  // Syslog TCP
  tcpServer.listen(CONFIG.syslog_port, '0.0.0.0', () => {
    log.ok(`Syslog TCP      → 0.0.0.0:${CONFIG.syslog_port}`);
  });
  tcpServer.on('error', e => log.error('Syslog TCP error:', e.message));

  // Syslog UDP
  udpServer.bind(CONFIG.syslog_port, '0.0.0.0', () => {
    log.ok(`Syslog UDP      → 0.0.0.0:${CONFIG.syslog_port}`);
  });
  udpServer.on('error', e => log.error('Syslog UDP error:', e.message));

  // Start saved SSH collectors (deferred slightly so ports are up first)
  if (sshCollectors.length > 0) {
    setTimeout(() => {
      sshCollectors.filter(c => c.enabled !== false).forEach(c => startSSHCollector(c));
      log.ok(`SSH collectors  → ${sshCollectors.length} source(s) starting`);
    }, 2000);
  }

  console.log('\n' + C.cyan + '━'.repeat(55) + C.reset);
  console.log(C.green + '  FortiSIEM Collector Server running' + C.reset);
  console.log(C.cyan  + '━'.repeat(55) + C.reset);
  console.log(`  Dashboard  →  open index.html in your browser`);
  console.log(`  API key    →  ${CONFIG.api_key}`);
  console.log(`  Retention  →  ${CONFIG.retention_days} days`);
  console.log(C.yellow + `\n  rsyslog config: copy agents/linux/rsyslog.conf` + C.reset);
  console.log(C.yellow + `  to /etc/rsyslog.d/99-fortisiem.conf then:` + C.reset);
  console.log(C.yellow + `  sudo systemctl restart rsyslog\n` + C.reset);
}

start();
