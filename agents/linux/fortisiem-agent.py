#!/usr/bin/env python3
"""
FortiSIEM Pro — Linux Log Collection Agent
==========================================
Collects logs from files, journald, and system sources.
Parses and ships them to the FortiSIEM collector server.

Usage:
    python3 fortisiem-agent.py [--config /path/to/config.json]

Requirements:
    Python 3.7+ (standard library only)
"""

import argparse
import json
import logging
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
import urllib.request
import urllib.error
from collections import deque
from datetime import datetime, timezone
from pathlib import Path

# ── Bootstrap ─────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
)
log = logging.getLogger('fortisiem-agent')

VERSION = '1.0.0'

# ── Severity helpers ──────────────────────────────────────
SYSLOG_SEV = {
    0:'critical', 1:'critical', 2:'critical',
    3:'high', 4:'medium', 5:'medium', 6:'low', 7:'info',
}

def map_severity(text):
    t = (text or '').lower()
    if any(k in t for k in ('emerg','alert','crit','critical','fatal','panic')): return 'critical'
    if any(k in t for k in ('err','error','fail','denied','reject')): return 'high'
    if any(k in t for k in ('warn','warning','notice')): return 'medium'
    if any(k in t for k in ('info','success','accept','open')): return 'low'
    return 'info'

# ── Log Parsers ────────────────────────────────────────────
class Parsers:
    # Syslog RFC3164: "Jan 12 14:23:45 hostname process[pid]: message"
    RE_SYSLOG = re.compile(
        r'^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<time>\d+:\d+:\d+)\s+'
        r'(?P<host>\S+)\s+(?P<proc>[^\[:]+)(?:\[(?P<pid>\d+)\])?\s*:\s*(?P<msg>.+)$'
    )
    # RFC5424: "<PRI>1 2024-01-12T14:23:45+00:00 host proc pid msgid msg"
    RE_SYSLOG5424 = re.compile(
        r'^<(?P<pri>\d+)>1\s+(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<proc>\S+)\s+(?P<pid>\S+)\s+\S+\s+(?P<msg>.+)$'
    )
    # SSH auth patterns
    RE_SSH_FAIL  = re.compile(r'Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)')
    RE_SSH_OK    = re.compile(r'Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)')
    RE_INVALID   = re.compile(r'Invalid user (?P<user>\S+) from (?P<ip>\S+)')
    RE_DISCONNECT= re.compile(r'Disconnected from (?:invalid user )?(?P<user>\S+)?\s*(?P<ip>\d+\.\d+\.\d+\.\d+)')
    RE_BRUTE     = re.compile(r'message repeated (?P<count>\d+) times')
    RE_SUDO      = re.compile(r'(?P<user>\S+)\s*:\s*TTY=\S+\s*;\s*PWD=\S+\s*;\s*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)')
    RE_USERADD   = re.compile(r'new user: name=(?P<user>\S+)')
    RE_USERDEL   = re.compile(r'delete user (?P<user>[\'"]?(\S+)[\'"]?)')
    RE_PAM       = re.compile(r'pam_unix\((?P<svc>[^:]+):(?P<action>[^)]+)\):\s*(?P<msg>.+)')
    # Nginx access: 1.2.3.4 - user [12/Jan/2024:14:23:45 +0000] "GET /path HTTP/1.1" 200 1234
    RE_NGINX     = re.compile(
        r'^(?P<ip>\S+)\s+-\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
        r'"(?P<method>\S+)\s+(?P<path>\S+)\s+(?P<proto>[^"]+)"\s+(?P<code>\d+)\s+(?P<size>\d+)'
    )
    # Auditd: type=SYSCALL msg=audit(1705067025.123:456): arch=c000003e syscall=59 ...
    RE_AUDIT     = re.compile(r'type=(?P<type>\S+) msg=audit\((?P<ts>[^)]+)\): (?P<fields>.+)')
    # UFW: "... [UFW BLOCK] IN=eth0 OUT= ... SRC=1.2.3.4 DST=5.6.7.8 ... PROTO=TCP SPT=12345 DPT=22"
    RE_UFW       = re.compile(r'\[UFW (?P<action>\w+)\].*?(?:SRC=(?P<src>[\d.]+))?.*?(?:DST=(?P<dst>[\d.]+))?.*?(?:SPT=(?P<spt>\d+))?.*?(?:DPT=(?P<dpt>\d+))?.*?(?:PROTO=(?P<proto>\S+))?')

    @staticmethod
    def syslog(line, source='syslog'):
        """Parse standard syslog line."""
        m = Parsers.RE_SYSLOG5424.match(line)
        if m:
            pri = int(m.group('pri'))
            sev = SYSLOG_SEV.get(pri & 7, 'info')
            return {
                'timestamp':  m.group('ts'),
                'host':       m.group('host'),
                'process':    m.group('proc'),
                'pid':        m.group('pid') if m.group('pid') != '-' else None,
                'message':    m.group('msg'),
                'severity':   sev,
                'event_type': f"{m.group('proc')} Event",
                'facility':   str(pri >> 3),
                'log_source': source,
                'raw_log':    line,
            }

        m = Parsers.RE_SYSLOG.match(line)
        if m:
            proc = m.group('proc').strip()
            msg  = m.group('msg')
            return {
                'timestamp':  f"{m.group('month')} {m.group('day')} {m.group('time')}",
                'host':       m.group('host'),
                'process':    proc,
                'pid':        m.group('pid'),
                'message':    msg,
                'severity':   map_severity(msg),
                'event_type': f"{proc} Event",
                'log_source': source,
                'raw_log':    line,
            }
        # Fallback
        return { 'message': line, 'severity': 'info', 'event_type': 'Syslog Event',
                 'log_source': source, 'raw_log': line }

    @staticmethod
    def syslog_auth(line, source='auth'):
        """Parse auth.log / secure with enriched event types."""
        base = Parsers.syslog(line, source)
        msg  = base.get('message', '')

        # SSH failures
        m = Parsers.RE_SSH_FAIL.search(msg)
        if m:
            return {**base,
                'event_type': 'Authentication Failure',
                'severity':   'high',
                'user':        m.group('user'),
                'source_ip':   m.group('ip'),
                'source_port': m.group('port'),
                'tags':        ['ssh', 'brute_force_candidate'],
            }

        # SSH success
        m = Parsers.RE_SSH_OK.search(msg)
        if m:
            return {**base,
                'event_type': 'Authentication Success',
                'severity':   'low',
                'user':        m.group('user'),
                'source_ip':   m.group('ip'),
                'source_port': m.group('port'),
                'tags':        ['ssh'],
            }

        # Invalid user
        m = Parsers.RE_INVALID.search(msg)
        if m:
            return {**base,
                'event_type': 'Invalid User Login Attempt',
                'severity':   'high',
                'user':        m.group('user'),
                'source_ip':   m.group('ip'),
                'tags':        ['ssh', 'enumeration'],
            }

        # sudo
        m = Parsers.RE_SUDO.search(msg)
        if m:
            sev = 'critical' if m.group('target') == 'root' else 'medium'
            return {**base,
                'event_type': 'Privilege Use (sudo)',
                'severity':   sev,
                'user':        m.group('user'),
                'message':     f"sudo: {m.group('user')} → {m.group('target')}: {m.group('cmd')[:100]}",
                'tags':        ['sudo', 'privilege_escalation'],
            }

        # User creation
        m = Parsers.RE_USERADD.search(msg)
        if m:
            return {**base,
                'event_type': 'User Account Created',
                'severity':   'medium',
                'user':        m.group('user'),
                'tags':        ['account_management'],
            }

        # User deletion
        m = Parsers.RE_USERDEL.search(msg)
        if m:
            return {**base,
                'event_type': 'User Account Deleted',
                'severity':   'medium',
                'tags':        ['account_management'],
            }

        # PAM
        m = Parsers.RE_PAM.search(msg)
        if m:
            action = m.group('action')
            if 'auth' in action:
                return {**base, 'event_type': f"PAM Auth ({action})", 'severity': map_severity(action)}

        return base

    @staticmethod
    def nginx_access(line, source='nginx'):
        """Parse Nginx/Apache access log."""
        m = Parsers.RE_NGINX.match(line)
        if not m:
            return {'message': line, 'severity': 'info', 'event_type': 'HTTP Request',
                    'log_source': source, 'raw_log': line}
        code = int(m.group('code'))
        sev  = 'critical' if code >= 500 else 'medium' if code >= 400 else 'low'
        return {
            'event_type':  'HTTP Request',
            'severity':     sev,
            'source_ip':    m.group('ip'),
            'user':         m.group('user') if m.group('user') != '-' else '',
            'message':      f"{m.group('method')} {m.group('path')} {code}",
            'dest_port':    443 if 'https' in source else 80,
            'protocol':     'HTTPS' if 'https' in source else 'HTTP',
            'bytes_out':    int(m.group('size')),
            'log_source':   source,
            'raw_log':      line,
            'tags':         ['web', f'http_{code}'],
        }

    @staticmethod
    def journald(entry):
        """Parse systemd journal entry dict."""
        pri  = int(entry.get('PRIORITY', 6))
        msg  = entry.get('MESSAGE', '')
        proc = entry.get('_COMM', entry.get('SYSLOG_IDENTIFIER', 'kernel'))
        ts   = entry.get('__REALTIME_TIMESTAMP', '')
        try:
            ts = datetime.fromtimestamp(int(ts)/1e6, tz=timezone.utc).isoformat()
        except: pass
        return {
            'timestamp':   ts,
            'event_type':  f'{proc} Event',
            'severity':    SYSLOG_SEV.get(pri, 'info'),
            'host':        entry.get('_HOSTNAME', ''),
            'process':     proc,
            'pid':         entry.get('_PID', ''),
            'message':     msg,
            'facility':    entry.get('SYSLOG_FACILITY', ''),
            'log_source':  'journald',
            'raw_log':     msg,
            'tags':        ['journal'],
        }

    @staticmethod
    def auditd(line, source='auditd'):
        """Parse auditd log lines."""
        m = Parsers.RE_AUDIT.match(line)
        if not m:
            return {'message': line, 'severity': 'info', 'event_type': 'Audit Event',
                    'log_source': source, 'raw_log': line}
        atype  = m.group('type')
        fields = dict(re.findall(r'(\w+)=(?:"([^"]*)"|((?:[^ ])+))', m.group('fields')))
        ev = {
            'event_type': f'Audit:{atype}',
            'severity':   'medium',
            'user':       fields.get('uid', fields.get('auid', '')),
            'process':    fields.get('comm', fields.get('exe', '')),
            'pid':        fields.get('pid', ''),
            'message':    f"Audit {atype}: {m.group('fields')[:200]}",
            'log_source': source,
            'raw_log':    line,
        }
        if atype == 'EXECVE': ev['severity'] = 'low'; ev['event_type'] = 'Process Execution'
        if atype == 'SYSCALL' and fields.get('syscall') == '59': ev['event_type'] = 'Process Execution'
        if atype in ('USER_AUTH','USER_LOGIN'): ev['event_type'] = 'Authentication Event'
        if atype == 'USER_CMD': ev['event_type'] = 'Command Execution'; ev['severity'] = 'medium'
        return ev

    @staticmethod
    def ufw(line, source='ufw'):
        """Parse UFW firewall log lines from /var/log/ufw.log."""
        base = Parsers.syslog(line, source)
        msg  = base.get('message', line)
        m    = Parsers.RE_UFW.search(msg)
        if not m:
            return {**base, 'event_type': 'Firewall Event', 'log_source': source}
        action = (m.group('action') or 'EVENT').upper()
        src    = m.group('src') or ''
        dst    = m.group('dst') or ''
        dpt    = m.group('dpt') or ''
        spt    = m.group('spt') or ''
        proto  = (m.group('proto') or '').upper()
        sev    = 'medium' if action == 'BLOCK' else 'low'
        # High severity for blocks on sensitive ports
        if action == 'BLOCK' and dpt in ('22','23','3389','5900','4444','1433','3306','5432'):
            sev = 'high'
        ev_type = f'Firewall {action.capitalize()}'
        return {**base,
            'event_type':  ev_type,
            'severity':    sev,
            'source_ip':   src,
            'dest_ip':     dst,
            'dest_port':   int(dpt) if dpt.isdigit() else None,
            'source_port': int(spt) if spt.isdigit() else None,
            'protocol':    proto,
            'message':     f"UFW {action}: {proto} {src}:{spt} → {dst}:{dpt}",
            'log_source':  source,
            'tags':        ['firewall', f'ufw_{action.lower()}'],
        }

    @staticmethod
    def nginx_error(line, source='nginx_error'):
        """Parse Nginx error log lines."""
        base = Parsers.syslog(line, source)
        msg  = base.get('message', line)
        sev  = 'high' if 'crit' in line or 'emerg' in line or 'alert' in line else \
               'medium' if 'error' in line else 'low'
        return {**base,
            'event_type': 'Web Server Error',
            'severity':   sev,
            'log_source': source,
            'tags':       ['web', 'nginx', 'error'],
        }

    @staticmethod
    def json_log(line, source='json'):
        """Parse JSON-format application logs."""
        try:
            d = json.loads(line)
            return {
                'timestamp':  d.get('timestamp', d.get('time', d.get('@timestamp', ''))),
                'event_type': d.get('event', d.get('type', 'Application Event')),
                'severity':   map_severity(d.get('level', d.get('severity', 'info'))),
                'message':    d.get('message', d.get('msg', str(d)[:200])),
                'user':       d.get('user', d.get('username', '')),
                'source_ip':  d.get('ip', d.get('source_ip', d.get('remote_addr', ''))),
                'log_source': source,
                'raw_log':    line,
            }
        except json.JSONDecodeError:
            return {'message': line, 'severity': 'info', 'event_type': 'Application Event',
                    'log_source': source, 'raw_log': line}


PARSER_MAP = {
    'syslog':       Parsers.syslog,
    'syslog_auth':  Parsers.syslog_auth,
    'nginx_access': Parsers.nginx_access,
    'apache_access':Parsers.nginx_access,
    'nginx_error':  Parsers.nginx_error,
    'ufw':          Parsers.ufw,
    'journald':     Parsers.journald,
    'auditd':       Parsers.auditd,
    'json':         Parsers.json_log,
}

# ── File Tailer ────────────────────────────────────────────
class FileTailer:
    """Tail a file from the end, following rotations."""

    def __init__(self, path, alt_paths=None):
        self.path      = path
        self.alt_paths = alt_paths or []
        self._resolved = None
        self._pos      = 0
        self._inode    = None
        self._fh       = None

    def _resolve(self):
        for p in [self.path] + self.alt_paths:
            if os.path.exists(p):
                return p
        return None

    def _open(self):
        resolved = self._resolve()
        if not resolved:
            return False
        if self._resolved != resolved:
            self._resolved = resolved
            self._pos = 0

        try:
            stat = os.stat(self._resolved)
            if stat.st_ino != self._inode:
                # File rotated
                if self._fh:
                    self._fh.close()
                self._fh    = open(self._resolved, 'r', errors='replace')
                self._inode = stat.st_ino
                self._pos   = max(0, stat.st_size - 4096)  # start near end
                self._fh.seek(self._pos)
            return True
        except (OSError, IOError):
            return False

    def read_new_lines(self):
        """Return new lines since last read."""
        if not self._open():
            return []
        lines = []
        try:
            self._fh.seek(self._pos)
            for raw in self._fh:
                line = raw.rstrip('\n\r')
                if line:
                    lines.append(line)
            self._pos = self._fh.tell()
        except (OSError, IOError) as e:
            log.warning(f"Read error {self._resolved}: {e}")
        return lines


# ── Journald reader ───────────────────────────────────────
class JournaldReader:
    """Read systemd journal entries via journalctl."""

    def __init__(self, units=None, priorities=None):
        self.units      = units or []
        self.priorities = priorities or ['emerg','alert','crit','err','warning']
        self._proc      = None
        self._last_ts   = None

    def start(self):
        cmd = ['journalctl', '-f', '-o', 'json', '--no-pager']
        if self.units:
            for u in self.units:
                cmd += ['-u', u]
        for p in self.priorities:
            cmd += ['-p', p]
        if self._last_ts:
            cmd += ['--since', self._last_ts]
        try:
            self._proc = subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                text=True, bufsize=1,
            )
            log.info(f"journald reader started (priorities: {','.join(self.priorities)})")
            return True
        except FileNotFoundError:
            log.warning("journalctl not found — journal collection disabled")
            return False

    def read_entries(self):
        if not self._proc:
            return []
        entries = []
        try:
            # Non-blocking read
            import select
            rlist, _, _ = select.select([self._proc.stdout], [], [], 0.1)
            if rlist:
                for _ in range(50):  # max 50 entries per poll
                    line = self._proc.stdout.readline()
                    if not line:
                        break
                    try:
                        entry = json.loads(line)
                        entries.append(Parsers.journald(entry))
                        ts = entry.get('__REALTIME_TIMESTAMP')
                        if ts:
                            self._last_ts = datetime.fromtimestamp(
                                int(ts)/1e6, tz=timezone.utc
                            ).strftime('%Y-%m-%d %H:%M:%S')
                    except (json.JSONDecodeError, ValueError):
                        pass
        except Exception as e:
            log.debug(f"journald read error: {e}")
        return entries


# ── HTTP Transport ────────────────────────────────────────
class Sender:
    def __init__(self, cfg):
        self.url     = cfg['server']['url'].rstrip('/')
        self.api_key = cfg['server']['api_key']
        self.timeout = cfg['server'].get('timeout', 10)
        self.agent_id= cfg['agent']['id']
        self._consecutive_errors = 0

    def _headers(self):
        return {
            'Content-Type': 'application/json',
            'X-API-Key':    self.api_key,
            'X-Agent-ID':   self.agent_id,
        }

    def register(self, info):
        try:
            data = json.dumps(info).encode()
            req  = urllib.request.Request(
                f"{self.url}/api/register",
                data=data, headers=self._headers(), method='POST',
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                resp = json.loads(r.read())
                log.info(f"Registered with SIEM: {resp}")
                return True
        except Exception as e:
            log.error(f"Registration failed: {e}")
            return False

    def send_batch(self, events, eps=0):
        if not events:
            return True
        try:
            payload = json.dumps({'logs': events, 'eps': round(eps, 1)}).encode()
            req = urllib.request.Request(
                f"{self.url}/api/logs",
                data=payload, headers=self._headers(), method='POST',
            )
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                self._consecutive_errors = 0
                return True
        except urllib.error.HTTPError as e:
            log.error(f"HTTP {e.code}: {e.reason}")
        except Exception as e:
            self._consecutive_errors += 1
            if self._consecutive_errors <= 3 or self._consecutive_errors % 10 == 0:
                log.error(f"Send failed ({self._consecutive_errors}x): {e}")
        return False

    def heartbeat(self, eps=0):
        try:
            data = json.dumps({'eps': eps}).encode()
            req  = urllib.request.Request(
                f"{self.url}/api/heartbeat",
                data=data, headers=self._headers(), method='POST',
            )
            urllib.request.urlopen(req, timeout=5)
        except: pass


# ── Main Agent ────────────────────────────────────────────
class Agent:
    def __init__(self, config_path):
        self.config_path = config_path
        self.cfg         = self._load_config()
        self._ensure_agent_id()
        self.queue       = deque(maxlen=50000)
        self.tailers     = {}
        self.journal     = None
        self.sender      = Sender(self.cfg)
        self._stop       = threading.Event()
        self._events_sent= 0
        self._window_evts= 0
        self._window_start = time.time()

    def _load_config(self):
        with open(self.config_path) as f:
            cfg = json.load(f)
        # Strip comments
        cfg.pop('_comment', None)
        return cfg

    def _ensure_agent_id(self):
        if not self.cfg['agent'].get('id'):
            self.cfg['agent']['id'] = str(uuid.uuid4())[:8] + '-' + socket.gethostname()
            self.cfg['agent']['name'] = self.cfg['agent'].get('name') or socket.gethostname()
            # Persist
            with open(self.config_path, 'w') as f:
                json.dump(self.cfg, f, indent=2)
            log.info(f"Generated agent ID: {self.cfg['agent']['id']}")

    def _register(self):
        info = {
            'id':          self.cfg['agent']['id'],
            'name':        self.cfg['agent']['name'] or socket.gethostname(),
            'hostname':    socket.gethostname(),
            'ip':          self._get_local_ip(),
            'os':          'linux',
            'os_version':  platform.platform(),
            'org':         self.cfg['agent'].get('org', 'Default'),
            'version':     VERSION,
            'log_sources': [s['id'] for s in self.cfg['log_sources'] if s.get('enabled')],
        }
        return self.sender.register(info)

    def _get_local_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(('8.8.8.8', 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except: return '127.0.0.1'

    def _init_sources(self):
        for src in self.cfg['log_sources']:
            if not src.get('enabled'):
                continue
            stype = src.get('type', 'file')
            if stype == 'file':
                tailer = FileTailer(src['path'], src.get('alt_paths', []))
                self.tailers[src['id']] = (tailer, src)
                log.info(f"  File source: {src['path']} (parser: {src.get('parser','syslog')})")
            elif stype == 'journald':
                self.journal = (JournaldReader(
                    units=src.get('units', []),
                    priorities=src.get('priorities', ['emerg','alert','crit','err','warning']),
                ), src)

    def _poll_sources(self):
        """Poll all sources and queue events."""
        for src_id, (tailer, src) in self.tailers.items():
            parser_fn = PARSER_MAP.get(src.get('parser', 'syslog'), Parsers.syslog)
            for line in tailer.read_new_lines():
                try:
                    evt = parser_fn(line, src.get('id', src_id))
                    evt.setdefault('tags', [])
                    if src.get('tag') and src['tag'] not in evt['tags']:
                        evt['tags'].append(src['tag'])
                    self.queue.append(evt)
                    self._window_evts += 1
                except Exception as e:
                    log.debug(f"Parse error: {e}")

        # Journal
        if self.journal:
            reader, src = self.journal
            for evt in reader.read_entries():
                evt.setdefault('tags', [])
                if src.get('tag'): evt['tags'].append(src['tag'])
                self.queue.append(evt)
                self._window_evts += 1

    def _flush(self, batch_size=200):
        """Send a batch of queued events."""
        if not self.queue:
            return

        batch = []
        while self.queue and len(batch) < batch_size:
            batch.append(self.queue.popleft())

        # Calculate EPS
        now = time.time()
        elapsed = now - self._window_start
        eps = self._window_evts / max(elapsed, 1)
        if elapsed > 30:
            self._window_evts = 0
            self._window_start = now

        if self.sender.send_batch(batch, eps):
            self._events_sent += len(batch)
            log.info(f"Sent {len(batch)} events | queued={len(self.queue)} | total={self._events_sent} | eps={eps:.1f}")

    def run(self):
        log.info(f"FortiSIEM Linux Agent v{VERSION} starting...")
        log.info(f"  Agent ID : {self.cfg['agent']['id']}")
        log.info(f"  Server   : {self.cfg['server']['url']}")

        # Register with server (retry)
        for attempt in range(10):
            if self._register():
                break
            log.warning(f"Registration attempt {attempt+1}/10 failed. Retrying in 10s...")
            time.sleep(10)
        else:
            log.error("Could not register. Running in offline queue mode.")

        # Init log sources
        self._init_sources()

        # Start journald reader
        if self.journal:
            self.journal[0].start()

        # Heartbeat thread
        interval  = self.cfg['agent'].get('interval', 5)
        hb_int    = self.cfg['agent'].get('heartbeat_interval', 30)
        batch_sz  = self.cfg['agent'].get('batch_size', 200)
        last_hb   = time.time()

        log.info(f"Polling every {interval}s, batch size {batch_sz}")
        log.info("─── Agent running. Press Ctrl+C to stop. ───")

        while not self._stop.is_set():
            try:
                self._poll_sources()
                self._flush(batch_sz)

                # Heartbeat
                if time.time() - last_hb > hb_int:
                    eps = self._window_evts / max(time.time() - self._window_start, 1)
                    self.sender.heartbeat(eps)
                    last_hb = time.time()

                time.sleep(interval)
            except KeyboardInterrupt:
                break
            except Exception as e:
                log.error(f"Main loop error: {e}")
                time.sleep(5)

        log.info(f"Agent stopped. Total events sent: {self._events_sent}")

    def stop(self):
        self._stop.set()


# ── Entry point ───────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description='FortiSIEM Linux Agent')
    parser.add_argument('--config', default=os.path.join(os.path.dirname(__file__), 'config.json'),
                        help='Path to config.json')
    parser.add_argument('--test', action='store_true',
                        help='Parse 10 recent lines from each source and print, then exit')
    args = parser.parse_args()

    if not os.path.exists(args.config):
        log.error(f"Config not found: {args.config}")
        log.info("Copy config.json.example to config.json and edit the server URL + API key")
        sys.exit(1)

    if args.test:
        with open(args.config) as f:
            cfg = json.load(f)
        for src in cfg['log_sources']:
            if not src.get('enabled'): continue
            print(f"\n── Source: {src['id']} ({src.get('path','')}) ──")
            path = src.get('path','')
            for ap in [path] + src.get('alt_paths',[]):
                if os.path.exists(ap):
                    with open(ap, 'r', errors='replace') as lf:
                        lines = lf.readlines()[-10:]
                    fn = PARSER_MAP.get(src.get('parser','syslog'), Parsers.syslog)
                    for line in lines:
                        parsed = fn(line.strip(), src['id'])
                        print(json.dumps(parsed, indent=2))
                    break
        return

    agent = Agent(args.config)
    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()


if __name__ == '__main__':
    main()
