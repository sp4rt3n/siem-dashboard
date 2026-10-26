# FortiSIEM Pro Dashboard

A full-stack Security Information and Event Management (SIEM) dashboard built with Node.js and vanilla JavaScript. Designed to mirror the FortiSIEM Pro interface with real-time event streaming, threat intelligence, incident management, and infrastructure monitoring.

---

## Screenshots

### Dashboard — Executive Summary
![Dashboard](screenshots/01-dashboard.png)
The main dashboard provides a real-time executive overview. Key metrics include **Events/Second**, **Total Events**, **Critical/High severity counts**, **Online Collectors**, and **Open Incidents** — all auto-refreshing. The **Event Volume** chart plots ingested events over the selected time range, while **Severity Distribution**, **Top Event Categories**, and **MITRE ATT&CK Coverage** panels give a quick threat posture snapshot.

---

### Analytics — Real-Time Events
![Analytics - Real-Time Events](screenshots/02-analytics-events.png)
The **Analytics → Real-Time Events** view streams live log events from connected SSH collectors. Events are filterable by severity, source, and host. The **Live** toggle keeps the table auto-updating as new events arrive. Columns include Timestamp, Severity badge, Event Type, Source IP, Process, User, and Host — enabling fast triage without leaving the browser.

---

### Analytics — Threat Intelligence (CTI)
![Threat Intel](screenshots/03-threat-intel.png)
The **Threat Intel** view aggregates real-time CVE and threat feeds from sources like The Hacker News, BleepingComputer, and SecurityWeek. A **Tech Profile** tag system (Docker, Linux, Node.js, PHP, nginx, etc.) filters alerts to only those affecting your stack. Critical advisories are surfaced as **CTI Alerts** with severity badges and source attribution. All CTI alerts are kept separate from the Incidents tab — they never pollute operational incident queues.

---

### Resources — Infrastructure & System Health
![Resources - System Health](screenshots/04-resources-monitoring.png)
The **Resources → System Health** view integrates with **Grafana**, **Prometheus**, **Loki**, and **Alertmanager** to show the full observability stack status. Each component displays its port, UP/DOWN status, and a summary metric (dashboards count, active targets, log streams, alert routes). **Server Health** cards show per-host CPU, memory, disk, and load from Prometheus `node_exporter`. Clicking **View in Grafana** deep-links to the relevant dashboard.

---

### Tasks — Correlation Rules Engine
![Tasks - Correlation Rules](screenshots/05-tasks-rules.png)
The **Tasks → Correlation Rules** view manages the event correlation engine. Each rule shows its **MITRE ATT&CK technique ID**, severity, trigger count, last triggered timestamp, author, and confidence score. Rules can be toggled on/off in real time, and support **Edit**, **Test**, and **Clone** actions. Built-in rules cover SSH Brute Force (T1110), Sudo Privilege Escalation (T1078), Container Crash Loops (T1610), and more.

---

## Features

- **FortiSIEM-style horizontal navigation** — DASHBOARD · ANALYTICS · INCIDENTS · CASES · IR · RESOURCES · TASKS · ADMIN
- **Real-time WebSocket event streaming** with live EPS (Events/Second) indicator
- **Incident management** with automatic False Positive suppression — mark once, suppress forever
- **CTI Threat Intelligence** feed with tech-profile filtering (kept separate from Incidents)
- **MITRE ATT&CK correlation rules** with severity, confidence, and trigger tracking
- **Infrastructure monitoring** via Grafana / Prometheus / Loki / Alertmanager integration
- **SSH log collectors** — Linux and Windows agents stream syslog events in real time
- **Light / Dark theme** toggle persisted across sessions
- **JWT authentication** with 1-hour session expiry and login gate
- **False Positive engine** — FP suppressions stored in DB, future matching incidents auto-cleared

## Stack

| Layer | Technology |
|---|---|
| Server | Node.js (built-ins only: `http`, `fs`, `crypto`, `child_process`) |
| WebSocket | `ws` package |
| Frontend | Vanilla JS + CSS custom properties |
| Auth | HMAC-SHA256 JWT |
| Storage | JSONL flat files + JSON databases |
| Agents | Python (Linux) · PowerShell (Windows) |

## Quick Start

```bash
cd server
npm install
node server.js
```

Open [http://localhost:8765](http://localhost:8765) — default credentials: `admin / admin`

## Project Structure

```
dashboard/
├── index.html              # Main app shell
├── login.html              # Auth gate
├── css/siem.css            # Full theme system (dark + light)
├── js/
│   ├── core/
│   │   ├── app.js          # Navigation, WebSocket, theme, auth
│   │   ├── data.js         # API client
│   │   └── timerange.js    # Global time range picker
│   └── views/              # One file per tab/view
├── server/
│   ├── server.js           # HTTP + WebSocket server
│   ├── server.config.json  # Port, JWT secret, collector config
│   └── data/               # JSONL event logs, rules, suppressions
├── agents/
│   ├── linux/              # Python syslog collector
│   └── windows/            # PowerShell event collector
└── screenshots/
```
