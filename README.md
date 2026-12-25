<div align="center">

# 🛡️ ThreadWatch
### Mini Security Operations Center (SOC)

**Real-Time Security Monitoring · Threat Detection · Event Correlation · Incident Management**

![Python](https://img.shields.io/badge/Python-3.14-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.1.3-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Linux](https://img.shields.io/badge/Kali_Linux-Platform-557C94?style=for-the-badge&logo=kalilinux&logoColor=white)

![Tests](https://img.shields.io/badge/Tests-184_Passed-brightgreen?style=flat-square)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red?style=flat-square)
![Deployment](https://img.shields.io/badge/Deployed-Render-46E3B7?style=flat-square&logo=render&logoColor=black)
![SOC](https://img.shields.io/badge/Security-Blue_Team-blue?style=flat-square)
![Services](https://img.shields.io/badge/Managed_Processes-14-purple?style=flat-square)

<br>

[![Live Demo](https://img.shields.io/badge/🚀_LAUNCH_LIVE_DEMO-00C853?style=for-the-badge&logo=render&logoColor=white)](https://threadwatch-demo.onrender.com/)
[![GitHub](https://img.shields.io/badge/Source_Code-181717?style=for-the-badge&logo=github&logoColor=white)](https://github.com/Gokulsp858/ThreadWatch)
[![LinkedIn](https://img.shields.io/badge/Connect_on_LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/gokul-gocool)

<br>

[Live Demo](https://threadwatch-demo.onrender.com/) •
[Features](#features) •
[Architecture](#architecture) •
[Installation](#installation) •
[Testing](#testing)

</div>

---

## 📌 Project Overview

ThreadWatch is a Python-based Mini Security Operations Center (SOC)
designed to provide centralized visibility into Linux system activity,
network connections, authentication events and potential security threats.

The platform collects security-related information from multiple sources,
applies rule-based detection techniques, correlates related events and
presents actionable alerts through an interactive web dashboard.

ThreadWatch demonstrates the practical implementation of Security
Information and Event Management (SIEM) concepts, endpoint monitoring,
network threat detection and security incident investigation.

The project was developed in a Kali Linux virtual laboratory environment
with a focus on defensive cybersecurity and Blue Team operations.

---

## 🚀 Live Interactive Demo

<div align="center">

[![Open Dashboard](https://img.shields.io/badge/Open_ThreadWatch_Dashboard-Visit_Live_Demo-16A34A?style=for-the-badge&logo=render&logoColor=white)](https://threadwatch-demo.onrender.com/)

### 🌐 https://threadwatch-demo.onrender.com/

</div>

Experience ThreadWatch directly through your browser without installing
Python, Kali Linux or any additional software.

### What you can explore

- 🔴 Continuously arriving simulated security alerts
- 🛡️ SSH brute-force detection scenarios
- 🔐 Privilege escalation scenarios
- 📊 Interactive security statistics
- 🔍 Alert filtering and searching
- 🎯 MITRE ATT&CK technique mapping
- 📋 Incident investigation and resolution
- 🔄 Automatic dashboard refresh
- ⚡ 18 simulated security event scenarios

### Try it yourself

1. Open the [Live Dashboard](https://threadwatch-demo.onrender.com/).
2. Observe incoming security alerts.
3. Filter alerts by HIGH severity.
4. Search for a suspicious source.
5. Review the associated MITRE ATT&CK technique.
6. Change an incident status from New to Investigating.
7. Complete the investigation by marking it Resolved.
8. Observe the updated incident statistics.

> [!NOTE]
> The public demonstration uses synthetic security events.
> No real system logs, credentials or private monitoring data are exposed.
> Incident status changes are maintained independently for each browser session.

> [!IMPORTANT]
> The application is hosted on Render's free tier.
> The initial page load may take a minute or longer when the service
> wakes up after inactivity.

---

## 📈 Project Highlights

| Metric | Result |
|---|---:|
| Automated unit tests | 184 |
| Recorded test pass rate | 100% |
| Managed processes | 14 |
| Simulated security scenarios | 18 |
| Unique ATT&CK techniques mapped | 6 |
| Unique ATT&CK tactics mapped | 4 |
| MITRE mapping rules | 7 |
| Persistent snapshot and alert-state monitors | 5 |
| Dashboard refresh interval | 5 seconds |
| Demo event generation interval | Approximately 10 seconds |
| Service health check interval | 15 seconds |
| Database integrity verification | Passed |
| Restart verification | Passed |

*Metrics are based on recorded local testing and the implemented
demo configuration.*

---

<a id="features"></a>

## ✨ Key Features

### 🔍 Security Monitoring

- Real-time security event monitoring
- Authentication log analysis
- Failed SSH login detection
- Successful login after repeated failures
- Multiple suspicious source IP detection
- TCP port scan detection
- File Integrity Monitoring (FIM)
- Suspicious process detection
- CPU and memory anomaly detection

### 🔐 Identity and Privilege Monitoring

- Repeated sudo authentication failures
- Successful sudo authentication after repeated failures
- Unexpected root sessions
- After-hours root sessions
- Direct root login detection
- User account creation and deletion
- UID 0 privilege escalation indicators
- Login shell modification
- Privileged group membership changes
- Sudoers configuration metadata monitoring

### 🌐 Network Security Monitoring

- Local network connection analysis
- Blocklisted IP detection
- Configurable monitored remote ports
- Outbound connection attempt detection
- Newly opened TCP listening ports
- Listening endpoint disappearance
- Suspicious process-network correlation
- Offline PCAP analysis

### 📊 Security Operations

- Centralized security dashboard
- Severity-based alert classification
- Source and status filtering
- Alert deduplication
- Incident lifecycle management
- MITRE ATT&CK integration
- Persistent monitoring state
- Automatic service restarts
- Health monitoring
- Graceful shutdown

---

<a id="architecture"></a>

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[System Logs] --> F[Data Collection]
    B[Running Processes] --> F
    C[Network Activity] --> F
    D[Filesystem] --> F
    E[Users and Groups] --> F

    F --> G[Detection Engines]

    H[Configuration Rules] --> G
    I[Trusted Baselines] --> G
    J[Persistent Monitoring State] --> G

    G --> K[Event Correlation]
    G --> L[Alert Generation]
    K --> L

    L --> M[(SQLite Database)]

    M --> N[Flask REST API]
    O[MITRE ATTACK Mapper] --> N

    N --> P[Security Dashboard]

    P --> Q[Incident Investigation]
    Q --> M
```

### Architecture Components

| Component | Responsibility |
|---|---|
| Data Collectors | Gather system, network and security information |
| Detection Engines | Apply security rules and identify suspicious behaviour |
| Baseline Managers | Maintain reference snapshots of monitored resources |
| Correlation Engines | Associate related security events |
| Monitoring Services | Continuously execute detection routines |
| State Manager | Preserve selected monitoring states across restarts |
| SQLite Database | Store alerts and investigation status |
| MITRE Mapper | Associate alerts with candidate ATT&CK techniques |
| Flask API | Provide security data to the dashboard |
| Dashboard | Display alerts and support incident investigation |
| Centralized Manager | Coordinate startup, health checks and shutdown |

---

## 🛠️ Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core security monitoring and detection logic |
| Flask | Web application and REST API |
| SQLite | Security alert storage |
| Scapy | Network packet capture and analysis |
| psutil | Process, memory, CPU and network monitoring |
| HTML5 | Dashboard structure |
| CSS3 | Dashboard styling |
| JavaScript | Interactive dashboard functionality |
| Fetch API | Asynchronous data retrieval |
| HTTP Short Polling | Near-real-time dashboard updates |
| JSON | Configuration, baselines and persistent state |
| systemd Journal | Linux authentication and privilege event collection |
| MITRE ATT&CK | Threat technique classification |
| unittest | Automated software testing |
| Gunicorn | Production WSGI application server |
| Render | Public demonstration hosting |
| Git and GitHub | Version control and project management |
| Kali Linux | Development and testing environment |

---

## 🔎 Security Detection Modules

| No. | Module | Detection Capability |
|---:|---|---|
| 01 | Log Monitoring | Suspicious authentication activity |
| 02 | Network Monitoring | TCP port scanning |
| 03 | File Integrity Monitoring | File creation, modification and deletion |
| 04 | CPU Monitoring | Sustained high CPU utilization |
| 05 | Memory Monitoring | Sustained high memory utilization |
| 06 | Process Monitoring | Suspicious executables and zombie processes |
| 07 | Privilege Monitoring | Sudo authentication failures and correlation |
| 08 | Root Session Monitoring | Unexpected and after-hours root sessions |
| 09 | Account Monitoring | Account creation, deletion and modification |
| 10 | Group Monitoring | Sensitive group membership changes |
| 11 | Sudoers Monitoring | Configuration ownership and metadata changes |
| 12 | Connection Monitoring | Suspicious remote connections |
| 13 | Listening Port Monitoring | New and removed TCP listeners |
| 14 | Process-Network Correlation | Suspicious processes with network activity |

### Selected Detection Rules

| Detection Rule | Configured Condition | Severity |
|---|---|---|
| Sustained High CPU Usage | ≥80% for 3 consecutive readings | MEDIUM |
| Sustained High Memory Usage | ≥20% for 3 consecutive readings | MEDIUM |
| TCP Port Scan | ≥20 unique destination ports within 300 seconds | HIGH |
| Repeated Sudo Failures | 3 reported failures within 60 seconds | MEDIUM |
| Successful Sudo After Failures | Root session within the correlation window | HIGH |
| Account Changed to UID 0 | Existing account gains UID 0 | HIGH |
| User Added to Privileged Group | Sensitive group membership addition | HIGH |
| Suspicious Executable Location | Executable running from monitored temporary paths | MEDIUM/HIGH |
| Zombie Process | Process has zombie status | LOW |
| Connection to Blocklisted IP | Remote IP matches configured blocklist | HIGH |

Detection thresholds and severity levels are designed for a laboratory
environment and should be tuned before use in other environments.

---

## 🔗 Event Correlation

ThreadWatch combines related security events to provide additional
context during incident investigation.

### Scenario 1 — Authentication Correlation

Repeated authentication failures followed by a successful login may
indicate a potentially compromised account.

```mermaid
flowchart TD
    A[Failed Authentication] --> B[Track Failure Count]
    B --> C{Threshold Reached}
    C -->|No| D[Continue Monitoring]
    C -->|Yes| E[Repeated Failure Alert]
    E --> F{Successful Authentication}
    F -->|Within Time Window| G[High Severity Correlated Alert]
    F -->|Window Expired| D
```

### Scenario 2 — Privilege Escalation Correlation

| Time | Observed Event | Result |
|---|---|---|
| 12:00:00 | First sudo authentication failure | Recorded |
| 12:00:10 | Second sudo authentication failure | Recorded |
| 12:00:20 | Third sudo authentication failure | MEDIUM alert |
| 12:00:40 | Successful root session | HIGH alert |

The correlation engine considers the user, hostname, boot session
and configured time window to associate related events.

### Scenario 3 — Process and Network Correlation

ThreadWatch associates running processes with network connections
using available process information.

Example indicators include:

- Executables running from suspicious temporary directories
- Suspicious processes establishing remote connections
- Suspicious processes opening listening ports
- Suspicious processes communicating through loopback interfaces

These correlations help analysts prioritize events requiring further
investigation.

---

## 🎯 MITRE ATT&CK Integration

ThreadWatch enriches selected security alerts with candidate
MITRE ATT&CK techniques and tactics.

### Implemented Technique Mappings

| Technique ID | Technique | Tactic |
|---|---|---|
| [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | Credential Access |
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | Discovery |
| [T1098](https://attack.mitre.org/techniques/T1098/) | Account Manipulation | Persistence, Privilege Escalation |
| [T1098.007](https://attack.mitre.org/techniques/T1098/007/) | Additional Local or Domain Groups | Persistence, Privilege Escalation |
| [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | Local Account | Persistence |
| [T1548.003](https://attack.mitre.org/techniques/T1548/003/) | Sudo and Sudo Caching | Privilege Escalation |

### Example Alert Mapping

| Security Event | MITRE Technique |
|---|---|
| Repeated failed SSH login attempts | T1110 |
| Repeated sudo authentication failures | T1110 |
| Possible TCP port scan | T1046 |
| New user account created | T1136.001 |
| Account changed to UID 0 | T1098 |
| User added to privileged group | T1098.007 |
| Successful sudo after repeated failures | T1548.003 |

### Mapping Features

- Exact event matching
- Prefix-based event matching
- Technique identification
- Tactic classification
- Mapping coverage calculation
- Clickable MITRE ATT&CK references
- Mapped and unmapped alert statistics

> [!NOTE]
> MITRE mappings represent potential adversary behaviour and require
> analyst validation. Mapping coverage measures the percentage of
> alerts associated with configured techniques, not detection accuracy
> or complete ATT&CK framework coverage.

---

## 🚨 Alert Severity Classification

| Severity | Priority | Description |
|---|---|---|
| 🔴 HIGH | High | Potentially significant security incidents requiring prompt investigation |
| 🟡 MEDIUM | Medium | Suspicious activity requiring investigation |
| 🔵 LOW | Low | Lower-priority security indicators |
| 🟣 INFO | Informational | System activity and operational observations |

---

## 📊 Security Dashboard

The centralized dashboard provides visibility into security events
and investigation activities.

### Security Overview

- Total security alerts
- High-severity alerts
- Medium-severity alerts
- Low-severity alerts
- Informational events

### Incident Status Overview

- New
- Investigating
- Resolved

### MITRE ATT&CK Overview

- Mapped alerts
- Unmapped alerts
- Unique techniques
- Unique tactics
- Alert mapping coverage

### Alert Investigation

- Source-based searching
- Severity filtering
- Status filtering
- First-seen and last-seen timestamps
- Event occurrence counts
- Incident status updates
- MITRE technique references

### Incident Management Workflow

```mermaid
flowchart LR
    A[New Alert] --> B[Investigating]
    B --> C[Resolved]
```

---

## ⚡ Near-Real-Time Dashboard Updates

ThreadWatch implements HTTP Short Polling using JavaScript,
the Fetch API and Flask REST endpoints.

The dashboard automatically requests updated security information
every five seconds without requiring a complete page reload.

```mermaid
flowchart TD
    A[JavaScript Timer] --> B[Fetch API Request]
    B --> C[Flask REST API]
    C --> D[(SQLite Database)]
    D --> E[JSON Response]
    E --> F[Update Dashboard]
    F --> G[Wait for Next Poll]
    G --> A
```

### Implementation Details

| Component | Implementation |
|---|---|
| Frontend scheduling | JavaScript setInterval |
| API communication | Fetch API |
| Response format | JSON |
| Dashboard refresh | Every 5 seconds |
| Demo event generation | Approximately every 10 seconds during polling |
| Demo alert retention | Latest 100 alerts |
| Frontend updates | JavaScript DOM manipulation |

---

## 💾 Persistent Monitoring State

ThreadWatch implements persistent monitoring state to reduce
unnecessary duplicate alerts after application restarts.

### Supported Modules

| Monitor | Persisted Information |
|---|---|
| File Integrity Monitor | Active alert identifiers |
| Account Monitor | Account snapshots |
| Group Monitor | Group membership snapshots |
| Sudoers Monitor | File metadata snapshots |
| Listening Port Monitor | Listening endpoint snapshots |
| Privilege Monitor | Journal cursor |
| Root Session Monitor | Journal cursor |

### Persistence Features

- Atomic state file replacement
- State format validation
- Restricted state file permissions
- Independent monitor state files
- Restart recovery
- Duplicate alert prevention
- Detection of reappearing incidents
- Baseline preservation

---

## 🖥️ Centralized Monitoring Manager

ThreadWatch includes a centralized process manager that coordinates
monitoring services through a single command.

### Features

- Preflight configuration validation
- Dashboard availability verification
- Automatic monitoring service startup
- Periodic health checks
- Automatic process restart
- Individual service logging
- Graceful shutdown

### Example Startup Output

```text
============================================================
           THREADWATCH SECURITY OPERATIONS
            Centralized Monitoring Manager
============================================================

[PASS] Preflight checks completed
[+] Python modules: 14
[+] JSON files: 6
[+] Dashboard port: 5001

[+] ThreadWatch services launched
[+] Health check interval: 15 seconds
[+] Automatic restart enabled

[HEALTH] Processes alive: 14/14 | API: OK
```

The default manager launches the dashboard and 13 monitoring
processes. Optional Scapy packet capture requires separate configuration.

---

## 📂 Project Structure

```text
ThreadWatch/
│
├── config/
│   ├── mitre_mapping.json
│   ├── network_rules.example.json
│   └── privilege_rules.example.json
│
├── demo/
│   ├── __init__.py
│   ├── app.py
│   ├── database.py
│   └── event_generator.py
│
├── src/
│   ├── __init__.py
│   ├── main.py
│   ├── app.py
│   ├── database.py
│   ├── detector.py
│   ├── monitor.py
│   ├── mitre_mapper.py
│   ├── monitor_state.py
│   ├── state_manager.py
│   │
│   ├── account_baseline.py
│   ├── account_collector.py
│   ├── account_detector.py
│   ├── account_monitor.py
│   │
│   ├── connection_collector.py
│   ├── connection_detector.py
│   ├── connection_monitor.py
│   │
│   ├── cpu_detector.py
│   ├── cpu_monitor.py
│   │
│   ├── fim_baseline.py
│   ├── fim_detector.py
│   ├── fim_monitor.py
│   │
│   ├── group_baseline.py
│   ├── group_collector.py
│   ├── group_detector.py
│   ├── group_monitor.py
│   │
│   ├── listening_port_baseline.py
│   ├── listening_port_collector.py
│   ├── listening_port_detector.py
│   ├── listening_port_monitor.py
│   │
│   ├── memory_detector.py
│   ├── memory_monitor.py
│   │
│   ├── network_detector.py
│   ├── network_monitor.py
│   │
│   ├── privilege_collector.py
│   ├── privilege_detector.py
│   ├── privilege_monitor.py
│   │
│   ├── process_collector.py
│   ├── process_detector.py
│   ├── process_monitor.py
│   ├── process_network_detector.py
│   ├── process_network_monitor.py
│   │
│   ├── root_session_collector.py
│   ├── root_session_detector.py
│   ├── root_session_monitor.py
│   │
│   ├── sudoers_baseline.py
│   ├── sudoers_collector.py
│   ├── sudoers_detector.py
│   ├── sudoers_monitor.py
│   │
│   └── test_*.py
│
├── static/
│   └── js/
│       └── dashboard.js
│
├── templates/
│   ├── index.html
│   └── demo.html
│
├── generate_logs.py
├── requirements.txt
├── requirements-demo.txt
├── .gitignore
└── README.md
```

### Local Runtime Directories

These directories contain host-specific monitoring information
and are excluded from version control.

```text
baselines/
logs/
logs/services/
monitored_files/
reports/
state/
venv/
```

---

<a id="installation"></a>

## ⚙️ Installation and Setup

### Prerequisites

- Linux-based operating system
- Python 3 with virtual environment support
- Git
- SQLite
- systemd journal access
- Modern web browser

The project was developed and tested using Kali Linux
and Python 3.14.

### Step 1 — Clone the Repository

```bash
git clone https://github.com/Gokulsp858/ThreadWatch.git
cd ThreadWatch
```

### Step 2 — Create a Virtual Environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### Step 3 — Install Dependencies

```bash
python -m pip install -r requirements.txt
```

Verify installed dependencies.

```bash
python -m pip check
```

### Step 4 — Create Runtime Directories

```bash
mkdir -p logs/services monitored_files reports
mkdir -p -m 700 baselines state
```

### Step 5 — Configure Monitoring Rules

```bash
cp -n config/network_rules.example.json config/network_rules.json
```

```bash
cp -n config/privilege_rules.example.json config/privilege_rules.json
```

Update the configuration according to your environment.

- Approved administrator accounts
- Local timezone
- Working hours
- Monitored remote ports
- Allowed IP addresses
- Blocklisted IP addresses

Ensure that the monitoring user has appropriate access
to the required system journal entries.

### Step 6 — Generate Security Baselines

Review the host and establish a trusted initial state before
generating the baselines.

```bash
python -m src.fim_baseline
```

```bash
python -m src.account_baseline
```

```bash
python -m src.group_baseline
```

```bash
python -m src.sudoers_baseline
```

```bash
python -m src.listening_port_baseline
```

### Step 7 — Run Preflight Checks

```bash
python -m src.main --check
```

### Step 8 — Start ThreadWatch

```bash
python -m src.main
```

### Step 9 — Access the Dashboard

Open the following address in your browser.

**http://127.0.0.1:5001**

### Stop Monitoring

Press `Ctrl+C` to gracefully stop the managed services.

---

## 🧪 Running Individual Monitoring Modules

Monitoring components can also be executed independently
for development and testing.

| Module | Command |
|---|---|
| Log Monitor | `python -m src.monitor` |
| File Integrity | `python -m src.fim_monitor` |
| CPU Monitor | `python -m src.cpu_monitor` |
| Memory Monitor | `python -m src.memory_monitor` |
| Process Monitor | `python -m src.process_monitor` |
| Privilege Monitor | `python -m src.privilege_monitor` |
| Root Session Monitor | `python -m src.root_session_monitor` |
| Account Monitor | `python -m src.account_monitor` |
| Group Monitor | `python -m src.group_monitor` |
| Sudoers Monitor | `python -m src.sudoers_monitor` |
| Connection Monitor | `python -m src.connection_monitor` |
| Listening Port Monitor | `python -m src.listening_port_monitor` |
| Process Network Monitor | `python -m src.process_network_monitor` |
| Offline Network Analysis | `python -m src.network_detector` |
| MITRE Mapper | `python -m src.mitre_mapper` |
| State Manager | `python -m src.state_manager` |
| Dashboard | `python -m src.app` |

Avoid starting duplicate monitor instances while the centralized
manager is running.

Optional live packet capture requires appropriate capture permissions
and network interface configuration.

---

## 🌐 Public Demo Architecture

ThreadWatch supports two separate operating modes.

| Feature | Local Monitoring | Public Live Demo |
|---|---|---|
| Security events | Actual system activity | Synthetic events |
| Backend | Flask | Flask + Gunicorn |
| Database | Local SQLite | Separate demo SQLite |
| CPU monitoring | Real | Simulated |
| Memory monitoring | Real | Simulated |
| Process monitoring | Real | Simulated |
| Network monitoring | Real | Simulated |
| MITRE mapping | Enabled | Enabled |
| Dashboard updates | Automatic | Automatic |
| Incident management | Database-backed | Session-specific |
| Hosting | Local Linux environment | Render |

### Cloud Deployment Workflow

```mermaid
flowchart TD
    A[GitHub Repository] --> B[Render Web Service]
    B --> C[Gunicorn]
    C --> D[Flask Demo Application]

    E[Synthetic Event Generator] --> F[(Demo SQLite Database)]
    F --> D

    G[MITRE ATTACK Mapper] --> D

    D --> H[REST API]
    H --> I[Interactive Dashboard]

    I --> J[Portfolio Visitors]
```

### Public Demo Deployment Details

| Configuration | Value |
|---|---|
| Hosting Platform | Render |
| Application Runtime | Python |
| Application Server | Gunicorn |
| Web Framework | Flask |
| Database | SQLite |
| Event Source | Synthetic event generator |
| Alert Retention | Latest 100 alerts |
| Health Check | `/health` |
| Deployment Branch | main |

The demonstration application operates independently of the
original Linux monitoring services.

The public demo database is disposable and can reset when the
hosting service restarts or redeploys.

---

## 🖥️ Run the Demo Locally

Install the demonstration dependencies.

```bash
python -m pip install -r requirements-demo.txt
```

Initialize the demo database.

```bash
python -m demo.database
```

Start the demo application.

```bash
python -m demo.app
```

Open the demonstration dashboard.

**http://127.0.0.1:5002**

### Run with Gunicorn

```bash
gunicorn --workers 1 --threads 4 --bind 127.0.0.1:5002 demo.app:app
```

For hosted deployments, configure a strong `SECRET_KEY`
through the hosting provider's environment variables.

Never commit secret keys to source control.

---

## 🔌 REST API Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/` | GET | Security dashboard |
| `/api/alerts` | GET | Security alerts and statistics |
| `/api/mitre` | GET | MITRE ATT&CK mapping statistics |
| `/alert/<id>/status` | POST | Update incident status |
| `/health` | GET | Demo application health |

### Public API Examples

#### Application Health

```bash
curl https://threadwatch-demo.onrender.com/health
```

Example response:

```json
{
    "application": "ThreadWatch",
    "mode": "simulation",
    "status": "healthy"
}
```

#### Security Alerts

```bash
curl https://threadwatch-demo.onrender.com/api/alerts
```

#### MITRE ATT&CK Statistics

```bash
curl https://threadwatch-demo.onrender.com/api/mitre
```

### API Links

- [Application Health](https://threadwatch-demo.onrender.com/health)
- [Security Alerts API](https://threadwatch-demo.onrender.com/api/alerts)
- [MITRE ATT&CK API](https://threadwatch-demo.onrender.com/api/mitre)

---

<a id="testing"></a>

## ✅ Automated Testing and Validation

ThreadWatch includes automated unit tests covering detection logic,
state management, event correlation and MITRE mapping.

### Run All Unit Tests

```bash
python -m unittest discover -b -s src -t . -p "test_*.py"
```

### Recorded Test Results

```text
========== FINAL TEST REPORT ==========

Total tests: 184
Failures: 0
Errors: 0
Skipped: 0

Overall: PASS
```

| Validation | Result |
|---|---|
| Automated unit tests | ✅ Passed |
| Detection rule testing | ✅ Passed |
| CPU and memory detection | ✅ Passed |
| Privilege correlation | ✅ Passed |
| Account and group detection | ✅ Passed |
| Sudoers metadata detection | ✅ Passed |
| Listening port detection | ✅ Passed |
| Persistent state manager | ✅ Passed |
| Restart recovery | ✅ Passed |
| Database integrity | ✅ Passed |
| Dashboard API health | ✅ Passed |
| Centralized service health | ✅ 14/14 |
| Render deployment | ✅ Successful |

The recorded unit test results represent the local test suite.
They do not establish real-world detection accuracy or complete
production readiness.

### Database Integrity Check

```bash
sqlite3 soc.db "PRAGMA integrity_check;"
```

Expected output:

```text
ok
```

---

## 🗄️ Database Design

Security incidents are stored in an SQLite alerts table.

| Column | Description |
|---|---|
| `id` | Unique alert identifier |
| `event` | Security event name |
| `source` | Event source information |
| `severity` | Security priority |
| `count` | Event occurrence count |
| `status` | Investigation status |
| `first_seen` | Initial detection timestamp |
| `last_seen` | Latest detection timestamp |

The local monitoring database supports alert grouping using
event and source identifiers to reduce duplicate incident records.

---

## 🔒 Security and Privacy

ThreadWatch separates local monitoring information from
public demonstration data.

The following files and directories are excluded from
version control through `.gitignore`:

- Local SQLite databases
- Authentication and security logs
- Network packet captures
- Account and group baselines
- Sudoers metadata snapshots
- Persistent monitoring state
- Virtual environments
- Backup files
- Local administrator configuration
- Host-specific network configuration
- Environment variable files

The public demo uses synthetic information and does not execute
the local security monitoring services.

---

## 🎓 Skills Demonstrated

### Cybersecurity

- Security Operations Center (SOC) workflows
- SIEM fundamentals
- Blue Team operations
- Linux security monitoring
- Threat detection engineering
- Authentication log analysis
- Network traffic analysis
- File integrity monitoring
- Privilege escalation detection
- Incident investigation and triage
- Event correlation
- MITRE ATT&CK framework
- False-positive reduction

### Software Engineering

- Python programming
- REST API development
- Flask application development
- SQLite database management
- Modular software architecture
- Exception handling
- Persistent state management
- Automated unit testing
- Process management
- Git and GitHub
- Cloud application deployment

---

## ⚠️ Limitations

- Designed primarily for single-host Linux monitoring.
- Detection is based on configured rules and thresholds.
- Polling may miss short-lived processes and network connections.
- Some process information requires additional system permissions.
- Sudoers monitoring uses file metadata rather than complete policy analysis.
- MITRE ATT&CK mappings require analyst validation.
- Baseline quality depends on the initial security state of the host.
- The local dashboard is designed for a private laboratory environment.
- The public demonstration generates synthetic security events.
- This project is an educational implementation and has not been
  independently validated for enterprise production use.

---

## 🔮 Future Enhancements

- [ ] Advanced cross-module incident correlation
- [ ] Automated PDF and CSV security reports
- [ ] Risk-based alert prioritization
- [ ] Email and webhook notifications
- [ ] Role-based access control
- [ ] Multi-host monitoring
- [ ] Threat intelligence integration
- [ ] Historical security trends and analytics
- [ ] Containerized deployment using Docker
- [ ] Continuous integration using GitHub Actions

---

## 📚 References

- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [Python Documentation](https://docs.python.org/3/)
- [Flask Documentation](https://flask.palletsprojects.com/)
- [Scapy Documentation](https://scapy.readthedocs.io/)
- [psutil Documentation](https://psutil.readthedocs.io/)
- [SQLite Documentation](https://www.sqlite.org/docs.html)
- [Gunicorn Documentation](https://docs.gunicorn.org/)
- [Render Documentation](https://render.com/docs)

---

## 👨‍💻 Author

### Gokul S P

B.E. in Artificial Intelligence and Data Science

**Cybersecurity | SOC | Blue Team | Network Security | Python**

Passionate about developing practical cybersecurity solutions,
investigating security events and understanding how defensive
security technologies operate in real-world environments.

[![GitHub](https://img.shields.io/badge/GitHub-Gokulsp858-181717?style=for-the-badge&logo=github)](https://github.com/Gokulsp858)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Gokul_SP-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/gokul-gocool)
[![Portfolio](https://img.shields.io/badge/Portfolio-Visit_Website-00C7B7?style=for-the-badge&logo=netlify&logoColor=white)](https://gokulsp.netlify.app/)

---

## ⚖️ Disclaimer

ThreadWatch is developed for educational purposes, defensive security
monitoring and authorized cybersecurity laboratory environments.

Use this project only on systems and networks that you own or have
explicit permission to monitor.

---

<div align="center">

### 🛡️ ThreadWatch — Mini Security Operations Center

**Monitor • Detect • Correlate • Investigate**

[![Launch Demo](https://img.shields.io/badge/Explore_Live_Dashboard-00C853?style=for-the-badge&logo=render&logoColor=white)](https://threadwatch-demo.onrender.com/)

⭐ If you find this project useful, consider giving it a star.

Developed by **Gokul S P**

</div>
