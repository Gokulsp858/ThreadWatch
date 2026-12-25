# 🛡️ ThreadWatch — Mini Security Operations Center

![Python](https://img.shields.io/badge/Python-3.14-blue)
![Flask](https://img.shields.io/badge/Flask-3.1.3-black)
![Database](https://img.shields.io/badge/Database-SQLite-green)
![Platform](https://img.shields.io/badge/Platform-Kali%20Linux-blue)
![Tests](https://img.shields.io/badge/Local%20Tests-184%20Passed-brightgreen)
![MITRE](https://img.shields.io/badge/MITRE-ATT%26CK-red)

## 📌 Overview

ThreadWatch is a Python-based Mini Security Operations Center (SOC)
designed to monitor Linux system activity, detect suspicious behaviour,
correlate security events and provide centralized incident visibility
through an interactive web dashboard.

The project demonstrates practical implementation of security monitoring,
threat detection, incident management and MITRE ATT&CK mapping.

## 🚀 Key Features

- Real-time security monitoring
- SSH brute-force detection
- Network port scan detection
- File Integrity Monitoring (FIM)
- CPU and memory anomaly detection
- Suspicious process detection
- Privilege escalation monitoring
- Root session monitoring
- User account monitoring
- Privileged group monitoring
- Sudoers integrity monitoring
- Network connection monitoring
- Listening port monitoring
- Process-network correlation
- MITRE ATT&CK mapping
- Persistent monitoring state
- Centralized service management
- Interactive security dashboard
- Automatic service restart

## 🏗️ System Architecture

```mermaid
graph TD
    A[System Logs] --> E[Detection Engine]
    B[Processes] --> E
    C[Network Traffic] --> E
    D[File System] --> E
    E --> F[Event Correlation]
    F --> G[Alert Generation]
    G --> H[SQLite Database]
    H --> I[Flask API]
    I --> J[Security Dashboard]
    K[MITRE ATTACK] --> I
    L[Persistent State] --> E
```

## 🛠️ Technology Stack

| Technology | Purpose |
|------------|---------|
| Python | Core monitoring and detection |
| Flask | Web application and REST API |
| SQLite | Security alert storage |
| Scapy | Network packet analysis |
| psutil | Process and resource monitoring |
| HTML5 | Dashboard structure |
| CSS3 | Dashboard styling |
| JavaScript | Live dashboard updates |
| JSON | Configuration and persistent state |
| systemd Journal | Security event collection |
| MITRE ATT&CK | Threat technique mapping |
| Git and GitHub | Version control |

## 🔍 Security Detection Capabilities

| Module | Detection Capability |
|--------|----------------------|
| Log Monitor | Failed authentication attempts |
| Network Monitor | TCP port scanning |
| FIM Monitor | File creation, modification and deletion |
| CPU Monitor | Sustained high CPU usage |
| Memory Monitor | Sustained high memory usage |
| Process Monitor | Suspicious executables and zombie processes |
| Privilege Monitor | Repeated sudo authentication failures |
| Root Session Monitor | Unexpected and after-hours root sessions |
| Account Monitor | Account creation, deletion and UID changes |
| Group Monitor | Privileged group membership changes |
| Sudoers Monitor | Unauthorized metadata change indicators |
| Connection Monitor | Blocklisted IPs and monitored ports |
| Listening Port Monitor | New and removed listening endpoints |
| Process Network Monitor | Suspicious process network activity |

## 🎯 MITRE ATT&CK Integration

ThreadWatch maps selected security alerts to candidate MITRE ATT&CK
techniques to support incident investigation.

| Technique ID | Technique | Tactic |
|---------------|-----------|--------|
| T1110 | Brute Force | Credential Access |
| T1046 | Network Service Discovery | Discovery |
| T1098 | Account Manipulation | Persistence, Privilege Escalation |
| T1098.007 | Additional Local or Domain Groups | Persistence, Privilege Escalation |
| T1136.001 | Local Account | Persistence |
| T1548.003 | Sudo and Sudo Caching | Privilege Escalation |

Mappings represent potential adversary behaviour and require analyst validation.

## ⚠️ Alert Severity Levels

| Severity | Description |
|----------|-------------|
| 🔴 HIGH | High-priority suspicious activity |
| 🟡 MEDIUM | Activity requiring investigation |
| 🟢 LOW | Lower-priority security indicators |
| 🔵 INFO | Informational system events |

## 📊 Dashboard Features

- Live security alert updates
- Severity-based filtering
- Source-based searching
- Incident status management
- MITRE ATT&CK overview
- Alert statistics
- Automatic dashboard refresh

### Incident Management Workflow

```mermaid
graph LR
    A[New Alert] --> B[Investigating]
    B --> C[Resolved]
```

## 🔄 Event Correlation

ThreadWatch correlates related security events to identify
potentially suspicious activity.

### Example Scenario

| Event | Severity |
|-------|----------|
| Three sudo authentication failures within 60 seconds | MEDIUM |
| Successful root session following repeated failures | HIGH |

Additional correlation combines process information with
network connection activity.

## 💾 Persistent Monitoring

Persistent state management reduces duplicate security alerts
when monitoring services restart.

Supported modules include:

- Account monitoring
- Group monitoring
- Sudoers monitoring
- Listening port monitoring
- File integrity monitoring

The privilege and root session monitors also maintain
journal cursors for event collection.

## 📂 Project Structure

```text
ThreadWatch/
├── config/
│   ├── mitre_mapping.json
│   ├── network_rules.example.json
│   └── privilege_rules.example.json
├── src/
│   ├── main.py
│   ├── app.py
│   ├── database.py
│   ├── detector.py
│   ├── monitor.py
│   ├── state_manager.py
│   ├── monitor_state.py
│   ├── mitre_mapper.py
│   ├── *_collector.py
│   ├── *_baseline.py
│   ├── *_detector.py
│   ├── *_monitor.py
│   └── test_*.py
├── static/
│   └── js/
│       └── dashboard.js
├── templates/
│   └── index.html
├── generate_logs.py
├── requirements.txt
├── .gitignore
└── README.md
```

## ⚙️ Installation

### 1. Clone the repository

```bash
git clone https://github.com/Gokulsp858/ThreadWatch.git
cd ThreadWatch
```

### 2. Create a virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Create runtime directories

```bash
mkdir -p logs/services monitored_files reports
mkdir -p -m 700 baselines state
```

### 5. Configure monitoring rules

```bash
cp -n config/network_rules.example.json config/network_rules.json
cp -n config/privilege_rules.example.json config/privilege_rules.json
```

Update the approved administrator username, timezone,
working hours and network monitoring rules for your environment.

Ensure the monitoring user has appropriate system journal access.

### 6. Generate baselines

Review the system and establish a trusted initial state.

```bash
python -m src.fim_baseline
python -m src.account_baseline
python -m src.group_baseline
python -m src.sudoers_baseline
python -m src.listening_port_baseline
```

### 7. Verify configuration

```bash
python -m src.main --check
```

### 8. Start ThreadWatch

```bash
python -m src.main
```

Open the dashboard:

http://127.0.0.1:5001

Press Ctrl+C to stop the managed services.

## 🔗 API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/` | GET | Security dashboard |
| `/api/alerts` | GET | Security alerts and statistics |
| `/api/mitre` | GET | MITRE ATT&CK statistics |
| `/alert/<id>/status` | POST | Update incident status |

## 🧪 Testing and Validation

Run the automated unit tests:

```bash
python -m unittest discover -b -s src -t . -p "test_*.py"
```

### Recorded Local Test Results

| Metric | Result |
|--------|--------|
| Total automated tests | 184 |
| Passed | 184 |
| Failed | 0 |
| Errors | 0 |
| Skipped | 0 |
| Test pass rate | 100% |
| Managed services | 14/14 healthy |
| Dashboard API | Healthy |
| Database integrity | Passed |
| Restart verification | Passed |

Successfully tested in a Kali Linux virtual machine environment.

## 🖥️ Centralized Service Management

ThreadWatch includes a centralized monitoring manager with:

- Preflight configuration validation
- Automatic service startup
- Periodic health checks
- Automatic service restart
- Individual service logging
- Graceful shutdown

The default manager launches 14 processes, including
the dashboard. Optional Scapy packet capture requires
separate configuration.

## 🔐 Security and Privacy

The following runtime information is excluded from GitHub:

- Security databases
- System logs
- Account and group baselines
- Network packet captures
- Persistent monitoring state
- Local administrator configuration
- Virtual environments
- Backup files

## 📚 Learning Outcomes

- Security Information and Event Management (SIEM) concepts
- Security Operations Center workflows
- Linux security monitoring
- Network traffic analysis
- Threat detection engineering
- Security event correlation
- MITRE ATT&CK framework
- Incident investigation
- Python automation
- REST API development
- Database management
- Automated software testing

## 🚧 Limitations

- Designed for single-host Linux monitoring.
- Polling may miss short-lived events.
- Sudoers monitoring uses file metadata.
- Some process information requires additional permissions.
- The local Flask development server is intended for lab use.
- Detection accuracy depends on configured rules and baselines.

## 🔮 Future Enhancements

- Interactive cloud-hosted demonstration
- Advanced incident correlation
- Automated security reports
- Risk-based alert prioritization
- Multi-host monitoring
- Email notifications

## 👨‍💻 Author

**Gokul S P**

B.E. Artificial Intelligence and Data Science

Cybersecurity | SOC | Network Security | Python

GitHub: [Gokulsp858](https://github.com/Gokulsp858)

## ⚖️ Disclaimer

ThreadWatch is developed for educational purposes,
defensive security monitoring and authorized laboratory environments.

Use this project only on systems you own or have permission to monitor.
