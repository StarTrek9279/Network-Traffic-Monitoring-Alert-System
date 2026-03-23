# 📡 Network Traffic Monitoring & Alert System

A modular **real-time network monitoring system** built using Python and Scapy.

This project captures live network packets, analyzes them using sliding window techniques, detects anomalies through a rule-based alert engine, and stores structured data in SQLite for post-analysis and visualization.

---

## 🚀 Features

### 📥 Packet Capture

* Live packet sniffing using Scapy
* Supports custom interface selection
* Kernel-level filtering (TCP, UDP, ICMP, etc.)

### 📊 Real-Time Analytics

* Sliding window computation for:

  * Packet rate (packets/sec)
  * Bandwidth usage (bytes/sec)
* Protocol distribution tracking
* Traffic direction classification (Inbound / Outbound / Loopback)

### 🚨 Alert Engine

* Rule-based detection system
* Supports:

  * Packet-level rules
  * Window-based rules
* Configurable thresholds and cooldowns

### 📏 Implemented Rules

* High Packet Rate Detection
* High Bandwidth Detection
* Suspicious Port Detection

### 🗄️ Database Storage

* SQLite-based storage
* Stores:

  * Packets
  * Flows (5-tuple tracking)
  * Alerts
* Optimized using batching and indexing

### 📈 Analytics & Visualization

* Protocol distribution charts
* Bandwidth vs time graphs
* Top IP communication stats
* Built using Matplotlib

---

## 🧱 Project Structure

```
.
├── run.py
├── alert_engine.py
├── analytics.py
├── basic_rule.py
├── config_loader.py
├── kernel_filtering.py
├── maindatabase.py
├── rule_loader.py
├── rule_manager.py
├── config.json
├── README.md
├── .gitignore
└── tests/
```

---

## ⚙️ Installation

### 1. Clone the Repository

```bash
git clone https://github.com/StarTrek9279/Network-Traffic-Monitoring-Alert-System
cd Network-Traffic-Monitoring-Alert-System
```


---

### 2. Install Dependencies

```bash
python -m pip install scapy matplotlib
```

---

## ▶️ Usage

### Start Monitoring

```bash
python run.py --ifname Wi-Fi --filter tcp
```
```bash
python run.py --ifname Wi-Fi --filter "tcp or udp or icmp"
```


---

### CLI Arguments

| Argument   | Description                    | Default       |
| ---------- | ------------------------------ | ------------- |
| `--config` | Path to config file            | `config.json` |
| `--ifname` | Network interface name         | `Wi-Fi`       |
| `--filter` | BPF filter (tcp/udp/icmp etc.) | `tcp`         |

---

## 📊 Generate Analytics

After stopping capture:

```bash
python analytics.py
```

Generated outputs:

* `plots/distribution_plots_<timestamp>.png`
* `plots/rate_plots_<timestamp>.png`

---

## ⚙️ Configuration

Edit `config.json`:

```json
{
  "paths": {
    "report_dir": "report",
    "plots_dir": "plots",
    "latest_db_file": "latest_db_file.txt"
  },
  "capture": {
    "interface": "Wi-Fi",
    "filter": "tcp"
  },
  "rules": {
    "high_packet_rate": {
      "threshold": 200,
      "cooldown": 30,
      "enabled": true
    },
    "high_bandwidth": {
      "threshold": 5000000,
      "cooldown": 30,
      "enabled": true
    },
    "suspicious_ports": {
      "ports": [21, 23, 445, 3389],
      "enabled": true
    }
  }
}
```

---

## 🧠 How It Works

1. Packets are captured using Scapy
2. Each packet is processed in real time:

   * Protocol detection
   * Direction classification
   * Flow tracking
3. Sliding window computes:

   * Packet rate
   * Bandwidth
4. Alert engine evaluates rules
5. Data is stored in SQLite database
6. Analytics module generates visualizations

---

## 🖼️ Screenshots

### 🖥️ CLI Output
![CLI](Screenshots/cli_output.png)

### 📊 Traffic Distribution

![Distribution](Screenshots/distribution.png)

### 📈 Rate vs Bandwidth

![Rate](Screenshots/rate.png)

---

## ⚠️ Notes

* Requires administrator/root privileges
* Interface names vary across systems
* Large captures may produce large databases

---

## 🔮 Future Improvements

- Add real-time dashboard (web-based UI)
- Optimize database writes using async or buffering strategies
- Add support for exporting reports (CSV / JSON)
- Add multi-interface monitoring support
- Introduce alert notification system (email / webhook)
- Improve CLI with better formatting and controls

---

## 🛠️ Known Issues & Fixes

- High memory usage under heavy traffic (partially optimized with flow limits and batching)
- SQLite write performance can degrade under extremely high packet rates
- Interface naming may differ across systems
- Requires administrative privileges for packet capture

---

## 🧭 Next Steps

- Add selection for last captured databases
- Improve visualization layout and interactivity
- Modularize analytics further for extensibility

---

## 🛠️ Tech Stack

* Python 3
* Scapy
* SQLite
* Matplotlib

---

## 👤 Author

Saumya

---

## ⭐ Acknowledgment

Built as part of learning:

* Network Security
* Packet Analysis
* System Design
