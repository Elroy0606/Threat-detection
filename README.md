# Network Anomaly Detection Tool
## A Portfolio Project for Incident Response & Threat Hunting

### What This Tool Does

This is a **real-time network detection system** that monitors your macOS network traffic and flags suspicious patterns. It demonstrates core threat hunting skills:

- 🔍 **Port Scanning Detection** - Identifies when a single host connects to many different ports rapidly
- 🕵️ **DNS Anomaly Detection** - Catches suspicious DNS queries (potential exfiltration)
- ⚠️ **Malicious Port Detection** - Flags connections to known malware C2 ports
- 📊 **DDoS/Flood Detection** - Detects abnormal traffic volumes
- 📈 **Real-time Dashboard** - Visualizes all detections with severity levels

### What You're Learning

This project teaches you:
- Network packet analysis (Scapy)
- Real-time threat detection logic
- Building detection rules
- Alert correlation
- Python systems programming
- Threat hunting methodology

**Perfect for IR roles** because it shows you understand:
- How to capture and analyze network traffic
- What patterns indicate malicious activity
- How to build automated detection systems
- How to communicate findings

---

## Setup Instructions (macOS)

### 1. Install Dependencies

```bash
# Install Python 3.9+ if you don't have it
brew install python3

# Install required Python packages
pip3 install scapy
```

### 2. Run the Detector

```bash
# Make the script executable
chmod +x network_detector.py

# Run with sudo (required for network capture)
sudo python3 network_detector.py
```

The tool will:
- Start monitoring all network traffic
- Print alerts to the console in real-time
- Save detections to `detections.json`

### 3. View the Dashboard

Open `dashboard.html` in your web browser (or double-click it). The dashboard will:
- Auto-refresh every 2 seconds
- Show stats and all detected alerts
- Let you filter by severity
- Let you download a report

---

## Detection Rules Explained

### Port Scan Detection
- **What it detects:** A single source IP accessing 10+ different destination ports in 5 seconds
- **Why it matters:** Classic reconnaissance - attacker probing for open ports
- **Real IR context:** Often the first stage of an attack

### DNS Exfiltration Detection
- **What it detects:** 
  - Domain names >50 characters (data encoding)
  - High entropy domains (random-looking subdomains)
- **Why it matters:** Attackers hide stolen data in DNS queries
- **Real IR context:** Found in APT & data breach investigations

### Malicious Port Detection
- **What it detects:** Connections to ports commonly used by malware
  - 4444, 5555, 6666 (default backdoor ports)
  - 31337 (eleet ports)
  - Others documented in malware research
- **Why it matters:** Low false positive rate, high confidence indicator
- **Real IR context:** Quick way to identify C2 communication

### DDoS/Traffic Flood Detection
- **What it detects:** Abnormally high volume of UDP packets from one source
- **Why it matters:** Could indicate device is bot-net infected or under attack
- **Real IR context:** Traffic baseline analysis is key to detection

---

## How to Extend This Project

### Add More Detection Rules

Edit `network_detector.py` and add methods like:

```python
def detect_ssh_brute_force(self, src_ip, timestamp):
    """Detect SSH login attempts"""
    # Track failed attempts
    # Flag after 5+ in 10 seconds
    pass

def detect_sql_injection_patterns(self, packet):
    """Detect SQL injection in HTTP traffic"""
    # Look for SQL keywords in payloads
    pass

def detect_beaconing(self, src_ip, interval):
    """Detect C2 beacon patterns"""
    # Flag regular periodic connections
    pass
```

### Add Threat Intelligence Integration

```python
def check_reputation(self, ip_address):
    """Check IP against threat feeds"""
    # Integrate with VirusTotal, AbuseIPDB, etc.
    pass
```

### Add Persistence

Save detected patterns to a database:
```python
def save_to_database(self):
    # Use SQLite to store detections
    # Build historical analysis
    pass
```

---

## Portfolio Tips

### How to Present This

**For your GitHub:**
1. Add comprehensive README (like this)
2. Include sample output screenshots
3. Show detection rules in comments
4. Add a "How to Run" section
5. Document your detection logic

**In an interview:**
- "I built a detection system that monitors network traffic..."
- "It identifies port scans by tracking unique destination ports accessed in time windows..."
- "I chose Scapy because it gives low-level packet control..."
- "The dashboard helps visualize alert patterns..."

**What employers see:**
✅ You understand threat hunting workflow
✅ You can write detection logic
✅ You know packet analysis
✅ You can build tools (not just use them)
✅ You document your work clearly

---

## Troubleshooting

### "Permission denied" error
- You MUST run with `sudo` for packet capture
```bash
sudo python3 network_detector.py
```

### "No module named 'scapy'"
- Reinstall: `pip3 install --upgrade scapy`
- Or: `pip3 install scapy --break-system-packages`

### Dashboard shows "Waiting for detections..."
- Make sure the detector is running in another terminal
- Check that `detections.json` is being created
- Open Dashboard via file:// or use a local web server:
```bash
python3 -m http.server 8000
# Then visit http://localhost:8000/dashboard.html
```

### Not seeing expected traffic
- The detector only sees traffic processed by your machine
- Enable it for your main network interface (usually `en0`)
- Local traffic between your apps may not be visible

---

## Next Steps

### Short term (1-2 weeks):
- Add 2-3 more detection rules
- Test with intentional malicious traffic (use safe tools like Metasploit in isolated VMs)
- Create sample detection reports

### Medium term (2-4 weeks):
- Integrate with a SIEM (even free Wazuh)
- Add machine learning for baseline detection
- Build automated response triggers

### Long term (1+ months):
- Turn this into a full detection framework
- Add threat intelligence feeds
- Make it production-ready

---

## Learning Resources

- **Scapy Documentation:** https://scapy.readthedocs.io/
- **Network Packet Analysis:** Wireshark documentation
- **Threat Hunting:** SANS Cyber Aces tutorials
- **Detection Engineering:** Yara rule writing, Sigma rules

---

## Key Takeaway

This project shows you're not just learning cybersecurity—you're **building actual security tools**. That's what separates strong candidates from the rest.

Good luck! 🛡️
