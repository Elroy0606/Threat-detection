#!/usr/bin/env python3
"""
Network Anomaly Detection Tool
Monitors live network traffic and flags suspicious patterns
Built for macOS using Scapy
"""

import sys
import json
import time
from datetime import datetime
from collections import defaultdict, deque
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS, DNSQR
import threading
import os

# Color codes for terminal output
class Colors:
    RED = '\033[91m'
    YELLOW = '\033[93m'
    GREEN = '\033[92m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

class NetworkDetector:
    def __init__(self, output_file="detections.json"):
        self.detections = []
        self.output_file = output_file
        self.traffic_log = []
        self.max_log_size = 10000
        
        # Tracking for anomalies
        self.port_scan_tracker = defaultdict(lambda: {"ports": set(), "timestamps": deque(maxlen=100)})
        self.dns_queries = defaultdict(int)
        self.connection_tracker = defaultdict(lambda: {"count": 0, "timestamps": deque(maxlen=100)})
        self.packet_count = 0
        
        # Thresholds
        self.port_scan_threshold = 10  # ports in 5 seconds = port scan
        self.dns_query_threshold = 50  # queries in 10 seconds = DNS anomaly
        self.connection_threshold = 100  # connections in 10 seconds = potential DDoS
        
        self.lock = threading.Lock()
        
    def detect_port_scan(self, src_ip, dst_port, timestamp):
        """Detect potential port scanning activity"""
        tracker = self.port_scan_tracker[src_ip]
        tracker["ports"].add(dst_port)
        tracker["timestamps"].append(timestamp)
        
        # Check if scanning threshold exceeded in recent window
        if len(tracker["timestamps"]) > self.port_scan_threshold:
            recent_time = tracker["timestamps"][-1] - tracker["timestamps"][0]
            if recent_time < 5:  # 5 second window
                return True
        return False
    
    def detect_dns_exfiltration(self, query_name, timestamp):
        """Detect potential DNS-based data exfiltration"""
        # Long domain names or suspicious patterns
        if len(query_name) > 50:
            return True, "Suspiciously long DNS query"
        
        # High entropy domains (lots of random characters)
        letters = sum(1 for c in query_name if c.isalpha())
        if letters > 0:
            entropy = len(set(query_name)) / len(query_name)
            if entropy > 0.8 and len(query_name) > 20:
                return True, "High entropy domain (possible exfiltration)"
        
        return False, None
    
    def detect_unusual_ports(self, dst_port):
        """Detect connections to unusual/suspicious ports"""
        malicious_ports = {
            4444, 5555, 6666, 6667,  # Common backdoor ports
            9999, 31337,               # Known malware ports
            8888,                      # Often used for C2
            12345, 54321               # Common default malware ports
        }
        
        if dst_port in malicious_ports:
            return True
        
        return False
    
    def detect_icmp_flood(self, timestamp):
        """Detect ICMP flood patterns"""
        # This would require more sophisticated tracking
        # For now, just flag excessive ICMP
        pass
    
    def log_detection(self, detection_type, severity, src_ip, dst_ip, details):
        """Log a detection event"""
        detection = {
            "timestamp": datetime.now().isoformat(),
            "type": detection_type,
            "severity": severity,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "details": details
        }
        
        with self.lock:
            self.detections.append(detection)
        
        # Print to console
        severity_color = {
            "high": Colors.RED,
            "medium": Colors.YELLOW,
            "low": Colors.BLUE
        }.get(severity, Colors.WHITE)
        
        print(f"\n{severity_color}[{severity.upper()}]{Colors.RESET} {Colors.BOLD}{detection_type}{Colors.RESET}")
        print(f"  Source: {src_ip} → Destination: {dst_ip}")
        print(f"  Details: {details}")
        print(f"  Time: {detection['timestamp']}")
    
    def packet_callback(self, packet):
        """Process each captured packet"""
        with self.lock:
            self.packet_count += 1
        
        try:
            if IP in packet:
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                timestamp = time.time()
                
                # Log packet
                self.traffic_log.append({
                    "timestamp": timestamp,
                    "src": src_ip,
                    "dst": dst_ip
                })
                if len(self.traffic_log) > self.max_log_size:
                    self.traffic_log.pop(0)
                
                # TCP traffic analysis
                if TCP in packet:
                    dst_port = packet[TCP].dport
                    
                    # Check for port scanning
                    if self.detect_port_scan(src_ip, dst_port, timestamp):
                        self.log_detection(
                            "PORT SCAN DETECTED",
                            "high",
                            src_ip,
                            dst_ip,
                            f"Multiple ports accessed: {len(self.port_scan_tracker[src_ip]['ports'])} ports in 5 seconds"
                        )
                    
                    # Check for unusual ports
                    if self.detect_unusual_ports(dst_port):
                        self.log_detection(
                            "SUSPICIOUS PORT CONNECTION",
                            "medium",
                            src_ip,
                            dst_ip,
                            f"Connection to known malware port: {dst_port}"
                        )
                
                # DNS traffic analysis
                if DNS in packet:
                    dns_layer = packet[DNS]
                    
                    if dns_layer.qr == 0:  # DNS query
                        query_name = dns_layer.qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                        
                        # Check for DNS exfiltration
                        is_suspicious, reason = self.detect_dns_exfiltration(query_name, timestamp)
                        if is_suspicious:
                            self.log_detection(
                                "SUSPICIOUS DNS QUERY",
                                "medium",
                                src_ip,
                                dst_ip,
                                f"Domain: {query_name} - {reason}"
                            )
                        
                        # Track DNS queries
                        with self.lock:
                            self.dns_queries[src_ip] += 1
                
                # UDP traffic (could indicate DDoS or tunneling)
                if UDP in packet:
                    dst_port = packet[UDP].dport
                    
                    # Flag unusual UDP activity
                    with self.lock:
                        self.connection_tracker[src_ip]["count"] += 1
                        self.connection_tracker[src_ip]["timestamps"].append(timestamp)
                    
                    if self.connection_tracker[src_ip]["count"] > self.connection_threshold:
                        recent_time = self.connection_tracker[src_ip]["timestamps"][-1] - self.connection_tracker[src_ip]["timestamps"][0]
                        if recent_time < 10:
                            self.log_detection(
                                "POTENTIAL DDoS ACTIVITY",
                                "high",
                                src_ip,
                                dst_ip,
                                f"High volume of UDP packets: {self.connection_tracker[src_ip]['count']} in {recent_time:.1f}s"
                            )
        
        except Exception as e:
            pass  # Skip malformed packets
    
    def save_detections(self):
        """Periodically save detections to file"""
        while True:
            time.sleep(10)
            with self.lock:
                with open(self.output_file, 'w') as f:
                    json.dump(self.detections, f, indent=2)
    
    def print_stats(self):
        """Print statistics periodically"""
        while True:
            time.sleep(30)
            with self.lock:
                print(f"\n{Colors.CYAN}{'='*60}")
                print(f"📊 NETWORK DETECTION STATISTICS")
                print(f"{'='*60}{Colors.RESET}")
                print(f"Total packets analyzed: {self.packet_count}")
                print(f"Total detections: {len(self.detections)}")
                print(f"Unique sources tracked: {len(self.port_scan_tracker)}")
                
                if self.detections:
                    high_severity = len([d for d in self.detections if d['severity'] == 'high'])
                    print(f"High severity alerts: {high_severity}")
                print(f"{Colors.CYAN}{'='*60}{Colors.RESET}\n")
    
    def start(self, interface=None):
        """Start the network detector"""
        print(f"\n{Colors.BOLD}{Colors.GREEN}")
        print("╔════════════════════════════════════════╗")
        print("║   NETWORK ANOMALY DETECTION TOOL       ║")
        print("║   Real-time Threat Hunting             ║")
        print("╚════════════════════════════════════════╝")
        print(f"{Colors.RESET}\n")
        
        # Start background threads
        save_thread = threading.Thread(target=self.save_detections, daemon=True)
        save_thread.start()
        
        stats_thread = threading.Thread(target=self.print_stats, daemon=True)
        stats_thread.start()
        
        print(f"{Colors.YELLOW}⚠️  This tool requires elevated privileges (sudo){Colors.RESET}")
        print(f"{Colors.BLUE}Monitoring network traffic...{Colors.RESET}")
        print(f"Detections saved to: {self.output_file}\n")
        print(f"{Colors.CYAN}Press Ctrl+C to stop{Colors.RESET}\n")
        
        try:
            # Start sniffing
            sniff(prn=self.packet_callback, store=False, iface=interface)
        
        except KeyboardInterrupt:
            print(f"\n\n{Colors.BOLD}{Colors.YELLOW}Stopping detector...{Colors.RESET}")
            with self.lock:
                with open(self.output_file, 'w') as f:
                    json.dump(self.detections, f, indent=2)
            
            print(f"{Colors.GREEN}Final detections saved to {self.output_file}{Colors.RESET}")
            print(f"{Colors.CYAN}Total alerts generated: {len(self.detections)}{Colors.RESET}\n")


if __name__ == "__main__":
    if os.geteuid() != 0:
        print(f"{Colors.RED}ERROR: This tool must be run with sudo{Colors.RESET}")
        print("Usage: sudo python3 network_detector.py")
        sys.exit(1)
    
    detector = NetworkDetector()
    
    # Optional: specify network interface
    # Common macOS interfaces: en0, en1, wifi
    detector.start()
