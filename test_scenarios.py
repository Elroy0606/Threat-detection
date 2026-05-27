#!/usr/bin/env python3
"""
Test Scenario Generator
Simulates network attacks to test the detection tool
Run this WHILE the detector is running to see alerts
"""

import subprocess
import time
import sys
import os

class Colors:
    CYAN = '\033[96m'
    YELLOW = '\033[93m'
    GREEN = '\033[92m'
    RED = '\033[91m'
    RESET = '\033[0m'
    BOLD = '\033[1m'

def run_command(cmd):
    """Run a shell command"""
    try:
        result = subprocess.run(cmd, shell=True, capture_output=True, timeout=10)
        return result.returncode == 0
    except:
        return False

def test_port_scanning():
    """Simulate a port scanning attack"""
    print(f"\n{Colors.YELLOW}[TEST] Port Scanning Detection{Colors.RESET}")
    print("Attempting to connect to multiple ports on localhost...")
    
    # Try connecting to various ports (will mostly fail, but generates traffic detector sees)
    ports = [22, 80, 443, 8080, 3306, 5432, 6379, 9200, 27017, 5555]
    
    for port in ports:
        cmd = f"timeout 1 bash -c 'echo > /dev/tcp/127.0.0.1/{port}' 2>/dev/null"
        run_command(cmd)
        print(f"  Probed port {port}")
        time.sleep(0.3)
    
    print(f"{Colors.GREEN}✓ Port scan simulation complete{Colors.RESET}")

def test_dns_queries():
    """Simulate DNS-based exfiltration"""
    print(f"\n{Colors.YELLOW}[TEST] DNS Exfiltration Detection{Colors.RESET}")
    print("Generating suspicious DNS queries...")
    
    # Long domain names (data encoding simulation)
    suspicious_domains = [
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com",
        "this-is-a-very-long-encoded-data-domain-name-that-looks-suspicious.com",
        "z3h4kl9m2p1q8r7v6b5n4c3x2z1y0w9u.c2.com",
    ]
    
    for domain in suspicious_domains:
        cmd = f"nslookup {domain} 8.8.8.8 > /dev/null 2>&1 &"
        run_command(cmd)
        print(f"  Queried: {domain[:50]}...")
        time.sleep(0.5)
    
    print(f"{Colors.GREEN}✓ DNS query simulation complete{Colors.RESET}")

def test_malicious_port_connection():
    """Simulate connection to known malware ports"""
    print(f"\n{Colors.YELLOW}[TEST] Malicious Port Detection{Colors.RESET}")
    print("Simulating connections to known malware ports...")
    
    malware_ports = [4444, 5555, 6666, 31337]
    
    for port in malware_ports:
        cmd = f"timeout 1 bash -c 'echo test > /dev/tcp/127.0.0.1/{port}' 2>/dev/null"
        run_command(cmd)
        print(f"  Attempted connection to port {port}")
        time.sleep(0.5)
    
    print(f"{Colors.GREEN}✓ Malicious port simulation complete{Colors.RESET}")

def test_dns_traffic_volume():
    """Simulate high DNS query volume"""
    print(f"\n{Colors.YELLOW}[TEST] High Volume DNS Activity{Colors.RESET}")
    print("Generating rapid DNS queries...")
    
    domains = [
        "test1.com", "test2.com", "test3.com", "test4.com", "test5.com",
        "test6.com", "test7.com", "test8.com", "test9.com", "test10.com"
    ]
    
    for domain in domains:
        cmd = f"nslookup {domain} 8.8.8.8 > /dev/null 2>&1 &"
        run_command(cmd)
        print(f"  Queried: {domain}")
        time.sleep(0.1)
    
    print(f"{Colors.GREEN}✓ DNS volume simulation complete{Colors.RESET}")

def show_instructions():
    """Show setup instructions"""
    print(f"\n{Colors.BOLD}{Colors.CYAN}")
    print("╔════════════════════════════════════════════════════════╗")
    print("║     NETWORK DETECTION - TEST SCENARIO GENERATOR        ║")
    print("║     Run this while the detector is monitoring          ║")
    print("╚════════════════════════════════════════════════════════╝")
    print(f"{Colors.RESET}")
    
    print(f"\n{Colors.BOLD}Setup Instructions:{Colors.RESET}")
    print("1. Open Terminal 1, run the detector:")
    print(f"   {Colors.YELLOW}sudo python3 network_detector.py{Colors.RESET}")
    print()
    print("2. Open Terminal 2, run test scenarios:")
    print(f"   {Colors.YELLOW}python3 test_scenarios.py{Colors.RESET}")
    print()
    print("3. Open dashboard.html in your browser to see alerts")
    print()
    print(f"{Colors.BOLD}This will simulate:{Colors.RESET}")
    print("  • Port scanning attempts")
    print("  • Suspicious DNS queries")
    print("  • Connections to malware ports")
    print("  • High-volume DNS activity")
    print()

def main():
    show_instructions()
    
    print(f"{Colors.BOLD}Starting test scenarios in 5 seconds...{Colors.RESET}")
    print("(Make sure detector is running!)\n")
    
    for i in range(5, 0, -1):
        print(f"Starting in {i}...", end='\r')
        time.sleep(1)
    
    print("Running tests now!           ")
    
    tests = [
        ("Port Scanning", test_port_scanning),
        ("DNS Queries", test_dns_queries),
        ("Malicious Ports", test_malicious_port_connection),
        ("DNS Volume", test_dns_traffic_volume),
    ]
    
    for name, test_func in tests:
        try:
            test_func()
            time.sleep(2)
        except Exception as e:
            print(f"{Colors.RED}✗ {name} failed: {e}{Colors.RESET}")
    
    print(f"\n{Colors.GREEN}{Colors.BOLD}All test scenarios complete!{Colors.RESET}")
    print(f"{Colors.CYAN}Check your dashboard for detected alerts.{Colors.RESET}")
    print(f"{Colors.YELLOW}Note: Some simulations may not generate detections if thresholds aren't met.{Colors.RESET}\n")

if __name__ == "__main__":
    main()
