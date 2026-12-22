#!/usr/bin/env python3
"""
Simple Firewall for Beginners
Phase 1 & 2: IP Blocking + Web Filtering
"""

import json
import os
import sys
import re
import time
from datetime import datetime
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, ICMP, Raw

# ────────────────────────────────────────────────
# CONFIGURATION (Edit these)
# ────────────────────────────────────────────────

QUEUE_NUM = 1
RULES_FILE = "rules.json"
WEB_RULES_FILE = "web_rules.json"
LOG_FILE = "logs/traffic.log"
RATE_LIMIT = {}  # Track connection attempts: {"ip:port": [timestamp1, timestamp2]}

# ────────────────────────────────────────────────
# LOAD RULES FROM JSON
# ────────────────────────────────────────────────

def load_json_rules(filename):
    """Load rules from JSON file - simple error handling"""
    try:
        with open(filename, 'r') as f:
            data = json.load(f)
        print(f"[✓] Loaded {filename}")
        return data.get('rules', [])
    except FileNotFoundError:
        print(f"[!] {filename} not found. Using empty rules.")
        return []
    except json.JSONDecodeError:
        print(f"[!] Error reading {filename}. Check JSON format.")
        return []

# Load both rule sets
general_rules = load_json_rules(RULES_FILE)
web_rules = load_json_rules(WEB_RULES_FILE)

# ────────────────────────────────────────────────
# LOGGING SYSTEM (Simple)
# ────────────────────────────────────────────────

def write_log(action, packet_info, reason):
    """Write log entry to file"""
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    log_entry = f"{timestamp} | {action} | {packet_info} | Reason: {reason}\n"
    
    # Ensure logs directory exists
    os.makedirs("logs", exist_ok=True)
    
    with open(LOG_FILE, "a") as f:
        f.write(log_entry)
    
    # Also print to console
    print(f"[{timestamp}] {action}: {packet_info} - {reason}")

# ────────────────────────────────────────────────
# PACKET ANALYSIS HELPERS
# ────────────────────────────────────────────────

def get_packet_info(pkt):
    """Extract readable info from packet"""
    if not IP in pkt:
        return "Non-IP packet"
    
    src = pkt[IP].src
    dst = pkt[IP].dst
    proto = pkt[IP].proto
    
    # Protocol names
    proto_names = {1: "ICMP", 6: "TCP", 17: "UDP"}
    proto_str = proto_names.get(proto, f"Proto-{proto}")
    
    info = f"{src} → {dst} ({proto_str})"
    
    # Add port info for TCP/UDP
    if TCP in pkt:
        info += f" Ports: {pkt[TCP].sport}→{pkt[TCP].dport}"
    elif UDP in pkt:
        info += f" Ports: {pkt[UDP].sport}→{pkt[UDP].dport}"
    
    return info

def is_http(pkt):
    """Check if packet is HTTP"""
    if TCP in pkt and Raw in pkt:
        payload = bytes(pkt[Raw]).lower()
        # Check for HTTP methods
        http_methods = [b'get ', b'post ', b'head ', b'put ', b'delete ']
        return any(payload.startswith(method) for method in http_methods)
    return False

def get_http_host(pkt):
    """Extract Host from HTTP packet"""
    if TCP in pkt and Raw in pkt:
        try:
            payload = bytes(pkt[Raw])
            # Simple regex to find Host header
            match = re.search(rb'Host:\s*([^\r\n]+)', payload, re.IGNORECASE)
            if match:
                return match.group(1).decode('utf-8', errors='ignore').strip()
        except:
            pass
    return None

# ────────────────────────────────────────────────
# RULE CHECKING
# ────────────────────────────────────────────────

def check_general_rules(pkt):
    """Check against general IP/port rules"""
    for rule in general_rules:
        if check_single_rule(pkt, rule):
            return rule
    
    return None  # No rule matched

def check_single_rule(pkt, rule):
    """Check if packet matches a single rule"""
    rule_type = rule.get('type', '')
    
    # IP-based rule
    if rule_type == 'ip' and IP in pkt:
        rule_ip = rule.get('value', '')
        if rule_ip == pkt[IP].src or rule_ip == pkt[IP].dst:
            return True
    
    # Port-based rule
    elif rule_type == 'port' and IP in pkt:
        rule_port = rule.get('value', 0)
        # Check TCP
        if TCP in pkt and pkt[TCP].dport == rule_port:
            return True
        # Check UDP
        if UDP in pkt and pkt[UDP].dport == rule_port:
            return True
    
    # Protocol-based rule
    elif rule_type == 'protocol':
        rule_proto = rule.get('value', '').lower()
        if rule_proto == 'icmp' and ICMP in pkt:
            return True
        if rule_proto == 'tcp' and TCP in pkt:
            return True
        if rule_proto == 'udp' and UDP in pkt:
            return True
    
    return False

def check_web_rules(pkt):
    """Check against web filtering rules"""
    # Only check web rules for HTTP traffic
    if not is_http(pkt):
        return None
    
    host = get_http_host(pkt)
    if not host:
        return None
    
    # Check domain rules
    for rule in web_rules:
        rule_type = rule.get('type', '')
        rule_value = rule.get('value', '').lower()
        
        if rule_type == 'domain' and rule_value in host.lower():
            return rule
        
        # Keyword search in host
        if rule_type == 'keyword' and rule_value in host.lower():
            return rule
    
    return None

# ────────────────────────────────────────────────
# RATE LIMITING (Simple)
# ────────────────────────────────────────────────

def check_rate_limit(pkt):
    """Basic rate limiting - block if too many connections"""
    if not IP in pkt or not TCP in pkt:
        return "allow"
    
    key = f"{pkt[IP].src}:{pkt[TCP].dport}"
    now = time.time()
    
    # Initialize if first time
    if key not in RATE_LIMIT:
        RATE_LIMIT[key] = []
    
    # Remove old timestamps (older than 60 seconds)
    RATE_LIMIT[key] = [t for t in RATE_LIMIT[key] if now - t < 60]
    
    # Check if exceeds limit (3 per minute)
    if len(RATE_LIMIT[key]) >= 3:
        return "block"
    
    # Add current timestamp
    RATE_LIMIT[key].append(now)
    return "allow"

# ────────────────────────────────────────────────
# MAIN DECISION FUNCTION
# ────────────────────────────────────────────────

def decide_packet_action(pkt):
    """
    Decide what to do with packet
    Order: Web rules → General rules → Rate limit → Allow
    """
    
    # 1. Check web rules first (if HTTP traffic)
    web_rule = check_web_rules(pkt)
    if web_rule:
        return web_rule.get('action', 'allow'), web_rule.get('reason', 'Web rule')
    
    # 2. Check general rules (IP/Port)
    general_rule = check_general_rules(pkt)
    if general_rule:
        return general_rule.get('action', 'allow'), general_rule.get('reason', 'General rule')
    
    # 3. Check rate limiting for TCP
    if TCP in pkt:
        rate_action = check_rate_limit(pkt)
        if rate_action == "block":
            return "block", "Rate limit exceeded"
    
    # 4. Default: allow
    return "allow", "Default policy"

# ────────────────────────────────────────────────
# NFQUEUE CALLBACK
# ────────────────────────────────────────────────

def process_packet(packet):
    """Process each packet from NetfilterQueue"""
    try:
        # Convert to Scapy packet
        pkt = IP(packet.get_payload())
    except:
        packet.accept()
        return
    
    # Get packet info for logging
    packet_info = get_packet_info(pkt)
    
    # Decide action
    action, reason = decide_packet_action(pkt)
    
    # Log the action
    write_log(action.upper(), packet_info, reason)
    
    # Apply action
    if action == "block":
        packet.drop()
    else:
        packet.accept()

# ────────────────────────────────────────────────
# MAIN
# ────────────────────────────────────────────────

def setup_iptables():
    """Setup iptables rules for testing"""
    print("[*] Setting up iptables rules...")
    # Clear existing rules
    os.system("iptables -F 2>/dev/null")
    os.system("iptables -X 2>/dev/null")
    
    # Redirect traffic through NFQUEUE
    subprocess.run(["iptables", "-A", "FORWARD", "-j", "NFQUEUE", "--queue-num", str(QUEUE_NUM)], check=False)
    
    # For testing on local machine
    subprocess.run(["iptables", "-A", "FORWARD", "-j", "NFQUEUE", "--queue-num", str(QUEUE_NUM)], check=False)
    subprocess.run(["iptables", "-A", "FORWARD", "-j", "NFQUEUE", "--queue-num", str(QUEUE_NUM)], check=False)
    
    print("[✓] iptables rules set")

def cleanup():
    """Cleanup iptables rules"""
    print("\n[*] Cleaning up...")
    os.system("iptables -F 2>/dev/null")
    os.system("iptables -X 2>/dev/null")
    print("[✓] Cleanup complete")

def main():
    """Main function"""
    # Check root
    if os.geteuid() != 0:
        print("[!] Please run as root: sudo python firewall.py")
        sys.exit(1)
    
    print("═" * 60)
    print("       SIMPLE FIREWALL - BEGINNER VERSION")
    print("═" * 60)
    print(f"General rules: {len(general_rules)} rules")
    print(f"Web rules: {len(web_rules)} rules")
    print(f"Log file: {LOG_FILE}")
    print("═" * 60)
    print("[*] Starting firewall... Press Ctrl+C to stop")
    
    try:
        # Setup iptables
        setup_iptables()
        
        # Create NetfilterQueue
        nfqueue = NetfilterQueue()
        nfqueue.bind(QUEUE_NUM, process_packet)
        
        print("[✓] Firewall is running. Monitoring traffic...")
        print("[*] Check logs/traffic.log for details")
        print("-" * 60)
        
        # Run forever
        nfqueue.run()
        
    except KeyboardInterrupt:
        print("\n[*] Stopping firewall...")
    except Exception as e:
        print(f"[!] Error: {e}")
    finally:
        # Unbind and cleanup
        try:
            nfqueue.unbind()
        except:
            pass
        cleanup()

if __name__ == "__main__":
    main()
