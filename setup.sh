#!/bin/bash
# setup.sh - One-click setup for firewall

echo "=== Firewall Setup Script ==="

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
  echo "Please run as root: sudo ./setup.sh"
  exit 1
fi

# Update system
echo "[1] Updating system..."
apt update
apt upgrade -y

# Install dependencies
echo "[2] Installing dependencies..."
apt install -y python3 python3-pip python3-venv
apt install -y iptables libnetfilter-queue-dev

# Create virtual environment
echo "[3] Creating virtual environment..."
python3 -m venv .venv

# Activate and install Python packages
echo "[4] Installing Python packages..."
source .venv/bin/activate
pip install --upgrade pip
pip install scapy netfilterqueue

# Create directory structure
echo "[5] Creating directory structure..."
mkdir -p logs scripts

# Make scripts executable
chmod +x firewall.py
chmod +x rule_manager.py

echo ""
echo "=== SETUP COMPLETE ==="
echo "1. Edit rules.json and web_rules.json for your rules"
echo "2. Run firewall: sudo .venv/bin/python firewall.py"
echo "3. Manage rules: python rule_manager.py"
echo ""
echo "Test from another VM:"
echo "  ping 8.8.8.8"
echo "  curl http://facebook.com"