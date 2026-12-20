# Firewall Lab: iptables + Python NFQUEUE Packet Filter

A two-VM firewall lab built for the Cyber Security Lab final project (Fall 2025, UMT).
An Ubuntu Server VM works as the firewall/router. A Kali Linux VM is the protected client.
A Python program (NetfilterQueue + Scapy) inspects packets and allows or blocks them using JSON rule files.

> For educational and lab use only. Run it only on machines and networks you own.

## Lab setup (VirtualBox)

| VM | Role | Network |
|---|---|---|
| Ubuntu Server | Firewall / router | Adapter 1: NAT (internet). Adapter 2: Host-only, 192.168.56.102 |
| Kali Linux | Protected client | Host-only, 192.168.56.100, gateway = Ubuntu |

IP forwarding is enabled on the Ubuntu VM (`net.ipv4.ip_forward=1`) so Kali reaches the internet through it.

## What the code does

| File | Purpose |
|---|---|
| `firewall.py` | Sends traffic to a Netfilter queue, checks each packet against the rules, logs it, then accepts or drops it |
| `rule_manager.py` | Menu tool to view and add rules (remove and test are not built yet) |
| `rules.json` | General rules: IP, port and protocol |
| `web_rules.json` | Web rules: domain and keyword, matched against the HTTP Host header |
| `setup.sh` | Installs dependencies and creates a virtual environment (Ubuntu, run as root) |

**Decision order:** web rules, then general rules, then rate limit, then default allow.
Every decision is written to `logs/traffic.log` with time, action, source, destination, ports and reason.

## Rule format

```json
{ "name": "block_telnet", "action": "block", "type": "port", "value": 23, "protocol": "tcp", "reason": "Telnet is insecure" }
```
Types: `ip`, `port`, `protocol` (in `rules.json`); `domain`, `keyword` (in `web_rules.json`).

## Run it

    sudo ./setup.sh
    sudo .venv/bin/python firewall.py     # needs root; Ctrl+C to stop and clean up

Warning: starting the program runs `iptables -F` and `iptables -X` (it clears existing filter rules) and queues INPUT, OUTPUT and FORWARD traffic. Use it only inside the lab VM.

## Evidence

## Evidence

![Ubuntu network adapters](screenshots/01-ubuntu-network-adapters.png)
Ubuntu VM adapters: NAT for internet, host-only for the internal lab network.

![Kali ping to firewall](screenshots/02-kali-ping-firewall.png)
Kali reaches the Ubuntu firewall/router on the host-only network.

![Kali ping to internet](screenshots/03-kali-ping-internet.png)
Kali pings 8.8.8.8 through the Ubuntu router. The first run gets replies; a later run shows 100% loss. I did not record the cause.

![Firewall startup](screenshots/04-firewall-startup.png)
Startup output. In this run the web rules file was misnamed, so web rules loaded as 0 (fixed in this repo).

![Traffic log](screenshots/05-traffic-log.png)
Log output: normal traffic allowed by the default policy, and the rate limiter blocking repeated TCP packets (see Known limitations).

## Known limitations

- Web filtering reads the HTTP Host header only. It cannot see domain names in HTTPS traffic.
- Domain and keyword matching is a substring match, so the keyword `ads` can also match unrelated hosts.
- The rate limiter counts packets, not connections: more than 3 packets per minute from one source IP to one destination port is blocked. It applies to all TCP traffic that no earlier rule matched, not only SSH.
- The `rate_limit` action in `rules.json` is not implemented. The program treats it as allow.
- The `protocol` field on port rules is ignored. A port rule matches TCP and UDP.
- No connection tracking in the Python filter (each packet is judged alone).
- Not production software. It is a learning project.

## What I built

I built this project myself: the VM lab and network setup, the packet filter, the rule files and the rule manager.
