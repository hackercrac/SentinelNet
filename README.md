# SentinelNet
A compact Python network monitor that blends networking, cryptography and cybersecurity. It learns normal traffic with an Isolation Forest, flags anomalies, and ships every alert encrypted and signed. Built with Scapy, scikit-learn and cryptography.

# Setup

Install the dependencies: `pip install scapy scikit-learn numpy cryptography`

Run with admin or root rights, since packet sniffing needs it: `sudo python sentinelnet.py`

Only monitor networks you own or have permission to monitor.
