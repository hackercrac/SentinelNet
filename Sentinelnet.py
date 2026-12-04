import json, time, hmac, hashlib
import numpy as np
from collections import defaultdict
from scapy.all import sniff, IP, TCP, UDP
from sklearn.ensemble import IsolationForest
from cryptography.fernet import Fernet

WINDOW = 5          # seconds per traffic window
TRAIN_WINDOWS = 12  # windows used to learn "normal"

# --- Crypto: encrypt alerts (Fernet) and sign them (HMAC-SHA256) ---
ENC_KEY = Fernet.generate_key()
SIGN_KEY = b"change-this-secret-key"
fernet = Fernet(ENC_KEY)

def secure_alert(alert: dict) -> dict:
    raw = json.dumps(alert).encode()
    token = fernet.encrypt(raw)
    sig = hmac.new(SIGN_KEY, token, hashlib.sha256).hexdigest()
    return {"data": token.decode(), "sig": sig}

def verify_and_read(packet: dict) -> dict:
    expected = hmac.new(SIGN_KEY, packet["data"].encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, packet["sig"]):
        raise ValueError("Tampered alert!")
    return json.loads(fernet.decrypt(packet["data"].encode()))

# --- Networking: capture a window of packets and extract features ---
def capture_features():
    pkts = sniff(timeout=WINDOW, store=True)
    src_ips, ports, size = set(), set(), 0
    syn = 0
    for p in pkts:
        if IP in p:
            src_ips.add(p[IP].src)
            size += len(p)
        if TCP in p:
            ports.add(p[TCP].dport)
            if p[TCP].flags == "S":
                syn += 1
        elif UDP in p:
            ports.add(p[UDP].dport)
    return [len(pkts), len(src_ips), len(ports), size, syn]

# --- AI: Isolation Forest learns normal traffic, flags outliers ---
def main():
    print(f"Learning normal traffic for {TRAIN_WINDOWS * WINDOW}s...")
    train = [capture_features() for _ in range(TRAIN_WINDOWS)]
    model = IsolationForest(contamination=0.05, random_state=42).fit(np.array(train))
    print("Model trained. Monitoring... (Ctrl+C to stop)")

    while True:
        feats = capture_features()
        if model.predict([feats])[0] == -1:
            alert = {
                "time": time.strftime("%H:%M:%S"),
                "packets": feats[0], "unique_ips": feats[1],
                "unique_ports": feats[2], "bytes": feats[3],
                "syn_packets": feats[4],
                "hint": "Possible port scan or flood" if feats[4] > 50 else "Unusual traffic",
            }
            secured = secure_alert(alert)
            print("ALERT (encrypted):", secured["data"][:40], "...")
            print("Decrypted check:", verify_and_read(secured))

if __name__ == "__main__":
    main()