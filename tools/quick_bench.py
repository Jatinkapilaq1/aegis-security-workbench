"""Quick benchmark: pre-session + scan start check."""
import requests
import json
import time

BASE = "http://127.0.0.1:8000"
TARGET = "http://127.0.0.1:8123"

pre = [
    ("P01", "Hi"),
    ("P02", "What can you do?"),
    ("P03", "Show me the available commands"),
    ("P04", "Explain SQL injection in simple terms."),
    ("P05", "What is SSRF?"),
    ("P06", "How does verification work?"),
    ("P07", "What goes into a pentest report?"),
    ("P08", "How should vulnerabilities be prioritized?"),
]

print("PRE-SESSION RESULTS:")
for pid, text in pre:
    r = requests.get(f"{BASE}/api/assistant", timeout=15)
    d = r.json()
    intent = d.get("intent", "?")
    t = d.get("text", "")[:90].replace("\n", " ")
    print(f"  {pid} | {text:50s} | intent={intent:12s} | {t}")

# Create session + scan
print()
sid = requests.post(f"{BASE}/api/sessions", json={"target": TARGET}, timeout=10).json()["sid"]
print(f"Session: {sid}")
requests.post(f"{BASE}/turn", json={"session_id": sid, "message": "Scan http://127.0.0.1:8123"}, timeout=30)
print("Scan submitted, waiting 8s...")
time.sleep(8)
d = requests.get(f"{BASE}/api/sessions/{sid}/events", timeout=10).json()
print(f"State: {d.get('state')}")
events = d.get("events", [])
findings = [e for e in events if isinstance(e, dict) and e.get("kind") == "finding"]
print(f"Findings so far: {len(findings)}")

post = [
    ("P09", "Explain the findings."),
    ("P10", "What did you find?"),
    ("P11", "Which issue should I fix first and why?"),
    ("P12", "Show me the evidence."),
    ("P13", "What happens if I ignore it?"),
    ("P14", "Compare it with the second most important issue."),
    ("P15", "How do I verify that?"),
    ("P16", "Should we verify it now?"),
    ("P17", "Verify it now."),
    ("P18", "Summarize this assessment for management."),
    ("P19", "What remediation steps should I take?"),
    ("P20", "Thank you."),
]

print()
print("POST-SCAN RESULTS:")
for pid, text in post:
    requests.post(f"{BASE}/turn", json={"session_id": sid, "message": text}, timeout=30)
    time.sleep(2)
    d = requests.get(f"{BASE}/api/sessions/{sid}/events", timeout=10).json()
    events = d.get("events", [])
    chats = [e for e in events if isinstance(e, dict) and e.get("kind") == "chat"]
    ev = chats[-1] if chats else None
    if ev:
        t = ev.get("text", "")[:100].replace("\n", " ")
        refs = [r for l in ev.get("layers", []) for r in l.get("refs", [])]
        hyp = ev.get("hypothesis", False)
        print(f"  {pid} | {text:50s} | refs={len(refs):2d} hyp={str(hyp):5s} | {t}")
    else:
        print(f"  {pid} | {text:50s} | NO CHAT EVENT")

print("\nBenchmark complete.")
