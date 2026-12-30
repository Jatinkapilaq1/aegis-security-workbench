"""Auto-approve consent + run P01-P20 benchmark."""
import requests
import time
import json
from collections import Counter

base = "http://127.0.0.1:8000"
target = "http://127.0.0.1:8123"

# Stop old sessions
for s in requests.get(f"{base}/api/sessions", timeout=10).json():
    if s.get("state") in ("running", "waiting"):
        requests.post(f"{base}/stop", json={"session_id": s["sid"]}, timeout=10)
        print(f"Stopped old session: {s['sid']}")

time.sleep(1)

# Create fresh session
r = requests.post(f"{base}/api/sessions", json={"target": target}, timeout=10)
sid = r.json()["sid"]
print(f"Session: {sid}")

# Submit scan
requests.post(f"{base}/turn", json={"session_id": sid, "message": "Scan http://127.0.0.1:8123"}, timeout=30)
print("Scan submitted")

# Auto-approve consent for up to 120 seconds
for i in range(60):
    d = requests.get(f"{base}/api/sessions/{sid}/events", timeout=10).json()
    state = d.get("state")
    events = d.get("events", [])
    prompts = [e for e in events if isinstance(e, dict) and e.get("kind") == "prompt"]
    findings = [e for e in events if isinstance(e, dict) and e.get("kind") == "finding"]

    if state == "finished":
        print(f"Scan finished after {i * 2}s. Findings: {len(findings)}")
        break

    if prompts:
        requests.post(f"{base}/api/sessions/{sid}/answer", json={"answer": "y"}, timeout=10)

    time.sleep(2)
else:
    d = requests.get(f"{base}/api/sessions/{sid}/events", timeout=10).json()
    state = d.get("state")
    events = d.get("events", [])
    findings = [e for e in events if isinstance(e, dict) and e.get("kind") == "finding"]
    kinds = Counter(e.get("kind") for e in events if isinstance(e, dict))
    print(f"Timeout. state={state} findings={len(findings)} kinds={dict(kinds)}")

# === POST-SCAN QUESTIONS ===
print()
print("=" * 110)
print("POST-SCAN (P09-P20)")
print("=" * 110)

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

for pid, text in post:
    requests.post(f"{base}/turn", json={"session_id": sid, "message": text}, timeout=30)
    time.sleep(3)
    d = requests.get(f"{base}/api/sessions/{sid}/events", timeout=10).json()
    events = d.get("events", [])
    chats = [e for e in events if isinstance(e, dict) and e.get("kind") == "chat"]
    ev = chats[-1] if chats else None
    if ev:
        t = ev.get("text", "")[:120].replace("\n", " ")
        refs = [r for l in ev.get("layers", []) for r in l.get("refs", [])]
        hyp = ev.get("hypothesis", False)
        print(f"  {pid} | {text:50s} | refs={len(refs):2d} hyp={str(hyp):5s} | {t}")
    else:
        print(f"  {pid} | {text:50s} | NO CHAT EVENT")

print("\nBenchmark complete.")
