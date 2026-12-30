"""P01-P20 conversational benchmark against live server."""
import requests
import time
import json

BASE = "http://127.0.0.1:8000"
TARGET = "http://127.0.0.1:8123"


def create_session():
    r = requests.post(f"{BASE}/api/sessions", json={"target": TARGET}, timeout=10)
    return r.json()["sid"]


def get_assistant(text=None):
    params = {}
    if text:
        params["text"] = text
    r = requests.get(f"{BASE}/api/assistant", params=params, timeout=15)
    return r.json()


def send_turn(sid, message):
    r = requests.post(
        f"{BASE}/turn", json={"session_id": sid, "message": message}, timeout=30
    )
    return r.json()


def wait_chat(sid, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = requests.get(f"{BASE}/api/sessions/{sid}/events", timeout=10)
        events = r.json().get("events", [])
        chats = [e for e in events if isinstance(e, dict) and e.get("kind") == "chat"]
        if chats:
            return chats[-1]
        time.sleep(0.3)
    return None


def wait_scan(sid, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = requests.get(f"{BASE}/api/sessions/{sid}/events", timeout=10)
        d = r.json()
        if d.get("state") == "finished":
            return True
        time.sleep(0.5)
    return False


# ===== PRE-SESSION =====
print("=" * 110)
print("PRE-SESSION (P01-P08)")
print("=" * 110)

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

for pid, text in pre:
    r = get_assistant()
    intent = r.get("intent", "?")
    t = r.get("text", "")[:85].replace("\n", " ")
    hyp = r.get("hypothesis", False)
    print(f"{pid:4s} | {text:50s} | intent={intent:12s} hyp={str(hyp):5s} | {t}")

# ===== POST-SCAN =====
print()
print("=" * 110)
print("POST-SCAN (P09-P20)")
print("=" * 110)

sid = create_session()
print(f"Session: {sid}")

send_turn(sid, "Scan http://127.0.0.1:8123")
scanned = wait_scan(sid, timeout=25)
print(f"Scan finished: {scanned}")

time.sleep(1)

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
    send_turn(sid, text)
    ev = wait_chat(sid, timeout=10)
    if ev:
        t = ev.get("text", "")[:110].replace("\n", " ")
        refs = [r for l in ev.get("layers", []) for r in l.get("refs", [])]
        hyp = ev.get("hypothesis", False)
        print(
            f"{pid:4s} | {text:50s} | refs={len(refs):2d} hyp={str(hyp):5s} | {t}"
        )
    else:
        print(f"{pid:4s} | {text:50s} | NO CHAT EVENT")

print()
print("Benchmark complete.")
