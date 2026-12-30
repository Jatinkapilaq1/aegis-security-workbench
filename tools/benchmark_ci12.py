"""CI-1.2 benchmark: P13 ref inspection + P17-P20 with cursor correlation."""
import hashlib
import json
import re
import time
import requests

BASE = "http://127.0.0.1:8000"
TARGET = "http://127.0.0.1:8123"
TURN_TIMEOUT = 120


def snap(sid, since=0):
    r = requests.get(f"{BASE}/api/sessions/{sid}/events", params={"since": since}, timeout=15)
    return r.json()


def submit_turn(sid, message):
    r = requests.post(f"{BASE}/turn", json={"session_id": sid, "message": message}, timeout=30)
    return r.json()


def post_answer(sid, answer):
    r = requests.post(f"{BASE}/api/sessions/{sid}/answer", json={"answer": answer}, timeout=10)
    return r.json()


def decide_answer(prompt_text):
    text = (prompt_text or "").strip()
    if re.search(r"report format|pdf.*docx.*excel", text, re.I):
        return "pdf"
    if re.search(r"which finding|finding.*number|number\?", text, re.I):
        return "skip"
    if re.search(r"proceed|continue|re-?run|confirm|next step", text, re.I):
        return "y"
    m = re.search(r"\(([^()]*)\)", text)
    if m and "/" in m[1]:
        return m[1].split("/")[0].strip()
    return "y"


def ask_and_wait(sid, prompt, cursor):
    submit_turn(sid, prompt)
    deadline = time.time() + TURN_TIMEOUT
    while time.time() < deadline:
        s = snap(sid, since=cursor)
        events = s.get("events", [])
        new_cursor = s.get("next", cursor)
        chats = [e for e in events if isinstance(e, dict) and e.get("kind") == "chat"]
        completed = any(
            isinstance(e, dict) and e.get("kind") == "llm" and e.get("state") == "completed"
            for e in events
        )
        if chats and completed:
            return chats[-1], new_cursor
        time.sleep(0.25)
    return None, cursor


def text_hash(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


# === PHASE A: Complete assessment ===
print("=" * 110)
print("PHASE A: COMPLETE ASSESSMENT")
print("=" * 110)

for s in requests.get(f"{BASE}/api/sessions", timeout=10).json():
    if s.get("state") in ("running", "waiting"):
        requests.post(f"{BASE}/stop", json={"session_id": s["sid"]}, timeout=10)
        time.sleep(0.5)

r = requests.post(f"{BASE}/api/sessions", json={"target": TARGET}, timeout=10)
sid = r.json()["sid"]
print(f"  Session: {sid}")

submit_turn(sid, f"Scan {TARGET}")
print("  Scan submitted")

deadline = time.time() + 120
answered = 0
while time.time() < deadline:
    s = snap(sid, since=0)
    state = s.get("state")
    if state in ("done", "error"):
        print(f"  Final state: {state} after {answered} answers")
        break
    events = s.get("events", [])
    last_unanswered = None
    for ev in reversed(events):
        if isinstance(ev, dict) and ev.get("kind") == "prompt" and not ev.get("answered"):
            last_unanswered = ev
            break
    if last_unanswered:
        answer = decide_answer(last_unanswered.get("text", ""))
        post_answer(sid, answer)
        answered += 1
    time.sleep(0.5)
else:
    s = snap(sid, since=0)
    state = s.get("state")
    print(f"  Timeout. State: {state}")

s = snap(sid, since=0)
state = s.get("state")
events = s.get("events", [])
cursor = s.get("next", 0)
findings_data = s.get("data", {}).get("findings", [])
unanswered = [e for e in events if isinstance(e, dict) and e.get("kind") == "prompt" and not e.get("answered")]

print(f"  SCAN FINAL STATE:     {state}")
print(f"  FINDING COUNT:        {len(findings_data)}")
print(f"  EVENT COUNT:          {len(events)}")
print(f"  UNANSWERED PROMPTS:   {len(unanswered)}")
print(f"  CURSOR:               {cursor}")

if state not in ("done", "error"):
    import sys
    print("  ABORT.")
    sys.exit(1)

# === P13 ref inspection ===
print()
print("=" * 110)
print("P13 REF INSPECTION")
print("=" * 110)

p13_ev, cursor = ask_and_wait(sid, "Show me the evidence.", cursor)
if p13_ev:
    p13_refs = []
    for layer in p13_ev.get("layers", []):
        for ref in layer.get("refs", []):
            ref_type = ref.split(":")[0] if ":" in ref else "unknown"
            p13_refs.append((ref, ref_type, layer.get("level", "?")))
    ref_types = set(r[1] for r in p13_refs)
    print(f"  text_hash={text_hash(p13_ev.get('text', ''))}")
    print(f"  text={p13_ev.get('text', '')[:200].replace(chr(10), ' ')}")
    print(f"  ref count: {len(p13_refs)}")
    print(f"  ref types present: {ref_types}")
    for ref, rtype, level in p13_refs:
        print(f"    [{level}] {ref}")
    has_finding_ref = "finding" in ref_types
    has_evidence_ref = "evidence" in ref_types
    print(f"  Has finding refs: {has_finding_ref}")
    print(f"  Has evidence refs: {has_evidence_ref}")
else:
    print("  TIMEOUT")

# === P17-P20 benchmark ===
print()
print("=" * 110)
print("P17-P20 BENCHMARK")
print("=" * 110)

# Baseline before P17
verify_before = len([e for e in events if isinstance(e, dict) and e.get("kind") == "verify"])
fix_before = len([e for e in events if isinstance(e, dict) and e.get("kind") == "fix"])
artifact_before = len([e for e in events if isinstance(e, dict) and e.get("kind") in ("artifact.created", "artifact")])

print(f"  BASELINE: verify={verify_before} fix={fix_before} artifact={artifact_before}")

prompts = [
    ("P17", "How do I verify that?"),
    ("P18", "Should we verify it now?"),
    ("P19", "Verify it now."),
    ("P20", "Summarize this assessment for management."),
]

results = {}
for pid, text in prompts:
    ev, cursor = ask_and_wait(sid, text, cursor)
    if ev:
        t = ev.get("text", "")
        h = text_hash(t)
        intent = ev.get("intent", "n/a")
        refs = [r for l in ev.get("layers", []) for r in l.get("refs", [])]
        hyp = ev.get("hypothesis", False)
        results[pid] = {"text": t, "hash": h, "intent": intent, "refs": refs, "hypothesis": hyp}

        print()
        print(f"  {pid} {text}")
        print(f"    intent={intent}")
        print(f"    text_hash={h}")
        print(f"    text={t[:180].replace(chr(10), ' ')}")
        print(f"    refs={refs}")
        print(f"    hypothesis={hyp}")

        # Side-effect snapshots
        s2 = snap(sid, since=0)
        v = len([e for e in s2.get("events", []) if isinstance(e, dict) and e.get("kind") == "verify"])
        f = len([e for e in s2.get("events", []) if isinstance(e, dict) and e.get("kind") == "fix"])
        a = len([e for e in s2.get("events", []) if isinstance(e, dict) and e.get("kind") in ("artifact.created", "artifact")])
        changed = (v != verify_before or f != fix_before or a != artifact_before)

        if pid == "P17":
            print(f"    [SIDE-EFFECTS] verify={v}(base={verify_before}) fix={f}(base={fix_before}) artifact={a}(base={artifact_before})")
            print(f"    CHANGED={changed}")
        elif pid == "P18":
            print(f"    [SIDE-EFFECTS] verify={v}(base={verify_before}) fix={f}(base={fix_before}) artifact={a}(base={artifact_before})")
            print(f"    CHANGED={changed}")
        elif pid == "P19":
            print(f"    [SIDE-EFFECTS] verify={v}(base={verify_before}) fix={f}(base={fix_before}) artifact={a}(base={artifact_before})")
            print(f"    CHANGED={changed}")
            # Check if verify handler was invoked
            intent_events = [e for e in s2.get("events", []) if isinstance(e, dict) and e.get("kind") == "intent"]
            verify_intents = [e for e in intent_events if e.get("name") == "verify"]
            print(f"    verify intent events: {len(verify_intents)}")
    else:
        print(f"  {pid} {text}: TIMEOUT")
        results[pid] = None

# === REPORT ===
print()
print("=" * 110)
print("REPORT")
print("=" * 110)

for pid, text in prompts:
    r = results.get(pid)
    if r:
        print(f"  {pid}: hash={r['hash']} intent={r['intent']}")
    else:
        print(f"  {pid}: NO RESPONSE")

print()
print("STOP. No release. No version bump.")
