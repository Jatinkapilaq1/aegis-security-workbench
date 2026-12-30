"""Lightweight pre-session conversation thread identity (conversational brain).

This is NOT a scan session.  A pre-session thread only carries general conversational
history (user/assistant turns) so the LLM can answer follow-ups with real, in-context
history.  It has no target, no findings, no risk, no evidence, and never produces a
finding.  It deliberately exposes the same tiny surface the `memory` machinery needs
(`events`, `_append`, `data`, `sid`) so the shared rolling-summary / compaction /
prompt-assembly code runs unchanged.
"""
import time


class ConversationThread:
    def __init__(self, cid):
        self.cid = cid
        self.sid = f"conversation:{cid}"
        self.events = []
        self.data = {}
        self.target = None
        self.created_at = time.time()

    def _append(self, event):
        self.events.append(event)
