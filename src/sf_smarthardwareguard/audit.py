"""HMAC-SHA256 signed, hash-chained audit log (shared SmartFamily primitive)."""
from __future__ import annotations
import hashlib, hmac, json, time
from dataclasses import dataclass, field

def _canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

@dataclass
class AuditLog:
    secret: bytes
    events: list = field(default_factory=list)
    def _sign(self, p): return hmac.new(self.secret, _canon(p).encode(), hashlib.sha256).hexdigest()
    def append(self, kind, correlation_id, data, now=None):
        prev = self.events[-1]["hash"] if self.events else "0"*64
        b = {"seq": len(self.events), "ts": now if now is not None else time.time(), "kind": kind,
             "correlation_id": correlation_id, "data": data, "prev_hash": prev}
        b["sig"] = self._sign(b)
        b["hash"] = hashlib.sha256((prev + b["sig"]).encode()).hexdigest()
        self.events.append(b); return b
    def verify(self):
        prev = "0"*64
        for e in self.events:
            chk = {k: e[k] for k in ("seq","ts","kind","correlation_id","data","prev_hash")}
            if e["prev_hash"] != prev or not hmac.compare_digest(e["sig"], self._sign(chk)): return False
            if e["hash"] != hashlib.sha256((prev + e["sig"]).encode()).hexdigest(): return False
            prev = e["hash"]
        return True
    def kinds(self): return [e["kind"] for e in self.events]
