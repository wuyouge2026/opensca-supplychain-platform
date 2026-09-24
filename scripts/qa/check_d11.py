import json, sys
sys.path.insert(0, r"D:/AI编程项目/供应链/.agents/runs/2f4450ab-d810-4f43-bca5-29d26f949c9c/work/test")
from run_functional import SPRING, http, jload, USER, PWD
H = {"X-Forwarded-For": "10.95.0.1"}
st, _, body, _ = http("POST", f"{SPRING}/api/auth/login", body={"username": USER, "password": PWD})
tok = (jload(body) or {}).get("token")
st, _, body, ms = http("POST", f"{SPRING}/api/ai/findings/1275/suggestion", tok, headers=H, timeout=240)
print(f"[D11] POST /api/ai/findings/1275/suggestion HTTP {st} ({ms:.0f}ms)")
print("     ->", body.decode("utf-8", "replace")[:400])
