import json
import sys
import httpx

base = sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000"
out = []
client = httpx.Client(base_url=base)
for name, role in [("alice", "low"), ("bob", "low"), ("root", "high")]:
    response = client.post(
        "/login", params={"username": name, "password": name + "123"}
    )
    response.raise_for_status()
    sid = client.cookies.get("sid") or response.cookies.get("sid")
    print(name, bool(sid))
    out.append({"name": name, "role": role, "cookies": {"sid": sid}})
with open("bench/identities.generated.json", "w", encoding="utf-8") as handle:
    json.dump(
        {"identities": [{"name": "anon", "role": "anon"}] + out},
        handle,
        ensure_ascii=False,
        indent=2,
    )
