"""Stands in for SharpHound.exe in tests/test_collector.py.

FAKE_SH_PLAN (JSON): {"collected": ["CORP.LOCAL", ...], "trusts": [["EMEA.LOCAL", "Bidirectional"], ...],
                      "fail": true, "no_zip": true, "sleep": 2}
"""
import json
import os
import sys
import time
import zipfile

args = sys.argv[1:]
opts = {args[i]: args[i + 1] for i in range(len(args) - 1) if args[i].startswith("-")}
plan = json.loads(os.environ.get("FAKE_SH_PLAN", "{}"))
with open(os.environ["FAKE_SH_CALLS"], "a") as f:
    f.write(json.dumps(args) + "\n")
print("Initializing SharpHound")
time.sleep(plan.get("sleep", 0))
if plan.get("fail"):
    print("Unable to connect to LDAP: All attempted connections failed")
    sys.exit(1)
if plan.get("no_zip"):
    sys.exit(0)
collected = plan.get("collected", ["CORP.LOCAL"])
data = [{"ObjectIdentifier": f"S-1-5-21-{i}", "Properties": {"name": name, "domain": name},
         "Trusts": [{"TargetDomainName": t, "TrustDirection": d} for t, d in plan.get("trusts", [])] if i == 0 else []}
        for i, name in enumerate(collected)]
doc = {"meta": {"type": "domains", "count": len(data), "version": 6}, "data": data}
path = os.path.join(opts["--OutputDirectory"], f"{plan.get('stamp', '20261204120000')}_BloodHound.zip")
with zipfile.ZipFile(path, "w") as z:
    z.writestr("20261204120000_domains.json", "﻿" + json.dumps(doc))
    z.writestr("20261204120000_users.json", json.dumps({"meta": {"type": "users"}, "data": []}))
open(os.path.join(opts["--OutputDirectory"], "cache.bin"), "w").close()
print("SharpHound Enumeration Completed")
