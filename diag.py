import json, glob, collections
reasons = collections.Counter()
for f in sorted(glob.glob("newer_results/*.json")):
    try: d = json.load(open(f))
    except: reasons["unreadable json"] += 1; continue
    rows = d.get("rows", [])
    if not rows:
        reasons["no row produced (aborted before analysis / gather fail)"] += 1
        continue
    tr = rows[0].get("taskResults", {})
    if not tr:
        reasons["row but no taskResults"] += 1; continue
    name, info = list(tr.items())[-1]
    status = info.get("status","?")
    res = info.get("result", {})
    msg = (res.get("result") or res.get("errorType") or "") if isinstance(res, dict) else ""
    reasons[f"last task: {name} [{status}] {msg}"] += 1
print("=== outcome distribution across 120 newer packages ===")
for k,v in reasons.most_common():
    print(f"{v:4}  {k}")