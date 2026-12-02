#!/usr/bin/env python3
# tally.py <outdir> [baseline.csv]
import json, sys, glob, os, csv
from collections import Counter

outdir   = sys.argv[1] if len(sys.argv) > 1 else "results_out"
baseline = sys.argv[2] if len(sys.argv) > 2 else None

rows=[]
for f in sorted(glob.glob(os.path.join(outdir,"*.json"))):
    try:
        for r in json.load(open(f)).get("rows",[]): rows.append(r)
    except Exception as e:
        print(f"  (skipped {os.path.basename(f)}: {e})")

def found(r):
    tr=r.get("taskResults") or {}
    return ("smt" in tr or "trivialExploit" in tr or bool(r.get("synthesisResult"))
            or bool(r.get("candidateExploit")) or bool(r.get("exploitResults")))
def confirmed(r):
    er=r.get("exploitResults"); return isinstance(er,list) and len(er)>0
def kind(r):
    s=str(r.get("sinkType","")).lower()
    if "eval" in s or "ace" in s: return "ACE"
    if "exec" in s or "aci" in s or "child_process" in s: return "ACI"
    return "other"
def split(rs):
    c=Counter(kind(r) for r in rs); o=f"ACI={c['ACI']}, ACE={c['ACE']}"
    return o+(f", other={c['other']}" if c['other'] else "")

F=[r for r in rows if found(r)]
C=[r for r in rows if confirmed(r)]
print(f"packages analyzed : {len(rows)}")
print(f"found (potential) : {len(F)}  ({split(F)})")
print(f"confirmed         : {len(C)}  ({split(C)})")

if baseline and os.path.exists(baseline):
    paper={(r['id'],r['version']) for r in csv.DictReader(open(baseline)) if r['paper_confirmed'] in ('1','true','True')}
    ours={(r.get('id'),r.get('version')) for r in C}
    print(f"\npaper confirmed   : {len(paper)}")
    print(f"we also confirmed : {len(ours & paper)} of the paper's")
    print(f"we confirmed, paper didn't : {len(ours - paper)}  {sorted(ours - paper)[:10]}")
    print(f"paper confirmed, we didn't : {len(paper - ours)}  {sorted(paper - ours)[:10]}")