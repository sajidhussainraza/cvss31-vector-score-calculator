"""Core logic: CVSS 3.1 Vector Score Calculator."""
import math
AV={"N":0.85,"A":0.62,"L":0.55,"P":0.2}; AC={"L":0.77,"H":0.44}
PR_U={"N":0.85,"L":0.62,"H":0.27}; PR_C={"N":0.85,"L":0.68,"H":0.5}
UI={"N":0.85,"R":0.62}; CIA={"N":0.0,"L":0.22,"H":0.56}
def round_up(v):
    i=int(round(v*100000))
    return i/100000 if i%10000==0 else (math.floor(i/10000)+1)/10
def parse(vector):
    parts=str(vector).strip().split("/")
    if not parts or parts[0]!="CVSS:3.1": raise ValueError("vector must start with CVSS:3.1")
    m={}
    for p in parts[1:]:
        if ":" not in p: raise ValueError(f"bad metric {p}")
        k,v=p.split(":",1); m[k]=v
    for k in ("AV","AC","PR","UI","S","C","I","A"):
        if k not in m: raise ValueError(f"missing metric {k}")
    return m
def base_score(vector):
    m=parse(vector); scope=m["S"]
    if scope not in ("U","C"): raise ValueError("S must be U or C")
    try:
        iss=1-((1-CIA[m["C"]])*(1-CIA[m["I"]])*(1-CIA[m["A"]]))
        impact=6.42*iss if scope=="U" else 7.52*(iss-0.029)-3.25*(iss-0.02)**15
        pr=(PR_U if scope=="U" else PR_C)[m["PR"]]
        exploit=8.22*AV[m["AV"]]*AC[m["AC"]]*pr*UI[m["UI"]]
    except KeyError as e: raise ValueError(f"invalid metric value {e}")
    if impact<=0: return 0.0
    raw=min(impact+exploit,10) if scope=="U" else min(1.08*(impact+exploit),10)
    return round_up(raw)
def severity(score):
    return "None" if score==0 else "Low" if score<4 else "Medium" if score<7 else "High" if score<9 else "Critical"
def analyze(items):
    rows=[]
    for it in items:
        s=base_score(it["vector"])
        rows.append({"id":it.get("id",""),"vector":it["vector"],"base_score":s,"severity":severity(s)})
    rows.sort(key=lambda r:-r["base_score"])
    return {"total":len(rows),"findings":rows,
            "counts":{sev:sum(1 for r in rows if r["severity"]==sev) for sev in ("Critical","High","Medium","Low","None")}}
