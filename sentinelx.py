"""Offline authentication-log analysis."""
import argparse
import ipaddress
import json
import re
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path

PATTERN = re.compile(r"(?P<time>\S+)\s+.*?\b(?P<status>Failed|Accepted) password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
def parse_line(line):
    m = PATTERN.search(line)
    if not m:
        return None
    d = m.groupdict()
    try:
        d["time"] = datetime.fromisoformat(d["time"].replace("Z","+00:00"))
        if d["time"].tzinfo is None:
            return None
        ipaddress.ip_address(d["ip"])
    except ValueError:
        return None
    return d

def analyze(lines, threshold=5, window=300):
    if threshold < 1 or window < 1:
        raise ValueError("threshold and window must be positive")
    events = [e for line in lines if (e := parse_line(line))]
    events.sort(key=lambda e:e["time"])
    recent=defaultdict(deque)
    alerts=[]; failed=Counter(); accepted=Counter()
    for e in events:
        ip=e["ip"]; now=e["time"]
        if e["status"]=="Accepted":
            accepted[ip]+=1
            continue
        failed[ip]+=1
        q=recent[ip]
        while q and (now-q[0]).total_seconds()>window:
            q.popleft()
        q.append(now)
        if len(q)==threshold:
            alerts.append({"ip":ip,"time":now.isoformat(),"failures":len(q),"window_seconds":window})
    return {"events":len(events),"ignored":len(lines)-len(events),"failed_by_ip":dict(failed),"accepted_by_ip":dict(accepted),"alerts":alerts}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("log",type=Path); p.add_argument("--threshold",type=int,default=5)
    p.add_argument("--window",type=int,default=300)
    p.add_argument("--out",type=Path)
    a=p.parse_args()
    report=json.dumps(analyze(a.log.read_text().splitlines(),a.threshold,a.window),indent=2)
    if a.out: a.out.write_text(report+"\n")
    else: print(report)
if __name__=="__main__": main()
