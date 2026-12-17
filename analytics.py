"""Defensive analytics for synthetic authentication logs."""
import argparse
from collections import defaultdict
import csv
from datetime import datetime, timedelta, timezone
import ipaddress
import json
from pathlib import Path
import sqlite3

SCHEMA = """
CREATE TABLE events (event_id TEXT PRIMARY KEY, event_time TEXT NOT NULL,
    account TEXT NOT NULL, source_ip TEXT NOT NULL, outcome TEXT NOT NULL
    CHECK(outcome IN ('success','failure')));
CREATE INDEX idx_account_time ON events(account,event_time);
"""
def load(path, db):
    db.executescript(SCHEMA)
    rejected = 0
    with open(path, encoding="utf-8", newline="") as file:
        for row in csv.DictReader(file):
            try:
                stamp = datetime.fromisoformat(row["event_time"].replace("Z","+00:00"))
                if stamp.tzinfo is None or not row["account"].strip() or not row["event_id"].strip():
                    raise ValueError("invalid event")
                ip = str(ipaddress.ip_address(row["source_ip"]))
                db.execute("INSERT INTO events VALUES (?,?,?,?,?)",
                    (row["event_id"],stamp.astimezone(timezone.utc).isoformat(),row["account"],ip,row["outcome"]))
            except (ValueError, KeyError, AttributeError, sqlite3.IntegrityError):
                rejected += 1
    db.commit()
    return rejected

def analyze(db, threshold=5, window_minutes=10):
    if not isinstance(threshold,int) or not isinstance(window_minutes,int) or not 2 <= threshold <= 1000 or not 1 <= window_minutes <= 1440:
        raise ValueError("threshold must be 2–1000 and window must be 1–1440 minutes")
    rows = db.execute("SELECT event_time,account,source_ip,outcome FROM events ORDER BY event_time,event_id").fetchall()
    failures = defaultdict(list)
    alerts = []
    notified = set()
    for stamp,account,ip,outcome in rows:
        now = datetime.fromisoformat(stamp)
        key = (account,ip)
        if outcome == "failure":
            recent = [t for t in failures[key] if t >= now-timedelta(minutes=window_minutes)]
            if not recent:
                notified.discard(key)
            recent.append(now)
            failures[key] = recent
            if len(recent)>=threshold and key not in notified:
                notified.add(key)
                alerts.append({"time":stamp,"account":account,"source_ip":ip,"rule":"repeated_failures",
                               "severity":"medium","evidence":f"{len(recent)} failures in {window_minutes} minutes"})
        else:
            recent = [t for t in failures[key] if t >= now-timedelta(minutes=window_minutes)]
            if len(recent)>=threshold:
                alerts.append({"time":stamp,"account":account,"source_ip":ip,"rule":"success_after_failures",
                               "severity":"high","evidence":f"Success after {len(recent)} recent failures"})
            failures[key] = []
            notified.discard(key)
    by_account = [{"account":a,"failures":n} for a,n in db.execute(
        """SELECT account,COUNT(*) FROM events WHERE outcome='failure'
           GROUP BY account ORDER BY COUNT(*) DESC,account""")]
    return {"events":len(rows),"failures":sum(r[3]=="failure" for r in rows),
            "alerts":alerts,"failures_by_account":by_account}

def run(source, threshold=5, window_minutes=10):
    with sqlite3.connect(":memory:") as db:
        rejected = load(source,db)
        return {**analyze(db, threshold, window_minutes),"rejected":rejected}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input",default="data/events.csv")
    parser.add_argument("--output",default="example/report.json")
    parser.add_argument("--threshold",type=int,default=5)
    parser.add_argument("--window-minutes",type=int,default=10)
    args=parser.parse_args()
    report=run(args.input,args.threshold,args.window_minutes)
    output=Path(args.output); output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2)+"\n",encoding="utf-8")
    print(f"{report['events']} accepted, {report['rejected']} rejected, {len(report['alerts'])} alerts")
if __name__=="__main__": main()
