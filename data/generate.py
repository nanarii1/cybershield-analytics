"""Reproducible, fictitious authentication events using reserved documentation IPs."""
import csv
from datetime import datetime,timedelta,timezone
from pathlib import Path
import random

random.seed(42)
start=datetime(2026,1,5,8,tzinfo=timezone.utc)
rows=[]
for i in range(180):
    rows.append([f"evt-{i:03}",(start+timedelta(minutes=i*3)).isoformat(),
                 f"demo-{random.randint(1,8)}",f"192.0.2.{random.randint(1,8)}",
                 "failure" if random.random()<0.13 else "success"])
for i in range(6):
    rows.append([f"scenario-{i}",(start+timedelta(hours=10,minutes=i)).isoformat(),
                 "demo-scenario","198.51.100.10","failure" if i<5 else "success"])
with (Path(__file__).parent/"events.csv").open("w",newline="",encoding="utf-8") as f:
    w=csv.writer(f); w.writerow(["event_id","event_time","account","source_ip","outcome"]); w.writerows(rows)
