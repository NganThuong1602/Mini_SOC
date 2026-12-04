"""Opt-in heartbeat for an owned device; writes only UTC time to a local/shared file."""
import argparse
import json
import os
import time
from pathlib import Path
from datetime import datetime,timezone

p=argparse.ArgumentParser(); p.add_argument('--output',required=True); p.add_argument('--interval',type=int,default=15); p.add_argument('--once',action='store_true'); a=p.parse_args()
if a.interval<5: p.error('Interval must be at least 5 seconds')
os.umask(0o077)
path=Path(a.output).expanduser(); path.parent.mkdir(parents=True,exist_ok=True)
try:
    while True:
        tmp=path.with_name(path.name+'.tmp')
        tmp.write_text(json.dumps({'timestamp':datetime.now(timezone.utc).isoformat()})+'\n',encoding='utf-8')
        os.replace(tmp,path)
        print('Heartbeat written',flush=True)
        if a.once: break
        time.sleep(a.interval)
except KeyboardInterrupt: pass
