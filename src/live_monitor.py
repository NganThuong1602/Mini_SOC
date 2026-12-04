"""Single-process polling collector; independent of the Streamlit session."""
import argparse
import json
import os
import time
from pathlib import Path
from .live_store import connect,checkpoint,set_checkpoint,set_status,insert_event
from .live_sources import from_file,from_journal
from .live_rules import evaluate

ROOT=Path(__file__).resolve().parents[1]


def load_config(path):
    config=json.loads(Path(path).read_text(encoding='utf-8-sig'))
    if not 1<=float(config.get('interval',5))<=3600: raise ValueError('Invalid polling interval')
    names=[s['name'] for s in config['sources']]
    if len(set(names))!=len(names): raise ValueError('Duplicate source names')
    for s in config['sources']:
        if 'path' in s:
            p=Path(s['path']).expanduser()
            s['path']=str(p if p.is_absolute() else ROOT/p)
    return config


def poll(db,config):
    count=0
    for s in config['sources']:
        if not s.get('enabled',True): continue
        try:
            old=checkpoint(db,s['name'])
            events,marker,bad=(from_journal(s,old) if s['kind']=='journal' else from_file(s,old))
            with db:
                added=sum(insert_event(db,e,evaluate(e)) for e in events)
                if marker is not None: set_checkpoint(db,s['name'],marker)
                set_status(db,s,'OK',f'{added} new / {len(events)} read; {bad} invalid')
            count+=added
            print(f"{s['name']}: {added} new, {len(events)} read, {bad} invalid",flush=True)
        except Exception as e:
            with db: set_status(db,s,'WAITING' if isinstance(e,FileNotFoundError) else 'ERROR',str(e)[:300])
            print(f"{s['name']}: {type(e).__name__}: {e}",flush=True)
    return count


def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--config',default='config.live.example.json'); ap.add_argument('--once',action='store_true'); args=ap.parse_args()
    os.umask(0o077)
    config=load_config(args.config)
    p=Path(config['database']).expanduser(); p=p if p.is_absolute() else ROOT/p
    db=connect(p)
    try:
        while True:
            poll(db,config)
            if args.once: break
            time.sleep(float(config.get('interval',5)))
    except KeyboardInterrupt: print('\nCollector stopped.')
    finally: db.close()

if __name__=='__main__': main()
