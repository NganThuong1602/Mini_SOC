"""Adapters for local journals and explicitly supplied files; no network capture."""
import csv
import hashlib
import json
import re
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from .live_store import now


def text(value):
    if isinstance(value, list):
        return '[non-text field]'
    return str(value or '')[:1500]


def iso(value):
    if not value:
        return now()
    try:
        dt = datetime.fromisoformat(str(value).replace('Z','+00:00'))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec='microseconds')
    except (ValueError,OverflowError):
        return now()


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=True,default=str).encode()).hexdigest()


def event(s, key, ts, category, level, message, protocol='', size=0):
    try: size = max(0,int(size or 0))
    except (TypeError,ValueError): size=0
    return dict(id=digest([s['name'],s['device'],key]),timestamp=iso(ts),source=s['kind'],device=s['device'],category=text(category),level=text(level).upper(),message=text(message),protocol=text(protocol).upper(),bytes=size)


def journal(s, row):
    try: ts=datetime.fromtimestamp(int(row['__REALTIME_TIMESTAMP'])/1_000_000,timezone.utc).isoformat()
    except (KeyError,TypeError,ValueError,OverflowError,OSError): ts=None
    p=str(row.get('PRIORITY','6'))
    level={'0':'CRITICAL','1':'CRITICAL','2':'CRITICAL','3':'ERROR','4':'WARNING','5':'NOTICE','6':'INFO','7':'DEBUG'}.get(p,'UNKNOWN')
    message=text(row.get('MESSAGE')); ident=text(row.get('SYSLOG_IDENTIFIER') or 'journal')
    low=message.lower()
    if 'failed password' in low or 'authentication failure' in low:
        category='authentication_failure'
    elif 'accepted password' in low or 'accepted publickey' in low:
        category='authentication_success'
    elif ident=='systemd' and 'failed' in low:
        category='service_failure'
    else: category='system_event'
    return event(s,row.get('__CURSOR') or digest(row),ts,category,level,f'{ident}: {message}')


def windows(s,row):
    ident=str(row.get('event_id','')); channel=text(row.get('channel'))
    provider=text(row.get('provider')); ts=row.get('timestamp')
    category={'4624':'authentication_success','4625':'authentication_failure','1102':'audit_log_cleared','7045':'service_installed'}.get(ident,'system_event')
    if channel.lower()!='security' and ident in ('4624','4625','1102'): category='system_event'
    if channel.lower()!='system' and ident=='7045': category='system_event'
    level={'1':'CRITICAL','2':'ERROR','3':'WARNING','4':'INFO','5':'DEBUG','0':'INFO'}.get(str(row.get('level','4')),'UNKNOWN')
    key=[channel, row.get('record_id'), ts, ident, provider]
    return event(s,key,ts,category,level,f'{channel} | Event {ident} | {provider}')


def suricata(s,row):
    cat=text(row.get('event_type') or 'unknown')
    if cat not in ('alert','flow','dns','http','tls','anomaly','stats','netflow'): return None
    alert=row.get('alert') or {}; flow=row.get('flow') or {}; proto=row.get('proto','')
    level='INFO'; msg=f'Suricata {cat} metadata'
    if cat=='alert':
        level={'1':'HIGH','2':'MEDIUM','3':'LOW'}.get(str(alert.get('severity')),'MEDIUM')
        msg=f"Signature {text(alert.get('signature_id'))}: {text(alert.get('signature'))}"
    if cat=='anomaly': level='WARNING'
    def num(x):
        try: return max(0,int(x or 0))
        except (ValueError,TypeError): return 0
    size=num(flow.get('bytes_toserver'))+num(flow.get('bytes_toclient')) if cat=='flow' else 0
    return event(s,digest(row),row.get('timestamp'),cat,level,msg,proto,size)


def router(s, line):
    # Accept an ISO timestamp followed by exported syslog text, or plain syslog.
    # Preserve text locally; never infer missing timestamps as the router's clock.
    m=re.match(r'^(?:<(?P<pri>\d{1,3})>)?(?:(?P<ver>1)\s+)?(?P<ts>\d{4}-\d\d-\d\dT\S+)\s+(?P<msg>.*)$',line)
    ts=m.group('ts') if m else None
    msg=m.group('msg') if m else line
    pri=m.group('pri') if m else None
    if pri is None:
        p=re.match(r'^<(\d{1,3})>',line); pri=p.group(1) if p else None
    level={0:'CRITICAL',1:'CRITICAL',2:'CRITICAL',3:'ERROR',4:'WARNING',5:'NOTICE',6:'INFO',7:'DEBUG'}.get(int(pri)%8,'UNKNOWN') if pri is not None else 'INFO'
    low=msg.lower()
    cat='router_warning' if level in ('CRITICAL','ERROR','WARNING') or 'denied' in low or 'blocked' in low else 'router_event'
    if not ts: msg='[ingest time; no ISO timestamp] '+msg
    return event(s,line,ts,cat,level,msg)


def heartbeat(s,row):
    ts=row.get('timestamp'); return event(s,ts or digest(row),ts,'heartbeat','INFO','Opt-in device heartbeat')


def wireshark(s,row):
    # Packet-list CSV: only protocol, frame length, frame number and time are used.
    return event(s,digest(row),None,'packet_metadata','INFO',f"Imported frame {text(row.get('No.'))}; ingestion time",row.get('Protocol',''),row.get('Length',0))


ADAPTERS={'journal_file':journal,'windows':windows,'suricata':suricata,'heartbeat':heartbeat}


def read_json_lines(content):
    # Files written by Windows PowerShell may begin with a UTF-8 BOM.
    for line in content.splitlines():
        if not line.strip(): continue
        try:
            row=json.loads(line)
            if isinstance(row,dict): yield row
        except json.JSONDecodeError: continue


def from_file(s, previous=None):
    """Read bounded snapshots; append-only sources use offset + inode checkpoint."""
    path=Path(s['path']).expanduser()
    if not path.is_file(): raise FileNotFoundError(f"Missing source file: {path}")
    if s.get('append',False):
        with path.open('rb') as f:
            stat=__import__('os').fstat(f.fileno())
            state=json.loads(previous) if previous else {}
            offset=state.get('offset',0) if state.get('inode')==stat.st_ino and state.get('dev')==stat.st_dev and stat.st_size>=state.get('offset',0) else 0
            f.seek(offset); raw=f.read(4*1024*1024)
            # Keep partial lines for the next poll.
            end=raw.rfind(b'\n')+1
            if raw and end==0 and len(raw)==4*1024*1024: raise ValueError('Source line exceeds 4 MiB')
            content=raw[:end].decode('utf-8-sig',errors='replace')
            next_state=json.dumps({'inode':stat.st_ino,'dev':stat.st_dev,'offset':offset+end})
    else:
        if path.stat().st_size>16*1024*1024: raise ValueError('Snapshot exceeds 16 MiB; use a smaller export or append mode')
        content=path.read_text(encoding='utf-8-sig',errors='replace'); next_state=None
    kind=s['kind']; out=[]; invalid=0
    if kind=='router':
        out=[router(s,line) for line in content.splitlines() if line.strip()]
    elif kind=='wireshark':
        out=[wireshark(s,row) for row in csv.DictReader(content.splitlines())]
    else:
        for line in content.splitlines():
            if not line.strip(): continue
            try:
                row=json.loads(line)
                if not isinstance(row,dict): raise ValueError('Expected object')
                e=ADAPTERS[kind](s,row)
                if e: out.append(e)
            except (ValueError,TypeError,KeyError,AttributeError): invalid+=1
    return out,next_state,invalid


def from_journal(s, cursor=None):
    cmd=['journalctl','-q','--no-pager','-o','json']
    if cursor: cmd += ['--after-cursor='+cursor]
    else: cmd += ['-n',str(s.get('initial_limit',100))]
    result=subprocess.run(cmd,capture_output=True,text=True,timeout=30,check=True)
    entries=list(read_json_lines(result.stdout))
    events=[journal(s,r) for r in entries]
    return events, (entries[-1].get('__CURSOR') or cursor) if entries else cursor,0
