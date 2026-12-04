"""Optional UDP syslog receiver for an isolated, owned lab only. No packet sniffing."""
import argparse
import ipaddress
import os
import re
import socket
from datetime import datetime,timezone
from pathlib import Path


def run():
    p=argparse.ArgumentParser(); p.add_argument('--bind',default='127.0.0.1'); p.add_argument('--port',type=int,default=5514); p.add_argument('--allow',required=True); p.add_argument('--output',required=True); p.add_argument('--isolated-lab',action='store_true'); a=p.parse_args()
    bind=ipaddress.IPv4Address(a.bind); allowed=ipaddress.IPv4Address(a.allow)
    if bind.is_unspecified or bind.is_multicast or allowed.is_unspecified or allowed.is_multicast: p.error('Specify individual interface and sender addresses.')
    if not bind.is_loopback and (not a.isolated_lab or not bind.is_private or not allowed.is_private or allowed.is_loopback): p.error('Non-loopback receiver is for an isolated private lab only.')
    if not 1024<=a.port<=65535: p.error('Use an unprivileged UDP port (1024-65535).')
    os.umask(0o077); path=Path(a.output); path.parent.mkdir(parents=True,exist_ok=True)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.bind((str(bind),a.port)); print(f'Listening on {bind}:{a.port}, accepting only {allowed}. UDP source IP is not authentication.',flush=True)
        while True:
            data,peer=sock.recvfrom(8192)
            if peer[0]!=str(allowed): continue
            if path.exists() and path.stat().st_size>=16*1024*1024: raise RuntimeError('Receiver file limit reached; archive locally before restart.')
            msg=data.decode('utf-8',errors='replace').replace('\r',' ').replace('\n',' ').replace('\x00','')[:4000]
            pri=re.match(r'^<(\d{1,3})>',msg)
            prefix=pri.group(0) if pri and int(pri.group(1))<=191 else '<14>'
            if pri: msg=msg[len(pri.group(0)):]
            ts=datetime.now(timezone.utc).isoformat()
            with path.open('a',encoding='utf-8') as f: f.write(f'{prefix}1 {ts} [receipt time; lab syslog] {msg}\n')

if __name__=='__main__':
    try: run()
    except KeyboardInterrupt: pass
