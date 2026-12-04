import json
from pathlib import Path
from src.live_monitor import load_config,poll
from src.live_store import connect,checkpoint
from src.live_sources import from_file,windows,journal,router,suricata
from src.live_rules import evaluate

ROOT=Path(__file__).resolve().parents[1]


def test_demo_and_dedup(tmp_path):
    cfg=load_config(ROOT/'config.demo-v2.json'); db=connect(tmp_path/'test.sqlite3')
    assert poll(db,cfg)==12
    assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]==6
    assert poll(db,cfg)==0
    assert db.execute('SELECT COUNT(*) FROM events').fetchone()[0]==12
    db.close()


def test_windows_channel_guard():
    s={'name':'win','kind':'windows','device':'test'}
    row={'timestamp':'2026-12-04T00:00:00Z','event_id':4625,'channel':'Application','record_id':1}
    assert evaluate(windows(s,row))==[]
    row['channel']='Security'
    assert evaluate(windows(s,row))[0][0]=='SOC-AUTH-01'


def test_flow():
    s={'name':'eve','kind':'suricata','device':'lab'}
    e=suricata(s,{'event_type':'flow','timestamp':'2026-12-04T00:00:00Z','flow':{'bytes_toserver':2,'bytes_toclient':3},'proto':'TCP'})
    assert e['bytes']==5 and evaluate(e)==[]


def test_append_partial_and_checkpoint(tmp_path):
    path=tmp_path/'eve.json'; path.write_text('{"timestamp":"2026-12-04T00:00:00Z","event_type":"flow"}\n{"event_type":')
    s={'name':'ids','kind':'suricata','device':'lab','path':str(path),'append':True}
    db=connect(tmp_path/'db.sqlite3'); cfg={'sources':[s]}
    assert poll(db,cfg)==1
    with path.open('a') as f: f.write('"alert","timestamp":"2026-12-04T00:01:00Z","alert":{"severity":1}}\n')
    assert poll(db,cfg)==1
    assert poll(db,cfg)==0
    assert db.execute('SELECT COUNT(*) FROM alerts').fetchone()[0]==1
    db.close()


def test_waiting_source(tmp_path):
    db=connect(tmp_path/'db.sqlite3'); cfg={'sources':[{'name':'missing','kind':'router','device':'lab','path':str(tmp_path/'missing')}]}
    assert poll(db,cfg)==0
    assert db.execute('SELECT status FROM sources').fetchone()[0]=='WAITING'
    db.close()


def test_router_and_heartbeat(tmp_path):
    s={'name':'r','kind':'router','device':'lab'}
    e=router(s,'<132>1 2026-12-04T14:01:00Z router demo - - - blocked demo')
    assert e['level']=='WARNING' and evaluate(e)[0][0]=='SOC-ROUTER-01'
    p=tmp_path/'heartbeat.jsonl'; p.write_text(json.dumps({'timestamp':'2026-12-04T14:05:00Z'})+'\n')
    out,_,bad=from_file({'name':'h','kind':'heartbeat','device':'lab','path':str(p)})
    assert out[0]['category']=='heartbeat' and bad==0
