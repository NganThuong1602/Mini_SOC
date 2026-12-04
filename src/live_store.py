"""Local SQLite storage. Run with a single collector process per database."""
import sqlite3
from pathlib import Path
from datetime import datetime, timezone


def now():
    return datetime.now(timezone.utc).isoformat(timespec='microseconds')


def connect(path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(p, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA busy_timeout=10000')
    db.execute('PRAGMA foreign_keys=ON')
    db.execute('PRAGMA journal_mode=WAL')
    db.executescript('''
    CREATE TABLE IF NOT EXISTS events (
      id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, source TEXT NOT NULL,
      device TEXT NOT NULL, category TEXT NOT NULL, level TEXT NOT NULL,
      message TEXT NOT NULL, protocol TEXT NOT NULL, bytes INTEGER NOT NULL,
      ingested_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_events_time ON events(timestamp);
    CREATE INDEX IF NOT EXISTS idx_events_device ON events(device);
    CREATE TABLE IF NOT EXISTS alerts (
      event_id TEXT NOT NULL REFERENCES events(id), rule TEXT NOT NULL,
      severity TEXT NOT NULL, title TEXT NOT NULL,
      PRIMARY KEY(event_id,rule)
    );
    CREATE TABLE IF NOT EXISTS checkpoints (name TEXT PRIMARY KEY, value TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS sources (
      name TEXT PRIMARY KEY, device TEXT NOT NULL, kind TEXT NOT NULL,
      status TEXT NOT NULL, last_poll TEXT NOT NULL, last_success TEXT,
      detail TEXT NOT NULL
    );
    ''')
    return db


def checkpoint(db, name):
    row = db.execute('SELECT value FROM checkpoints WHERE name=?',(name,)).fetchone()
    return row[0] if row else None


def set_checkpoint(db, name, value):
    db.execute('INSERT INTO checkpoints VALUES (?,?) ON CONFLICT(name) DO UPDATE SET value=excluded.value',(name,value))


def set_status(db, s, status, detail):
    t = now()
    db.execute('''INSERT INTO sources VALUES (?,?,?,?,?,?,?)
      ON CONFLICT(name) DO UPDATE SET device=excluded.device,kind=excluded.kind,
      status=excluded.status,last_poll=excluded.last_poll,
      last_success=coalesce(excluded.last_success,sources.last_success),detail=excluded.detail''',
      (s['name'],s['device'],s['kind'],status,t,t if status=='OK' else None,detail))


def insert_event(db, e, rules):
    cur = db.execute('''INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?,?,?)''',
        tuple(e[k] for k in ('id','timestamp','source','device','category','level','message','protocol','bytes'))+(now(),))
    if cur.rowcount != 1:
        return False
    for rule,severity,title in rules:
        db.execute('INSERT OR IGNORE INTO alerts VALUES (?,?,?,?)',(e['id'],rule,severity,title))
    return True
