"""Read-only, local Streamlit dashboard for Mini SOC v2."""
import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT=Path(__file__).resolve().parents[1]
PRIVATE=ROOT/'data'/'private'
COLORS={'LOW':'#eab308','MEDIUM':'#f97316','HIGH':'#ef4444'}
st.set_page_config(page_title='Mini SOC | Live Monitor',page_icon='🛡️',layout='wide')
st.title('🛡️ MINI SOC | Multi-source Monitoring')
st.caption('v2.0 · Local lab · Rule-based alerts · UTC timestamps')
with st.sidebar:
    mode=st.radio('Dataset',['Live / private','Synthetic demo'])
    interval=st.selectbox('Dashboard refresh (seconds)',[5,10,30],index=0)
    period=st.selectbox('Time range',['All history','Last 5 minutes','Last 15 minutes','Last hour','Last 24 hours'])
    severity=st.selectbox('Alert severity',['ALL','LOW','MEDIUM','HIGH'])
    st.caption('Collector runs independently in a terminal. Refresh does not start or stop it.')
    st.caption('Only enrolled sources are shown. No network discovery.')

DB=PRIVATE/('demo_v2.sqlite3' if mode=='Synthetic demo' else 'live_v2.sqlite3')
if mode=='Synthetic demo': st.info('Synthetic demonstration. These are not actual incidents or device status.')
else: st.warning('Private data. Keep this dashboard on localhost; do not publish screenshots containing real logs.')


def query(db,sql,params=()):
    return pd.read_sql_query(sql,db,params=params)


@st.fragment(run_every=interval)
def show():
    if not DB.exists():
        st.info('Database not created. Start the collector for the selected dataset.')
        return
    minutes={'Last 5 minutes':5,'Last 15 minutes':15,'Last hour':60,'Last 24 hours':1440}.get(period)
    cutoff=(datetime.now(timezone.utc)-timedelta(minutes=minutes)).isoformat(timespec='microseconds') if minutes else ''
    try:
        with closing(sqlite3.connect(DB.as_uri()+'?mode=ro',uri=True,timeout=5)) as db:
            db.execute('PRAGMA busy_timeout=5000')
            totals=query(db,'''SELECT COUNT(*) AS events,COUNT(DISTINCT device) AS devices,
                COALESCE(SUM(CASE WHEN category='flow' THEN bytes ELSE 0 END),0) AS flow_bytes,
                COALESCE(SUM(CASE WHEN category='packet_metadata' THEN bytes ELSE 0 END),0) AS packet_bytes
                FROM events WHERE timestamp>=?''',(cutoff,)).iloc[0]
            alerts=query(db,'''SELECT a.severity,COUNT(*) AS count FROM alerts a JOIN events e ON a.event_id=e.id
                WHERE e.timestamp>=? GROUP BY a.severity''',(cutoff,))
            src=query(db,'SELECT name,device,kind,status,last_poll,last_success,detail FROM sources ORDER BY device,name')
            devices=query(db,'''SELECT device,COUNT(*) AS events,MAX(timestamp) AS last_event,
                MAX(CASE WHEN category='heartbeat' THEN timestamp END) AS heartbeat
                FROM events GROUP BY device ORDER BY device''')
            event_hist=query(db,'''SELECT substr(timestamp,1,16) AS minute,COUNT(*) AS count FROM events
                WHERE timestamp>=? GROUP BY minute ORDER BY minute DESC LIMIT 1440''',(cutoff,))
            alert_hist=query(db,'''SELECT substr(e.timestamp,1,16) AS minute,COUNT(*) AS count FROM alerts a JOIN events e ON a.event_id=e.id
                WHERE e.timestamp>=? GROUP BY minute ORDER BY minute DESC LIMIT 1440''',(cutoff,))
            by_source=query(db,'SELECT source,COUNT(*) AS count FROM events WHERE timestamp>=? GROUP BY source',(cutoff,))
            flows=query(db,"SELECT protocol,COUNT(*) AS records,SUM(bytes) AS bytes FROM events WHERE timestamp>=? AND category='flow' GROUP BY protocol",(cutoff,))
            packets=query(db,"SELECT protocol,COUNT(*) AS frames,SUM(bytes) AS bytes FROM events WHERE timestamp>=? AND category='packet_metadata' GROUP BY protocol",(cutoff,))
            recent=query(db,'''SELECT e.timestamp,e.device,e.source,a.rule,a.severity,a.title,e.message FROM alerts a JOIN events e ON a.event_id=e.id
                WHERE e.timestamp>=? AND (?='ALL' OR a.severity=?) ORDER BY e.timestamp DESC LIMIT 1000''',(cutoff,severity,severity))
            logs=query(db,'''SELECT timestamp,device,source,category,level,message,protocol,bytes FROM events
                WHERE timestamp>=? ORDER BY timestamp DESC LIMIT 1000''',(cutoff,))
    except (sqlite3.Error,pd.errors.DatabaseError) as exc:
        st.error(f'Database unavailable: {exc}'); return
    st.caption('Dashboard read: '+datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC'))
    a,b,c,d=st.columns(4)
    a.metric('Events',int(totals['events'])); b.metric('Alerts',int(alerts['count'].sum())); c.metric('HIGH alerts',int(alerts.loc[alerts.severity=='HIGH','count'].sum())); d.metric('Devices with events',int(totals['devices']))
    st.subheader('Event & alert timeline (latest 1,440 populated minutes)')
    if event_hist.empty and alert_hist.empty: st.info('No events in this range.')
    else:
        timeline=event_hist.rename(columns={'count':'Events'}).merge(alert_hist.rename(columns={'count':'Alerts'}),on='minute',how='outer').fillna(0).sort_values('minute').set_index('minute')
        st.line_chart(timeline)
    x,y=st.columns(2)
    with x:
        st.subheader('Alert severity')
        if alerts.empty: st.info('No rule matches in this range. This does not prove safety.')
        else: st.plotly_chart(px.pie(alerts,names='severity',values='count',color='severity',color_discrete_map=COLORS,hole=.55))
    with y:
        st.subheader('Event sources')
        if by_source.empty: st.info('No data')
        else: st.plotly_chart(px.bar(by_source,x='source',y='count'))
    st.subheader('Network metadata')
    f,g=st.columns(2)
    f.metric('Suricata flow bytes',f"{int(totals['flow_bytes']):,}")
    g.metric('Wireshark imported frame bytes',f"{int(totals['packet_bytes']):,}")
    st.caption('Separate measurements; do not add them as they can represent the same traffic. No packet payloads are displayed.')
    if not flows.empty: st.dataframe(flows,hide_index=True)
    if not packets.empty: st.dataframe(packets,hide_index=True)
    st.subheader('Enrolled data sources')
    if not src.empty:
        t=datetime.now(timezone.utc)
        src['poll_age_seconds']=pd.to_datetime(src.last_poll,utc=True,errors='coerce').map(lambda v: int((t-v).total_seconds()) if pd.notna(v) else None)
        st.dataframe(src,hide_index=True)
        st.caption('OK means the collector could read the source, not that the device is online. Poll age shows when the collector last checked it.')
    if not devices.empty:
        dt=pd.to_datetime(devices.heartbeat,utc=True,errors='coerce')
        def heartbeat_state(v):
            if pd.isna(v): return 'Not configured / no heartbeat'
            if mode=='Synthetic demo': return 'Demo only'
            age=(datetime.now(timezone.utc)-v).total_seconds()
            if age < -30: return 'Clock mismatch'
            return 'Recent (≤90s)' if age<=90 else 'Stale (>90s)'
        devices['heartbeat_status']=dt.map(heartbeat_state)
        st.dataframe(devices,hide_index=True)
    st.subheader('Security alert center')
    st.dataframe(recent,hide_index=True)
    st.caption('Latest 1,000 matching alerts. A rule match is not a confirmed incident.')
    with st.expander('Event explorer (latest 1,000)'):
        st.dataframe(logs,hide_index=True)

show()
