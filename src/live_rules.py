"""Explainable defensive alerts. A rule match is not proof of an incident."""
def evaluate(e):
    c=e['category']; level=e['level']; source=e['source']
    if c=='authentication_failure': return [('SOC-AUTH-01','LOW','Authentication failure recorded')]
    if c=='audit_log_cleared': return [('SOC-WIN-01','HIGH','Windows audit log cleared; review context')]
    if c=='service_installed': return [('SOC-WIN-02','MEDIUM','New Windows service recorded')]
    if c=='service_failure': return [('SOC-SYS-01','MEDIUM','Service failure recorded')]
    if source=='suricata' and c=='alert': return [('SOC-IDS-01',level if level in ('LOW','MEDIUM','HIGH') else 'MEDIUM','Suricata signature alert')]
    if source=='suricata' and c=='anomaly': return [('SOC-IDS-02','LOW','Suricata anomaly metadata')]
    if c=='router_warning': return [('SOC-ROUTER-01','MEDIUM','Router warning; review context')]
    if level in ('CRITICAL','ERROR'): return [('SOC-SYS-02','MEDIUM','System error recorded')]
    return []
