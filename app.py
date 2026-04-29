import hashlib
import time
from datetime import datetime
from collections import Counter

import pandas as pd
import streamlit as st

from src.core.engine import AnalysisEngine
from src.database.manager import DatabaseManager
from src.utils.utils import get_local_ip, get_local_subnet

st.set_page_config(page_title="Network Security Monitor", page_icon="🛡️", layout="wide")
st.markdown("""
    <style>
    .block-container { padding: 2rem 1rem; margin-left: 1rem; }
    .badge-critical { color: #ff4b4b; font-weight: bold; }
    .badge-warning { color: #ffa421; font-weight: bold; }
    .badge-safe { color: #21c354; font-weight: bold; }
    #MainMenu, footer { visibility: hidden; }
    </style>
""", unsafe_allow_html=True)

@st.cache_resource
def init_engine():
    return AnalysisEngine(DatabaseManager())

engine = init_engine()
detector = engine.detector

defaults = {
    'last_scan_time': None, 'current_devices': [], 'device_threat_cache': {},
    'last_scan_hash': None, 'continuous_monitoring': False, 'last_rerun_time': 0
}
for k, v in defaults.items():
    st.session_state.setdefault(k, v)

# --- HELPERS ---
def get_threat(mac: str) -> str:
    mac = mac.lower()
    if mac not in st.session_state.device_threat_cache:
        device = detector.device_history.get(mac)
        st.session_state.device_threat_cache[mac] = device.threat_level if device else 'safe'
    return st.session_state.device_threat_cache[mac]

def scan_network(full: bool = True):
    try:
        res = engine.run_scan_cycle(full_scan=full)
        devs = res['devices']
        st.session_state.update({
            'current_devices': devs,
            'last_scan_time': res['timestamp'],
            'last_scan_hash': hashlib.md5(str(sorted([f"{d['mac']}-{d['ip']}" for d in devs])).encode()).hexdigest(),
            'device_threat_cache': {}
        })
    except Exception as e:
        st.error(f"❌ Scan failed: {e}")

# --- SIDEBAR ---
with st.sidebar:
    st.title("🛡️ Network Monitor")
    st.caption(f"Subnet: {get_local_subnet()} | IP: {get_local_ip()}")
    st.divider()
    
    if st.button("Initiate Network Scan", width='stretch', type="primary"):
        scan_network(True)
        st.rerun()
        
    st.session_state.continuous_monitoring = st.checkbox("🔄 Continuous Monitoring", st.session_state.continuous_monitoring)
    st.divider()
    
    st.subheader("⚙️ Analysis Filters")
    st.write("**Threat Levels**")
    
    # Build filter list cleanly using a list comprehension
    threat_filters = [
        level for level, icon, name in [
            ('safe', '🟢', 'Safe'), ('suspicious', '🟠', 'Suspicious'), 
            ('warning', '🟡', 'Warning'), ('critical', '🔴', 'Critical')
        ] if st.checkbox(f"{icon} {name}", True)
    ]
    
    only_old = st.checkbox("Show only 24h+ old devices")
    only_unstable = st.checkbox("Show only unstable devices (churn ≥5)")
    
    if st.session_state.last_scan_time:
        st.caption(f"Last updated: {st.session_state.last_scan_time:%H:%M:%S}")

# --- MAIN DASHBOARD ---
st.title("Network Intelligence Dashboard")
devices = st.session_state.current_devices

if devices:
    threats = Counter(get_threat(d.get('mac', '')) for d in devices)
    metrics = [
        ("🌐 Active Devices", len(devices)), ("🟢 Safe", threats['safe']),
        ("🟡 Suspicious", threats['suspicious'] + threats['warning']), ("🔴 Critical", threats['critical'])
    ]
    for col, (label, val) in zip(st.columns(4), metrics):
        col.metric(label, val)

st.write("")
tab_live, tab_analysis, tab_history = st.tabs(["Live Devices", "Threats & Analysis", "Historical Data"])

# --- TAB 1: LIVE DEVICES ---
with tab_live:
    if not devices:
        st.info("System is idle. Initiate a scan from the sidebar.")
    else:
        st.subheader("Active Endpoint Inventory")
        filtered_data = []
        icons = {'critical': '🔴', 'warning': '🟡', 'suspicious': '🟠', 'safe': '🟢'}
        
        for dev in devices:
            mac = dev.get('mac', '').lower()
            threat = get_threat(mac)
            hist = detector.device_history.get(mac)
            
            if (threat not in threat_filters or 
                (only_old and not (hist and hist.is_old_device())) or 
                (only_unstable and not (hist and hist.churn_count >= 5))):
                continue
                
            filtered_data.append({
                'Status': icons.get(threat, '⚪'), 'IP Address': dev.get('ip', 'N/A'),
                'MAC Address': mac, 'Vendor': dev.get('vendor', 'Unknown'),
                'Risk Level': threat.upper(), 'Churn': hist.churn_count if hist else 0,
                'First Seen': hist.first_seen.strftime('%H:%M:%S') if hist else 'N/A',
                'Last Seen': hist.last_seen.strftime('%H:%M:%S') if hist else 'N/A'
            })
            
        if filtered_data:
            st.dataframe(pd.DataFrame(filtered_data), width='stretch', hide_index=True)
        else:
            st.warning("No devices match the current filters.")

# --- TAB 2: ANALYSIS ---
with tab_analysis:
    if not devices:
        st.info("System is idle. Initiate a scan from the sidebar.")
    else:
        sum_data = detector.get_threat_summary()
        if not sum_data['critical_threats'] and not sum_data['warning_threats']:
            st.success("✅ Network is secure. No active threats detected.")
        else:
            for col, lbl, val in zip(st.columns(3), ["🔴 Critical", "🟡 Warnings", "⚠️ Unstable"], 
                                     [sum_data['critical_threats'], sum_data['warning_threats'], sum_data['unstable_devices']]):
                col.metric(lbl, val)
            st.divider()

            # Consolidate critical/warning rendering
            for level, icon, title in [('critical', '🔴', 'Critical Vulnerabilities'), ('warning', '🟡', 'Security Warnings')]:
                if sum_data[f'{level}_threats'] > 0:
                    st.markdown(f"### {title}")
                    for d in detector.get_devices_by_threat_level(level):
                        with st.expander(f"{icon} {d.ip} - {d.vendor}", expanded=(level == 'critical')):
                            st.markdown(f"**MAC:** `{d.mac}`")
                            if level == 'critical': st.metric("Churn", d.churn_count)
                            for t in (d.threats or {}).values():
                                st.error(f"- {t['description']}") if level == 'critical' else st.warning(f"- {t['description']}")
        
        # Port Scanner
        st.divider()
        st.subheader("Port Analysis")
        target = st.selectbox("Select endpoint", [f"{d.get('ip')} ({d.get('mac')})" for d in devices])
        
        if target and st.button("🔍 Execute Port Scan"):
            ip = target.split()[0]
            with st.spinner(f"Scanning {ip}..."):
                try:
                    anl = engine.scanner.analyze_open_ports(engine.scanner.scan_ports(ip, timeout=1)) if engine.scanner else None
                    if anl:
                        for col, lbl, val in zip(st.columns(3), ["Open Ports", "Suspicious Ports", "Risk Level"], 
                                                 [anl['open_count'], anl['suspicious_count'], anl['risk_level'].upper()]):
                            col.metric(lbl, val)
                        
                        if anl['open_ports']:
                            st.write("**Active Services:**")
                            for p in anl['open_ports']: st.info(f"Port {p}: {anl['services'].get(p, 'Unknown')}")
                        
                        if anl['suspicious_ports']:
                            st.write("**⚠️ Suspicious:**")
                            for p, rsn in anl['suspicious_ports']: st.warning(f"Port {p}: {rsn}")
                    else: 
                        st.error("No results.")
                except Exception as e: 
                    st.error(f"Scan failed: {e}")

# --- TAB 3: HISTORY ---
with tab_history:
    st.subheader("Historical Device Registry")
    db_devices = engine.db.get_all_devices() or []
    if db_devices:
        df = pd.DataFrame(db_devices, columns=['MAC', 'IP', 'Vendor', 'First Seen', 'Last Seen', 'Status'])
        st.dataframe(df, width='stretch')
        st.download_button("📥 Export Registry (CSV)", df.to_csv(index=True), 
                           f"network_registry_{datetime.now():%Y%m%d_%H%M%S}.csv", "text/csv")
    else:
        st.info("Registry is currently empty.")

# --- CONTINUOUS MONITORING ---
if st.session_state.continuous_monitoring:
    st.session_state.last_rerun_time = time.time()
    scan_network(False)
    time.sleep(2)
    st.rerun()