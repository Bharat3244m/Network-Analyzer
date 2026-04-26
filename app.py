import streamlit as st
import pandas as pd
import time
import os
from datetime import datetime
from src.core.engine import AnalysisEngine
from src.database.manager import DatabaseManager
from src.utils.logger import log_event
from src.utils.utils import get_local_ip, get_local_subnet
from src.config import config

# ============ PAGE CONFIG ============
st.set_page_config(
    page_title="Network Security Monitor",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ============ CUSTOM CSS ============
st.markdown("""
    <style>
    /* Clean up the top padding */
    .block-container { padding-top: 2rem; padding-bottom: 2rem; }
    /* Style for threat badges */
    .badge-critical { color: #ff4b4b; font-weight: bold; }
    .badge-warning { color: #ffa421; font-weight: bold; }
    .badge-safe { color: #21c354; font-weight: bold; }
    /* Hide Streamlit branding */
    #MainMenu {visibility: hidden;}
    footer {visibility: hidden;}
    </style>
""", unsafe_allow_html=True)

# ============ SESSION STATE INITIALIZATION ============
@st.cache_resource
def initialize_components():
    db = DatabaseManager()
    engine = AnalysisEngine(db)
    return engine

engine = initialize_components()

if 'last_scan_time' not in st.session_state:
    st.session_state.last_scan_time = None
if 'current_devices' not in st.session_state:
    st.session_state.current_devices = []

# ============ HELPER FUNCTIONS ============
def perform_scan():
    """Execute a network scan using the engine."""
    with st.spinner('Analyzing network traffic and mapping devices...'):
        try:
            results = engine.run_scan_cycle()
            st.session_state.current_devices = results['devices']
            st.session_state.last_scan_time = results['timestamp']
            return results['devices']
        except Exception as e:
            st.error(f"❌ Scan failed: {str(e)}")
            return []

def get_threat_color(threat_level):
    return {'critical': '🔴', 'warning': '🟡', 'suspicious': '🟠', 'safe': '🟢'}.get(threat_level, '⚪')

def format_devices_dataframe(devices):
    if not devices:
        return pd.DataFrame()
    
    data = []
    for dev in devices:
        mac = dev.get('mac', 'N/A')
        device_obj = engine.detector.device_history.get(mac)
        threat_level = device_obj.threat_level if device_obj else 'safe'
        
        data.append({
            'Status': get_threat_color(threat_level),
            'IP Address': dev.get('ip', 'N/A'),
            'MAC Address': mac,
            'Vendor': dev.get('vendor', 'Unknown'),
            'Risk Level': threat_level.upper(),
        })
    return pd.DataFrame(data)

def get_device_level(mac):
    dev = engine.detector.device_history.get(mac)
    return dev.threat_level if dev else 'safe'


# ============ SIDEBAR CONTROLS ============
with st.sidebar:
    st.title("🛡️ Network Monitor")
    st.caption(f"Subnet: {get_local_subnet()} | IP: {get_local_ip()}")
    st.divider()
    
    if st.button("Network Scan", width="stretch", type="primary", key="scan_btn"):
        perform_scan()
    
    auto_scan = st.checkbox(f"Auto-scan (Every {config.SCAN_INTERVAL}s)", value=False)
    
    st.divider()
    if st.session_state.last_scan_time:
        st.caption(f"Last updated: {st.session_state.last_scan_time.strftime('%H:%M:%S')}")

# ============ MAIN DASHBOARD HEADER ============
st.title("Network Intelligence Dashboard")

# This ensures the backend actually performs the scan when the UI refreshes
if auto_scan:
    now = datetime.now()
    last_scan = st.session_state.last_scan_time
    
    # If it has never scanned, or if the config interval has passed, trigger the scan
    if last_scan is None or (now - last_scan).total_seconds() >= config.SCAN_INTERVAL:
        perform_scan()



# Top Level Metrics (Always visible)
if st.session_state.current_devices:
    m1, m2, m3, m4 = st.columns(4)
    
    total_devs = len(st.session_state.current_devices)
    safe_count = sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) == 'safe')
    susp_count = sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) in ['suspicious', 'warning'])
    crit_count = sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) == 'critical')
    
    with m1:
        with st.container(border=True):
            st.metric("🌐 Active Devices", total_devs)
    with m2:
        with st.container(border=True):
            st.metric("🟢 Safe", safe_count)
    with m3:
        with st.container(border=True):
            st.metric("🟡 Suspicious", susp_count)
    with m4:
        with st.container(border=True):
            st.metric("🔴 Critical", crit_count)

st.write("  ") # Spacer

# ============ MAIN TABS ============
tab1, tab2, tab3 = st.tabs(["Live Devices", "Security Alerts", "Historical Data"])

# ============ TAB 1: LIVE DEVICES ============
with tab1:
    if not st.session_state.current_devices:
        st.info("System is idle. Initiate a scan from the sidebar to map the network.")
    else:
        st.subheader("Active Endpoint Inventory")
        df = format_devices_dataframe(st.session_state.current_devices)
        
        st.dataframe(
            df,
            width='stretch',
            hide_index=True,
            column_config={
                "Status": st.column_config.TextColumn("Status", width="small"),
                "IP Address": st.column_config.TextColumn("IP Address", width="medium"),
                "MAC Address": st.column_config.TextColumn("MAC Address", width="medium"),
                "Vendor": st.column_config.TextColumn("Hardware Vendor", width="large"),
                "Risk Level": st.column_config.TextColumn("Risk Level", width="small"),
            }
        )

# ============ TAB 2: THREATS ============
with tab2:
    summary = engine.detector.get_threat_summary()
    
    if summary['critical_threats'] == 0 and summary['warning_threats'] == 0:
        st.success("✅ Network is secure. No active threats detected.")
    else:
        st.subheader("Active Security Incidents")
        
        # Critical Threats Section
        if summary['critical_threats'] > 0:
            st.markdown("<h4 class='badge-critical'>🔴 Critical Vulnerabilities</h4>", unsafe_allow_html=True)
            critical_devices = engine.detector.get_devices_by_threat_level('critical')
            
            for device in critical_devices:
                with st.expander(f"CRITICAL: {device.ip} - {device.vendor}", expanded=True):
                    col_a, col_b = st.columns([3, 1])
                    with col_a:
                        st.markdown(f"**MAC Address:** `{device.mac}`")
                        if device.threats:
                            st.write("**Detected Vectors:**")
                            for threat_key, threat_data in device.threats.items():
                                st.error(f"- {threat_data['description']}")
                    with col_b:
                        st.metric("Network Churn", device.churn_count, help="Times device disconnected/reconnected")

        st.divider()

        # Warning Threats Section
        if summary['warning_threats'] > 0:
            st.markdown("<h4 class='badge-warning'>🟡 Security Warnings</h4>", unsafe_allow_html=True)
            warning_devices = engine.detector.get_devices_by_threat_level('warning')
            
            for device in warning_devices:
                with st.expander(f"WARNING: {device.ip} ({device.mac})"):
                    st.caption(f"Vendor: {device.vendor}")
                    if device.threats:
                        for threat_key, threat_data in device.threats.items():
                            st.warning(f"- {threat_data['description']}")


# ============ TAB 3: HISTORY ============
with tab3:
    st.subheader("Historical Device Registry")
    all_devices = engine.db.get_all_devices() or []
    
    if all_devices:
        devices_data = [{
            'MAC': dev[0],
            'IP': dev[1],
            'Vendor': dev[2],
            'First Seen': dev[3],
            'Last Seen': dev[4],
            'Status': dev[5]
        } for dev in all_devices]
        
        df_history = pd.DataFrame(devices_data)
        st.dataframe(df_history, width='stretch', hide_index=True)
        
        col1, col2 = st.columns([4, 1])
        with col2:
            csv = df_history.to_csv(index=False)
            st.download_button(
                label="📥 Export Registry (CSV)",
                data=csv,
                file_name=f"network_registry_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                width='stretch'
            )
    else:
        st.info("Registry is empty. Waiting for initial scan.")

# ============ AUTO-REFRESH LOOP ============
if auto_scan:
    # Sleep ensures the UI doesn't loop so fast that it crashes Streamlit
    time.sleep(config.SCAN_INTERVAL)
    st.rerun()