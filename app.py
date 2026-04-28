import streamlit as st
import pandas as pd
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
    .block-container { padding-top: 2rem; padding-bottom: 2rem; }
    .badge-critical { color: #ff4b4b; font-weight: bold; }
    .badge-warning { color: #ffa421; font-weight: bold; }
    .badge-safe { color: #21c354; font-weight: bold; }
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
if 'device_threat_cache' not in st.session_state:
    st.session_state.device_threat_cache = {}
if 'last_scan_hash' not in st.session_state:
    st.session_state.last_scan_hash = None
if 'continuous_monitoring' not in st.session_state:
    st.session_state.continuous_monitoring = False
if 'last_rerun_time' not in st.session_state:
    st.session_state.last_rerun_time = 0  # Start at 0 so first scan triggers immediately

# ============ HELPER FUNCTIONS ============
def perform_scan(full_scan=True, silent=False):
    """Execute a network scan using the engine."""
    spinner_container = st.spinner('Analyzing network traffic and mapping devices...') if not silent else None
    
    if spinner_container:
        spinner_container.__enter__()
    
    try:
        results = engine.run_scan_cycle(full_scan=full_scan)
        st.session_state.current_devices = results['devices']
        st.session_state.last_scan_time = results['timestamp']
        
        # Calculate hash of device data to detect changes
        import hashlib
        device_hash = hashlib.md5(
            str(sorted([f"{d['mac']}-{d['ip']}" for d in results['devices']])).encode()
        ).hexdigest()
        
        st.session_state.last_scan_hash = device_hash
        st.session_state.device_threat_cache = {}  # Clear cache on new scan
        
        if spinner_container:
            spinner_container.__exit__(None, None, None)
        return results['devices']
    except Exception as e:
        if spinner_container:
            spinner_container.__exit__(None, None, None)
        st.error(f"❌ Scan failed: {str(e)}")
        return []

def get_threat_color(threat_level):
    return {'critical': '🔴', 'warning': '🟡', 'suspicious': '🟠', 'safe': '🟢'}.get(threat_level, '⚪')

def get_device_threat_cached(mac):
    """Get device threat level with caching."""
    mac = mac.lower()
    if mac in st.session_state.device_threat_cache:
        return st.session_state.device_threat_cache[mac]
    
    dev = engine.detector.device_history.get(mac)
    threat = dev.threat_level if dev else 'safe'
    st.session_state.device_threat_cache[mac] = threat
    return threat

def format_devices_dataframe(devices):
    """Format device data with threat and churn metrics."""
    if not devices:
        return pd.DataFrame()
    
    data = []
    for dev in devices:
        mac = dev.get('mac', 'N/A').lower()
        device_obj = engine.detector.device_history.get(mac)
        threat_level = get_device_threat_cached(mac)
        churn = device_obj.churn_count if device_obj else 0
        first_seen = device_obj.first_seen.strftime('%H:%M:%S') if device_obj else 'N/A'
        last_seen = device_obj.last_seen.strftime('%H:%M:%S') if device_obj else 'N/A'
        
        data.append({
            'Status': get_threat_color(threat_level),
            'IP Address': dev.get('ip', 'N/A'),
            'MAC Address': mac,
            'Vendor': dev.get('vendor', 'Unknown'),
            'Risk Level': threat_level.upper(),
            'Churn': churn,
            'First Seen': first_seen,
            'Last Seen': last_seen,
        })
    return pd.DataFrame(data)

def is_device_old(mac):
    """Check if device is 24h+ old."""
    mac = mac.lower()
    device = engine.detector.device_history.get(mac)
    if device:
        return device.is_old_device()
    return False

def format_device_lifecycle(mac):
    """Format device lifetime information."""
    mac = mac.lower()
    device = engine.detector.device_history.get(mac)
    if not device:
        return None
    
    uptime = datetime.now() - device.first_seen
    return {
        'first_seen': device.first_seen.strftime('%Y-%m-%d %H:%M:%S'),
        'last_seen': device.last_seen.strftime('%Y-%m-%d %H:%M:%S'),
        'lifetime': f"{uptime.seconds // 3600}h {(uptime.seconds % 3600) // 60}m",
        'is_old': device.is_old_device(),
        'churn_count': device.churn_count,
        'is_unstable': device.is_unstable(),
    }

def analyze_device_ports(ip):
    """Run port analysis on device."""
    try:
        if engine.scanner:
            open_ports_dict = engine.scanner.scan_ports(ip, timeout=1)
            analysis = engine.scanner.analyze_open_ports(open_ports_dict)
            return analysis
    except Exception as e:
        log_event('error', f"Port analysis error for {ip}: {str(e)}")
    return None


# ============ SIDEBAR CONTROLS ============
with st.sidebar:
    st.title("🛡️ Network Monitor")
    st.caption(f"Subnet: {get_local_subnet()} | IP: {get_local_ip()}")
    st.divider()
    
    if st.button("Network Scan", width="stretch", type="primary", key="scan_btn"):
        perform_scan(full_scan=True)  # Manual scan: full subnet rescan
        st.rerun()
    
    st.session_state.continuous_monitoring = st.checkbox(
        "🔄 Continuous Monitoring", 
        value=st.session_state.continuous_monitoring,
        key="continuous_monitor"
    )
    
    st.divider()
    
    st.subheader("⚙️ Filters")
    st.write("**Threat Level**")
    filter_safe = st.checkbox("🟢 Safe", value=True, key="filter_safe")
    filter_suspicious = st.checkbox("🟠 Suspicious", value=True, key="filter_suspicious")
    filter_warning = st.checkbox("🟡 Warning", value=True, key="filter_warning")
    filter_critical = st.checkbox("🔴 Critical", value=True, key="filter_critical")
    
    # Build filter list from checkboxes
    filter_threat = []
    if filter_safe:
        filter_threat.append('safe')
    if filter_suspicious:
        filter_threat.append('suspicious')
    if filter_warning:
        filter_threat.append('warning')
    if filter_critical:
        filter_threat.append('critical')
    
    filter_old_devices = st.checkbox("Show only 24h+ old devices", value=False, key="old_filter")
    filter_unstable = st.checkbox("Show only unstable devices (churn ≥5)", value=False, key="unstable_filter")
    
    st.divider()
    if st.session_state.last_scan_time:
        st.caption(f"Last updated: {st.session_state.last_scan_time.strftime('%H:%M:%S')}")

# ============ MAIN DASHBOARD HEADER ============
st.title("Network Intelligence Dashboard")

# ============ TOP LEVEL METRICS (Computed Once) ============
if st.session_state.current_devices:
    m1, m2, m3, m4 = st.columns(4)
    
    total_devs = len(st.session_state.current_devices)
    safe_count = sum(1 for d in st.session_state.current_devices if get_device_threat_cached(d['mac'].lower()) == 'safe')
    susp_count = sum(1 for d in st.session_state.current_devices if get_device_threat_cached(d['mac'].lower()) in ['suspicious', 'warning'])
    crit_count = sum(1 for d in st.session_state.current_devices if get_device_threat_cached(d['mac'].lower()) == 'critical')
    
    with m1:
        st.metric("🌐 Active Devices", total_devs)
    with m2:
        st.metric("🟢 Safe", safe_count)
    with m3:
        st.metric("🟡 Suspicious", susp_count)
    with m4:
        st.metric("🔴 Critical", crit_count)

st.write("")

# ============ MAIN TABS (3 ONLY) ============
tab1, tab2, tab3 = st.tabs(["Live Devices", "Threats & Analysis", "Historical Data"])

# ============ TAB 1: LIVE DEVICES ============
with tab1:
    if not st.session_state.current_devices:
        st.info("System is idle. Initiate a scan from the sidebar to map the network.")
    else:
        st.subheader("Active Endpoint Inventory")
        
        # Apply filters
        filtered_devices = []
        for dev in st.session_state.current_devices:
            mac = dev.get('mac', 'N/A').lower()
            threat_level = get_device_threat_cached(mac)
            
            if threat_level not in filter_threat:
                continue
            
            if filter_old_devices and not is_device_old(mac):
                continue
            
            device_obj = engine.detector.device_history.get(mac)
            if filter_unstable and (not device_obj or device_obj.churn_count < 5):
                continue
            
            filtered_devices.append(dev)
        
        if not filtered_devices:
            st.warning("No devices match the current filters.")
        else:
            df = format_devices_dataframe(filtered_devices)
            st.dataframe(df, width='stretch', hide_index=True)

# ============ TAB 2: THREATS & ANALYSIS ============
with tab2:
    if not st.session_state.current_devices:
        st.info("System is idle. Initiate a scan from the sidebar to continue.")
    else:
        # Critical/Warning threats summary
        summary = engine.detector.get_threat_summary()
        
        if summary['critical_threats'] == 0 and summary['warning_threats'] == 0:
            st.success("✅ Network is secure. No active threats detected.")
        else:
            col_threat1, col_threat2, col_threat3 = st.columns(3)
            with col_threat1:
                st.metric("🔴 Critical", summary['critical_threats'])
            with col_threat2:
                st.metric("🟡 Warning", summary['warning_threats'])
            with col_threat3:
                st.metric("⚠️ Unstable Devices", summary['unstable_devices'])
            
            st.divider()
            
            if summary['critical_threats'] > 0:
                st.markdown("### 🔴 Critical Vulnerabilities")
                critical_devices = engine.detector.get_devices_by_threat_level('critical')
                
                for device in critical_devices:
                    with st.expander(f"CRITICAL: {device.ip} - {device.vendor}", expanded=True):
                        st.markdown(f"**MAC:** `{device.mac}`")
                        st.metric("Churn Count", device.churn_count)
                        if device.threats:
                            for threat_key, threat_data in device.threats.items():
                                st.error(f"- {threat_data['description']}")

            if summary['warning_threats'] > 0:
                st.markdown("### 🟡 Security Warnings")
                warning_devices = engine.detector.get_devices_by_threat_level('warning')
                
                for device in warning_devices:
                    with st.expander(f"WARNING: {device.ip} ({device.mac})"):
                        st.caption(f"Vendor: {device.vendor}")
                        if device.threats:
                            for threat_key, threat_data in device.threats.items():
                                st.warning(f"- {threat_data['description']}")
        
        # Port Analysis Section
        st.divider()
        st.subheader("Port Analysis")
        
        selected_ip = st.selectbox(
            "Select device to analyze",
            options=[f"{d.get('ip')} ({d.get('mac')})" for d in st.session_state.current_devices],
            key="port_analysis_select"
        )
        
        if selected_ip and st.button("🔍 Scan Ports", key="scan_ports_btn"):
            with st.spinner("Scanning ports..."):
                ip_addr = selected_ip.split()[0]
                port_analysis = analyze_device_ports(ip_addr)
                
                if port_analysis:
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        st.metric("Open Ports", port_analysis['open_count'])
                    with col2:
                        st.metric("Suspicious Ports", port_analysis['suspicious_count'])
                    with col3:
                        st.metric("Risk Level", port_analysis['risk_level'].upper())
                    
                    if port_analysis['open_ports']:
                        st.write("**Open Ports & Services:**")
                        for port in port_analysis['open_ports']:
                            service = port_analysis['services'].get(port, 'Unknown')
                            st.info(f"Port {port}: {service}")
                    
                    if port_analysis['suspicious_ports']:
                        st.write("**⚠️ Suspicious Ports:**")
                        for port, reason in port_analysis['suspicious_ports']:
                            st.warning(f"Port {port}: {reason}")
                else:
                    st.error("Port scan failed. Device may be unreachable.")

# ============ TAB 3: HISTORICAL DATA ============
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
        st.dataframe(df_history, width='stretch', hide_index=False)
        
        csv = df_history.to_csv(index=True)
        st.download_button(
            label="📥 Export Registry (CSV)",
            data=csv,
            file_name=f"network_registry_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv"
        )
    else:
        st.info("Registry is empty. Waiting for initial scan.")

# ============ CONTINUOUS MONITORING (AT END - AFTER UI RENDERS) ============
import time

if st.session_state.continuous_monitoring:
    # Always perform a scan and wait, creating a 2-second cycle
    st.session_state.last_rerun_time = time.time()
    
    try:
        # Perform incremental scan
        results = engine.run_scan_cycle(full_scan=False)
        
        # Update session state with fresh data
        st.session_state.current_devices = results['devices']
        st.session_state.last_scan_time = results['timestamp']
        st.session_state.device_threat_cache = {}  # Force cache refresh
        
    except Exception as e:
        st.error(f"❌ Scan error: {str(e)}")
    
    # Wait 2 seconds before rerunning to avoid busy loop
    time.sleep(2)
    st.rerun()