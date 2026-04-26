import streamlit as st
import pandas as pd
import time
import os
from datetime import datetime, timedelta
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
    """Format device data with threat and churn metrics (TIER 1)."""
    if not devices:
        return pd.DataFrame()
    
    data = []
    for dev in devices:
        mac = dev.get('mac', 'N/A')
        device_obj = engine.detector.device_history.get(mac)
        threat_level = device_obj.threat_level if device_obj else 'safe'
        churn = device_obj.churn_count if device_obj else 0
        
        data.append({
            'Status': get_threat_color(threat_level),
            'IP Address': dev.get('ip', 'N/A'),
            'MAC Address': mac,
            'Vendor': dev.get('vendor', 'Unknown'),
            'Risk Level': threat_level.upper(),
            'Churn': churn,  # TIER 1: Display churn metrics
        })
    return pd.DataFrame(data)

def get_device_level(mac):
    dev = engine.detector.device_history.get(mac)
    return dev.threat_level if dev else 'safe'

# ============ TIER 1: STATISTICS & DEVICE DETAILS ============
def get_database_statistics():
    """Fetch comprehensive statistics from database (TIER 1)."""
    stats = engine.db.get_statistics()
    return stats

def get_device_threat_summary(mac):
    """Get detailed threat summary for single device (TIER 1)."""
    device = engine.detector.device_history.get(mac)
    if device:
        return device.get_threat_summary()
    return None

# ============ TIER 2: FILTERING & DEVICE LIFECYCLE ============
def get_devices_by_threat_status(status):
    """Query devices by threat status from database (TIER 2)."""
    return engine.db.get_devices_by_status(status)

def is_device_old(mac):
    """Check if device is 24h+ old (TIER 2)."""
    device = engine.detector.device_history.get(mac)
    if device:
        return device.is_old_device()
    return False

def format_device_lifecycle(mac):
    """Format device lifetime information (TIER 2)."""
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

# ============ TIER 2 & 3: PORT ANALYSIS ============
def analyze_device_ports(ip):
    """Run port analysis on device (TIER 2)."""
    try:
        if engine.scanner:
            open_ports_dict = engine.scanner.scan_ports(ip, timeout=1)
            analysis = engine.scanner.analyze_open_ports(open_ports_dict)
            return analysis
    except Exception as e:
        log_event('error', f"Port analysis error for {ip}: {str(e)}")
    return None

# ============ TIER 3: TIMELINE & DETAILED TRACKING ============
def get_device_timeline():
    """Generate network timeline showing device discovery times (TIER 3)."""
    timeline = []
    for mac in sorted(engine.detector.device_history.keys(), 
                     key=lambda m: engine.detector.device_history[m].first_seen):
        device = engine.detector.device_history[mac]
        timeline.append({
            'timestamp': device.first_seen,
            'ip': device.ip,
            'mac': mac,
            'vendor': device.vendor,
            'status': device.threat_level,
        })
    return timeline

def get_full_device_data(mac):
    """Get complete device record from database (TIER 3)."""
    return engine.db.get_device(mac)

def export_full_analysis():
    """Generate enhanced CSV export with full analysis (TIER 3)."""
    export_data = []
    all_devices = engine.db.get_all_devices() or []
    
    for db_dev in all_devices:
        mac = db_dev[0]
        device_obj = engine.detector.device_history.get(mac)
        
        analysis = analyze_device_ports(db_dev[1]) if device_obj else None
        
        export_data.append({
            'MAC': db_dev[0],
            'IP': db_dev[1],
            'Vendor': db_dev[2],
            'First Seen': db_dev[3],
            'Last Seen': db_dev[4],
            'Status': db_dev[5],
            'Threat Level': device_obj.threat_level if device_obj else 'Unknown',
            'Threat Count': len(device_obj.threats) if device_obj else 0,
            'Churn Count': device_obj.churn_count if device_obj else 0,
            'Open Ports': len(device_obj.open_ports) if device_obj and device_obj.open_ports else 0,
            'Is Unstable': device_obj.is_unstable() if device_obj else False,
        })
    
    return pd.DataFrame(export_data)


# ============ SIDEBAR CONTROLS ============
with st.sidebar:
    st.title("🛡️ Network Monitor")
    st.caption(f"Subnet: {get_local_subnet()} | IP: {get_local_ip()}")
    st.divider()
    
    if st.button("Network Scan", width="stretch", type="primary", key="scan_btn"):
        perform_scan()
    
    auto_scan = st.checkbox(f"Auto-scan (Every {config.SCAN_INTERVAL}s)", value=False)
    
    st.divider()
    
    # TIER 2: Advanced Filtering
    st.subheader("⚙️ Filters")
    filter_threat = st.multiselect(
        "Filter by Threat Level",
        options=['safe', 'suspicious', 'warning', 'critical'],
        default=['safe', 'suspicious', 'warning', 'critical'],
        key="threat_filter"
    )
    
    filter_old_devices = st.checkbox("Show only 24h+ old devices", value=False, key="old_filter")
    
    filter_unstable = st.checkbox("Show only unstable devices (churn ≥5)", value=False, key="unstable_filter")
    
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
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "Live Devices", 
    "Security Alerts", 
    "Statistics", 
    "Device Analysis", 
    "Historical Data"
])

# ============ TAB 1: LIVE DEVICES ============
with tab1:
    if not st.session_state.current_devices:
        st.info("System is idle. Initiate a scan from the sidebar to map the network.")
    else:
        st.subheader("Active Endpoint Inventory")
        
        # Apply filters from sidebar (TIER 2)
        filtered_devices = []
        for dev in st.session_state.current_devices:
            mac = dev.get('mac', 'N/A')
            threat_level = get_device_level(mac)
            
            # Apply threat level filter
            if threat_level not in filter_threat:
                continue
            
            # Apply old device filter
            if filter_old_devices and not is_device_old(mac):
                continue
            
            # Apply unstable device filter
            device_obj = engine.detector.device_history.get(mac)
            if filter_unstable and (not device_obj or device_obj.churn_count < 5):
                continue
            
            filtered_devices.append(dev)
        
        if not filtered_devices:
            st.warning("No devices match the current filters.")
        else:
            df = format_devices_dataframe(filtered_devices)
            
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
                    "Churn": st.column_config.NumberColumn("Churn", width="small"),
                }
            )
            
            # TIER 1: Expandable device details with threat summary
            st.subheader("Device Details")
            for dev in filtered_devices:
                mac = dev.get('mac', 'N/A')
                ip = dev.get('ip', 'N/A')
                vendor = dev.get('vendor', 'Unknown')
                threat_level = get_device_level(mac)
                device_obj = engine.detector.device_history.get(mac)
                
                with st.expander(f"{get_threat_color(threat_level)} {ip} ({mac}) - {vendor}"):
                    if device_obj:
                        summary = device_obj.get_threat_summary()
                        col1, col2 = st.columns(2)
                        
                        with col1:
                            st.metric("Threat Level", device_obj.threat_level.upper())
                            st.metric("Threats Detected", summary['threat_count'])
                            st.metric("Open Ports", summary['open_ports'])
                        
                        with col2:
                            st.metric("Network Churn", summary['threat_count'], help="Device reconnection count")
                            st.metric("First Seen", device_obj.first_seen.strftime('%H:%M:%S'))
                            st.metric("Last Seen", device_obj.last_seen.strftime('%H:%M:%S'))
                        
                        if device_obj.threats:
                            st.write("**Detected Threats:**")
                            for threat_key, threat_data in device_obj.threats.items():
                                st.error(f"• {threat_data['description']}")
                    else:
                        st.info("No threat data available for this device.")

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


# ============ TAB 3: STATISTICS (TIER 1) ============
with tab3:
    st.subheader("Network Statistics Dashboard")
    
    if st.session_state.current_devices:
        stats = get_database_statistics()
        
        s1, s2, s3, s4 = st.columns(4)
        with s1:
            st.metric("📊 Total Devices", stats.get('total_devices', 0))
        with s2:
            st.metric("🟢 Online Devices", stats.get('online_devices', 0))
        with s3:
            st.metric("⚠️ Total Events", stats.get('total_events', 0))
        with s4:
            st.metric("🔴 Critical Threats", stats.get('critical_threats', 0))
        
        st.divider()
        
        # Threat statistics
        st.subheader("Threat Breakdown")
        threat_dist = engine.detector.get_threat_summary()
        
        threat_cols = st.columns(4)
        with threat_cols[0]:
            st.metric("Active Devices", threat_dist['total_devices'])
        with threat_cols[1]:
            st.metric("Unstable Devices", threat_dist['unstable_devices'])
        with threat_cols[2]:
            st.metric("New (24h)", threat_dist['new_devices_24h'])
        with threat_cols[3]:
            st.metric("Total Threats", stats.get('total_threats', 0))
        
        st.divider()
        
        # Device status distribution
        st.subheader("Device Status Distribution")
        status_data = {
            'Safe': sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) == 'safe'),
            'Suspicious': sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) == 'suspicious'),
            'Warning': sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) == 'warning'),
            'Critical': sum(1 for d in st.session_state.current_devices if get_device_level(d['mac']) == 'critical'),
        }
        
        st.bar_chart(pd.DataFrame(status_data, index=[0]).T)
    else:
        st.info("No device data available. Run a network scan first.")


# ============ TAB 4: DEVICE ANALYSIS (TIER 2 & 3) ============
with tab4:
    st.subheader("Advanced Device Analysis")
    
    if not st.session_state.current_devices:
        st.info("System is idle. Initiate a scan from the sidebar to continue.")
    else:
        analysis_tabs = st.tabs(["Port Analysis", "Device Lifecycle", "Network Timeline"])
        
        # TIER 2: Port Analysis
        with analysis_tabs[0]:
            st.subheader("Port Scanning & Service Detection")
            
            selected_ip = st.selectbox(
                "Select device to analyze",
                options=[f"{d.get('ip')} ({d.get('mac')})" for d in st.session_state.current_devices],
                key="port_analysis_select"
            )
            
            if selected_ip:
                ip_addr = selected_ip.split()[0]
                
                if st.button("🔍 Scan Ports", key="scan_ports_btn"):
                    with st.spinner("Scanning ports..."):
                        port_analysis = analyze_device_ports(ip_addr)
                        
                        if port_analysis:
                            col1, col2, col3, col4 = st.columns(4)
                            with col1:
                                st.metric("Open Ports", port_analysis['open_count'])
                            with col2:
                                st.metric("Suspicious Ports", port_analysis['suspicious_count'])
                            with col3:
                                st.metric("Risk Level", port_analysis['risk_level'].upper())
                            with col4:
                                st.metric("Services Found", len(port_analysis['services']))
                            
                            st.divider()
                            
                            if port_analysis['open_ports']:
                                st.write("**Open Ports & Services:**")
                                for port in port_analysis['open_ports']:
                                    service = port_analysis['services'].get(port, 'Unknown')
                                    st.info(f"Port {port}: {service}")
                            
                            if port_analysis['suspicious_ports']:
                                st.write("**⚠️ Suspicious Ports Detected:**")
                                for port, reason in port_analysis['suspicious_ports']:
                                    st.warning(f"Port {port}: {reason}")
                        else:
                            st.error("Port scan failed. Device may be unreachable.")
        
        # TIER 2: Device Lifecycle
        with analysis_tabs[1]:
            st.subheader("Device Lifecycle & Stability")
            
            selected_device = st.selectbox(
                "Select device",
                options=[f"{d.get('ip')} ({d.get('mac')})" for d in st.session_state.current_devices],
                key="lifecycle_select"
            )
            
            if selected_device:
                mac_addr = selected_device.split('(')[1].rstrip(')')
                lifecycle = format_device_lifecycle(mac_addr)
                
                if lifecycle:
                    col1, col2 = st.columns(2)
                    with col1:
                        st.info(f"**First Seen:** {lifecycle['first_seen']}")
                        st.info(f"**Last Seen:** {lifecycle['last_seen']}")
                    with col2:
                        st.metric("Device Lifetime", lifecycle['lifetime'])
                        st.metric("Network Churn", lifecycle['churn_count'])
                    
                    st.divider()
                    
                    stability_col1, stability_col2 = st.columns(2)
                    with stability_col1:
                        if lifecycle['is_old']:
                            st.success("✅ Device is established (24h+)")
                        else:
                            st.warning("⚠️ Device is new (<24h)")
                    
                    with stability_col2:
                        if lifecycle['is_unstable']:
                            st.error("🔴 UNSTABLE: Device churn ≥5")
                        else:
                            st.success("🟢 Stable device")
        
        # TIER 3: Network Timeline
        with analysis_tabs[2]:
            st.subheader("Network Discovery Timeline")
            
            timeline = get_device_timeline()
            
            if timeline:
                timeline_df = pd.DataFrame([{
                    'Time': t['timestamp'].strftime('%H:%M:%S'),
                    'IP': t['ip'],
                    'MAC': t['mac'],
                    'Vendor': t['vendor'],
                    'Status': t['status'].upper(),
                } for t in timeline])
                
                st.dataframe(timeline_df, width='stretch', hide_index=True)
                
                # Timeline visualization
                st.subheader("Discovery Order")
                timeline_display = pd.DataFrame([{
                    'Device': f"{t['ip']} ({t['mac']})",
                    'Discovery Time': t['timestamp'],
                    'Status': t['status'],
                } for t in timeline]).set_index('Discovery Time')
                
                st.line_chart(pd.DataFrame({
                    'Discoveries': range(len(timeline))
                }, index=[t['timestamp'] for t in timeline]))
            else:
                st.info("No device timeline available.")


# ============ TAB 5: HISTORY (formerly TAB 3) ============
with tab5:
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
        
        # Add tabs for different export options (TIER 3)
        export_tabs = st.tabs(["Basic Export", "Full Analysis Export"])
        
        # Basic export (existing)
        with export_tabs[0]:
            st.write("**Standard Registry Export**")
            csv = df_history.to_csv(index=False)
            st.download_button(
                label="📥 Export Registry (CSV)",
                data=csv,
                file_name=f"network_registry_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                mime="text/csv",
                width='stretch'
            )
        
        # Full analysis export (TIER 3)
        with export_tabs[1]:
            st.write("**Enhanced Export with Full Analysis**")
            st.caption("Includes threat details, churn counts, open ports, and stability metrics")
            
            if st.button("📊 Generate Full Analysis", key="gen_full_export"):
                with st.spinner("Generating comprehensive analysis..."):
                    full_export = export_full_analysis()
                    
                    st.dataframe(full_export, width='stretch', hide_index=True)
                    
                    csv_full = full_export.to_csv(index=False)
                    st.download_button(
                        label="📥 Export Full Analysis (CSV)",
                        data=csv_full,
                        file_name=f"network_analysis_full_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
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