"""SOC Triage Tool. Start with python -m streamlit run app_fixed.py.

Set APP_PASSWORD and VT_API_KEY in Streamlit secrets or the environment.
Keep the existing link_scanner.py beside this file for the CSV import tab.
"""

import hashlib
import ipaddress
import json
import os
import re
import socket
import tempfile
import time
from datetime import datetime, timedelta, timezone

import pandas as pd
import requests
import streamlit as st
from evtx import PyEvtxParser

try:
    import pycountry
except ImportError:
    pycountry = None  # Show the two-letter country code if pycountry is unavailable.

PHT = timezone(timedelta(hours=8))

# ==============================================================================
# 1. PAGE CONFIGURATION & ACCESS CONTROL
# ==============================================================================
st.set_page_config(page_title="SOC Triage Tool", layout="wide")

def setting(name):
    """Prefer Streamlit secrets. Codespaces can also expose environment variables."""
    try:
        value = st.secrets.get(name)
    except FileNotFoundError:
        value = None
    return value or os.getenv(name, "")


APP_PASSWORD = setting("APP_PASSWORD")
if not APP_PASSWORD:
    st.error("Set APP_PASSWORD in Streamlit secrets or your environment before signing in.")
    st.stop()

if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False

if not st.session_state["authenticated"]:
    for _vt_name in ("_vt_override", "_vt_entry", "_vt_batch", "_vt_notice"):
        st.session_state.pop(_vt_name, None)
    st.title("🔒 Access Restricted")
    st.write("Please authenticate to access the SOC Triage Tool.")
    pwd_input = st.text_input("Password", type="password")
    if st.button("Login"):
        if pwd_input == APP_PASSWORD:
            st.session_state["authenticated"] = True
            st.rerun()
        else:
            st.error("Incorrect password.")
    st.stop()

# Show the authenticated page before loading feature dependencies.
st.title("🛡️ SOC Triage & Tool")
try:
    import requests
    import pandas as pd
    from reporting import generate_pdf, now_pht
except ImportError:
    st.error("A required Python package is missing. Check requirements.txt and the Streamlit deployment logs.")
    st.stop()

# ==============================================================================
# 2. CONSTANTS & ATT&CK MAPPINGS
# ==============================================================================
COMMON_EVENT_DESCRIPTIONS = {
    "1102": "Audit Log Was Cleared",
    "4624": "Account Successfully Logged On",
    "4625": "Account Failed to Log On",
    "4634": "Account Logged Off",
    "4648": "Logon Attempted Using Explicit Credentials",
    "4672": "Special Privileges Assigned to New Logon (Admin)",
    "4688": "New Process Created",
    "4689": "Process Terminated",
    "4697": "Service Was Installed on the System",
    "4698": "Scheduled Task Was Created",
    "4103": "Module Logging (PowerShell Pipeline Execution)",
    "4104": "Script Block Logging (PowerShell Code Executed)",
    "1": "Sysmon: Process Creation",
    "3": "Sysmon: Network Connection",
    "11": "Sysmon: FileCreate",
    "22": "Sysmon: DNS Query"
}

MITRE_MAPPING = {
    "1102": "Defense Evasion (T1070: Indicator Removal)",
    "4624": "Initial Access / Persistence (T1078: Valid Accounts)",
    "4688": "Execution (TA0002)",
    "4697": "Privilege Escalation / Persistence (T1543.003: Windows Service)",
    "4698": "Execution / Persistence (T1053: Scheduled Task)",
    "4103": "Execution (T1059.001: PowerShell)",
    "4104": "Execution (T1059.001: PowerShell)",
    "1": "Execution (TA0002)",
    "3": "Command and Control (TA0011)",
    "22": "Command and Control (T1071.004: DNS)"
}

# ==============================================================================
# 3. HELPER FUNCTIONS
# ==============================================================================
def convert_to_pht(utc_time_str):
    if not utc_time_str or utc_time_str == "N/A":
        return "N/A"
    try:
        clean_str = str(utc_time_str).replace("Z", "").replace("T", " ")
        if "." in clean_str:
            main_part, frac = clean_str.split(".", 1)
            clean_str = f"{main_part}.{frac[:6]}"
            dt_obj = datetime.strptime(clean_str, "%Y-%m-%d %H:%M:%S.%f")
        else:
            dt_obj = datetime.strptime(clean_str, "%Y-%m-%d %H:%M:%S")
        pht_obj = dt_obj + timedelta(hours=8)
        return pht_obj.strftime("%Y-%m-%d %H:%M:%S PHT")
    except (ValueError, OverflowError):
        return f"{utc_time_str} (Raw)"

def extract_event_details(event_data):
    if not event_data:
        return "No additional details"
    data_dict = {}
    if isinstance(event_data, dict):
        if "Data" in event_data:
            data_items = event_data["Data"]
            if isinstance(data_items, list):
                for item in data_items:
                    if isinstance(item, dict):
                        key = item.get("@Name") or item.get("#attributes", {}).get("Name", "Data")
                        data_dict[str(key)] = str(item.get("#text", ""))
            elif isinstance(data_items, dict):
                data_dict = data_items
        else:
            data_dict = event_data

    extracted = [f"{k}: {str(v).replace(chr(10), ' ').replace(chr(13), '').strip()}"
                 for k, v in data_dict.items() if v and str(v).strip() != "-"]
    return " | ".join(extracted) if extracted else "No specific metadata extracted"

def identify_input(user_input):
    cleaned = user_input.strip()
    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass
    if re.match(r"^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$", cleaned):
        return "hash"
    elif re.match(r"^(http|https)://[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(/.*)?$", cleaned.lower()):
        return "url"
    elif re.match(r"^([a-zA-Z0-9]+(-[a-zA-Z0-9]+)*\.)+[a-zA-Z]{2,}$", cleaned):
        return "domain"
    return "unknown"

def is_public_ip(ip):
    addr = getattr(ip, "ipv4_mapped", None) or ip
    return (addr.is_global and not addr.is_multicast and not addr.is_reserved
            and not getattr(ip, "scope_id", None))


def unshorten_url(url):
    try:
        res = requests.head(url, allow_redirects=True, timeout=5)
        return res.url
    except requests.RequestException:
        return url

def calculate_file_hashes(file_bytes):
    md5_hash = hashlib.md5(file_bytes).hexdigest()
    sha1_hash = hashlib.sha1(file_bytes).hexdigest()
    sha256_hash = hashlib.sha256(file_bytes).hexdigest()
    return {"MD5": md5_hash, "SHA1": sha1_hash, "SHA256": sha256_hash}

# ==============================================================================
# 4. API INTEGRATION ENGINE
# ==============================================================================
def query_abuseipdb(ip, api_key):
    try:
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {"Accept": "application/json", "Key": api_key}
        params = {"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""}
        res = requests.get(url, headers=headers, params=params, timeout=10)
        res.raise_for_status()
        data = res.json()["data"]
        return {"Score": data.get("abuseConfidenceScore"), "ISP": data.get("isp"), "country": data.get("countryCode"), "usage": data.get("usageType"), "reports": data.get("totalReports")}
    except Exception as e:
        return {"Score": "Error", "ISP": None}

def query_virustotal(target, target_type, api_key):
    try:
        import base64
        if target_type == "ip":
            endpoint = f"ip_addresses/{target}"
        elif target_type == "domain":
            endpoint = f"domains/{target}"
        elif target_type == "url":
            b64_url = base64.urlsafe_b64encode(target.encode()).decode().strip("=")
            endpoint = f"urls/{b64_url}"
        else:
            endpoint = f"files/{target}"

        url = f"https://www.virustotal.com/api/v3/{endpoint}"
        headers = {"x-apikey": api_key}
        res = requests.get(url, headers=headers, timeout=15, allow_redirects=False)
        if res.status_code != 200:
            message = {401: "Invalid API key", 403: "Access denied", 404: "No VirusTotal record",
                       429: "API rate limit or quota reached"}.get(res.status_code, f"HTTP {res.status_code}")
            return {"Malicious": None, "Suspicious": None, "Vendors": message,
                    "Detections": [], "HTTP Status": res.status_code}

        attributes = res.json()["data"]["attributes"]
        stats = attributes.get("last_analysis_stats") or {}
        results = attributes.get("last_analysis_results") or {}
        if not isinstance(stats, dict) or not isinstance(results, dict):
            raise TypeError("Invalid analysis data")

        detections = []
        for vendor, details in sorted(results.items()):
            category = details.get("category", "")
            if category in ["malicious", "suspicious"]:
                detections.append({
                    "Security Vendor": vendor,
                    "Verdict": category.capitalize(),
                    "Detection": details.get("result") or category
                })

        vendors_str = ", ".join(f"{d['Security Vendor']}: {d['Detection']}" for d in detections)
        def count(label):
            value = stats.get(label)
            return value if type(value) is int and value >= 0 else None

        mal, sus = count("malicious"), count("suspicious")
        if not vendors_str:
            if mal is None or sus is None:
                vendors_str = "Detection counts unavailable"
            elif mal or sus:
                vendors_str = "Flagging vendors unavailable"
            else:
                vendors_str = "No vendors flagged this indicator"

        result = {
            "status": "ok" if mal is not None and sus is not None else "no analysis stats",
            "Malicious": mal,
            "Suspicious": sus,
            "harmless": count("harmless"),
            "undetected": count("undetected"),
            "network": {
                "asn": attributes.get("asn"),
                "owner": attributes.get("as_owner"),
                "country": attributes.get("country"),
            },
            "Vendors": vendors_str,
            "Detections": detections    
        }
        if target_type == "ip":
            code = str(attributes.get("country") or "").strip().upper()

            country = (
                pycountry.countries.get(alpha_2=code)
                if code and pycountry else None
            )

            asn = attributes.get("asn")

            result.update({
                "Country": (
                    f"{country.name} ({code})"
                    if country else code or "-"
                ),
                "Organization": attributes.get("as_owner") or "-",
                "ASN": f"AS{asn}" if asn is not None else "-",
                "Network": attributes.get("network") or "-"
            })

        return result
    except (requests.RequestException, KeyError, ValueError, AttributeError, TypeError):
        return {"Malicious": None, "Suspicious": None, "Vendors": "Lookup failed", "Detections": []}


def render_virustotal_results(vt_data):
    if isinstance(vt_data, dict) and vt_data.get("HTTP Status") in (401, 403, 429):
        st.caption("Check the VirusTotal API key above or wait for your quota to reset. Select Analyze Target to retry.")
    with st.container(border=True):
        st.markdown("### VirusTotal Results")
        col1, col2 = st.columns(2)
        col1.metric("Malicious", vt_data["Malicious"])
        col2.metric("Suspicious", vt_data["Suspicious"])

        detections = vt_data.get("Detections", [])
        if detections:
            st.markdown(f'<span style="background-color:#ff4b4b; color:white; padding:4px 8px; border-radius:4px; font-weight:bold;">🚨 Flagged by {len(detections)} vendor(s)</span><br><br>', unsafe_allow_html=True)
            with st.expander("🔎 View Vendor Detection Breakdown", expanded=True):
                det_df = pd.DataFrame(detections)
                st.dataframe(det_df, width="stretch", hide_index=True)
        elif vt_data["Malicious"] == 0 and vt_data["Suspicious"] == 0:
            st.success("No malicious or suspicious hits reported.")
        else:
            st.warning(vt_data["Vendors"])


def scan_urlscan_io(url, api_key):
    try:
        submit_url = "https://urlscan.io/api/v1/scan/"
        headers = {"API-Key": api_key, "Content-Type": "application/json"}
        # Changed to 'unlisted' to avoid public quota restrictions on top domains
        data = {"url": url, "visibility": "unlisted"}

        res = requests.post(submit_url, headers=headers, json=data, timeout=15)

        # Capture the EXACT error message from urlscan instead of a generic 400 error
        if res.status_code != 200:
            try:
                error_msg = res.json().get("message", res.text)
            except (ValueError, AttributeError):
                error_msg = res.text
            return {"uuid": None, "report": None, "error": f"Code {res.status_code}: {error_msg}"}

        result_data = res.json()
        return {"uuid": result_data.get("uuid"), "report": result_data.get("result"), "error": None}
    except (requests.RequestException, ValueError, AttributeError) as e:
        return {"uuid": None, "report": None, "error": str(e)}

def query_alienvault_otx(indicator, target_type, api_key):
    try:
        otx_type_map = {"ip": "IPv4", "domain": "domain", "url": "url", "hash": "file"}
        otx_type = otx_type_map.get(target_type)
        if target_type == "ip" and ipaddress.ip_address(indicator).version == 6:
            otx_type = "IPv6"
        if not otx_type:
            return {"error": "Unsupported OTX type"}

        headers = {"X-OTX-API-KEY": api_key}
        base_url = f"https://otx.alienvault.com/api/v1/indicators/{otx_type}/{indicator}"

        # INCREASED TIMEOUT TO 30 SECONDS
        gen_res = requests.get(f"{base_url}/general", headers=headers, timeout=60)
        gen_res.raise_for_status()
        gen_data = gen_res.json()

        pdns_data = {}
        if otx_type in ["IPv4", "IPv6", "domain"]:
            # INCREASED TIMEOUT TO 30 SECONDS
            pdns_res = requests.get(f"{base_url}/passive_dns", headers=headers, timeout=60)
            if pdns_res.status_code == 200:
                pdns_data = pdns_res.json()

        pulses = gen_data.get("pulse_info", {}).get("pulses", [])
        passive_dns = pdns_data.get("passive_dns", [])

        return {
            "pulse_count": gen_data.get("pulse_info", {}).get("count", 0),
            "pulses": [{"name": p.get("name"), "author": p.get("author_name"), "tags": p.get("tags", [])} for p in pulses],
            "passive_dns": [{"hostname": r.get("hostname"), "address": r.get("address"), "last": r.get("last")} for r in passive_dns[:15]],
            "error": None
        }
    except (requests.RequestException, ValueError, TypeError, AttributeError) as e:
        return {"error": str(e)}

def render_otx_results(otx_data):
    if not otx_data or otx_data.get("error"):
        st.warning(f"AlienVault OTX Warning: {(otx_data or {}).get('error', 'No data returned')}")
        return

    with st.container(border=True):
        st.markdown("### 👽 AlienVault OTX (Threat Context)")
        st.metric("Associated APT Pulses (Campaigns)", otx_data.get("pulse_count", 0))

        if otx_data.get("pulses"):
            st.markdown("**Recent Threat Campaigns:**")
            for p in otx_data["pulses"][:5]:
                tags = ", ".join(p["tags"]) if p["tags"] else "None"
                st.write(f"- **{p['name']}** (by *{p['author']}*) | Tags: `{tags}`")

        if otx_data.get("passive_dns"):
            with st.expander("🌍 View Passive DNS History", expanded=False):
                st.dataframe(pd.DataFrame(otx_data["passive_dns"]), width="stretch", hide_index=True)

# ==============================================================================
# 5. PDF REPORT GENERATOR
# ==============================================================================
# ==============================================================================
# 6. SESSION STATE INITIALIZATION
# ==============================================================================
if 'evtx_df' not in st.session_state:
    st.session_state.evtx_df = None
if 'report_data' not in st.session_state:
    st.session_state.report_data = {"single_iocs": [], "bulk_summary": None}

# ==============================================================================
# 7. USER INTERFACE & NAVIGATION
# ==============================================================================
# Hidden API Configuration pulled directly from Streamlit Secrets
vt_key = setting("VT_API_KEY")


# --- VirusTotal key controls (vt-session-ui-v1) ---
# This form is rendered only after the app's existing sign-in check.
def _vt_set_session_key():
    state = st.session_state
    supplied = state.pop("_vt_entry", "").strip()
    if not state.get("authenticated"):
        return
    if not supplied or len(supplied) > 256 or not supplied.isascii() or not supplied.isprintable() or " " in supplied:
        state["_vt_notice"] = "Enter a key without spaces. Your previous selection is unchanged."
        return
    state["_vt_override"] = supplied
    state["_vt_notice"] = "Session key selected. Your saved key is unchanged. The next lookup will check it."


def _vt_restore_key():
    st.session_state.pop("_vt_override", None)
    st.session_state.pop("_vt_entry", None)
    st.session_state["_vt_notice"] = "Session key cleared."


def _vt_select_key(saved_key):
    state = st.session_state
    if not state.get("authenticated"):
        return ""
    custom = bool(state.get("_vt_override"))
    label = "Session key" if custom else ("Saved key" if saved_key else "No key")
    notice = state.pop("_vt_notice", "")
    with st.expander("🔑 VirusTotal API key · " + label,
                     expanded=bool(state.get("_vt_batch") or notice or not (custom or saved_key))):
        st.caption("Applies to single and bulk VirusTotal lookups in this session. "
                   "The key goes to this app server and VirusTotal. Sign out to clear it. Use only an approved key.")
        with st.form("_vt_change_key", clear_on_submit=True):
            st.text_input("Replacement VirusTotal API key", key="_vt_entry", type="password",
                          autocomplete="off", placeholder="Paste your key here")
            st.form_submit_button("Use for this session", on_click=_vt_set_session_key)
        if custom:
            st.button("Restore saved key" if saved_key else "Clear session key",
                      key="_vt_restore", on_click=_vt_restore_key)
        if notice:
            st.info(notice)
    return state.get("_vt_override") or saved_key


vt_key = _vt_select_key(vt_key)
# --- End of VirusTotal key controls ---


# Keep the original list and completed results across a manual retry. No keys go into the batch.
def _vt_pause_or_finish(iocs, cache, stop_reason, resumed):
    state = st.session_state
    state.pop("generated_pdf", None)
    if stop_reason:
        done = {item: row for item, row in cache.items()
                if row.get("HTTP Status") not in (401, 403, 429)}
        limited = any(row.get("HTTP Status") == 429 for row in cache.values())
        state["_vt_batch"] = {"items": list(iocs), "completed": done,
                              "reason": str(stop_reason), "limited": limited}
    else:
        state.pop("_vt_batch", None)
    if stop_reason or resumed:
        st.rerun()


def _vt_discard_queue():
    st.session_state.pop("_vt_batch", None)


def _vt_resume_prompt():
    checkpoint = st.session_state.get("_vt_batch")
    if not checkpoint:
        return False
    guidance = ("Wait for your quota to reset or choose an authorized key above."
                if checkpoint.get("limited") else
                "Check your access and update the VirusTotal API key above.")
    st.warning("Batch paused. " + checkpoint["reason"].rstrip(".") + ". " + guidance)
    st.caption("Resume uses the original batch, including the interrupted indicator. "
               "Completed lookups are kept. To use edited input, discard the queue first. "
               "Closing or reloading the page can end this session.")
    primary, secondary = st.columns(2)
    resume = primary.button("Resume pending lookups", key="_vt_resume", type="primary")
    secondary.button("Discard pending queue", key="_vt_discard", on_click=_vt_discard_queue)
    return resume

abuse_key = setting("ABUSE_API_KEY")
urlscan_key = setting("URLSCAN_API_KEY")
otx_key = setting("OTX_API_KEY")

with st.sidebar:
    st.markdown("### SOC Tool")
    st.caption("Test Version")
    st.divider()

    # Push the logout button to the bottom using empty space
    for _ in range(15):
        st.write("")

    if st.button("🚪 Log Out", width="stretch"):
        st.session_state.clear()
        st.rerun()

tab1, tab2, tab3, tab4 = st.tabs([
    "🌐 Single IOC Intel", 
    "📂 EVTX Forensics", 
    "🗂️ Bulk IOC Analysis", 
    "📄 Incident Report"
])

# --- TAB 1: SINGLE IOC INTEL & FILE HASH GENERATOR ---
with tab1:
    st.subheader("Single Indicator Triage & File Hashing")

    # File Hash Generator Section
    with st.expander("📁 File Hash Generator (Upload file to extract MD5, SHA1, SHA256)"):
        hash_file = st.file_uploader("Select File to Hash", type=None, key="hash_uploader")
        if hash_file is not None:
            file_bytes = hash_file.getvalue()
            hashes = calculate_file_hashes(file_bytes)
            st.toast(f"Calculated hashes for {hash_file.name}", icon="✅")

            col_h1, col_h2, col_h3 = st.columns(3)
            col_h1.text_input("MD5 Hash", value=hashes["MD5"], key="h_md5")
            col_h2.text_input("SHA1 Hash", value=hashes["SHA1"], key="h_sha1")
            col_h3.text_input("SHA256 Hash", value=hashes["SHA256"], key="h_sha256")

            if st.button("Use SHA256 for Analysis Below"):
                st.session_state["prefilled_target"] = hashes["SHA256"]
                st.rerun()

    # Target Triage Input
    default_target = st.session_state.pop("prefilled_target", "")
    target = st.text_input("Enter IP Address, Domain, URL, or File Hash", value=default_target)

    if st.button("Analyze Target"):
        if not target.strip():
            st.warning("Please supply a valid target.")
        elif not vt_key:
            st.error("Configure VT_API_KEY in Streamlit secrets or your environment.")
        else:
            target = target.strip()
            t_type = identify_input(target)
            vt_data = None 
            ab_data, otx_data, network = {}, {}, {}
            final_url = target
            

            if t_type == "ip" and not is_public_ip(ipaddress.ip_address(target)):
                st.info("Non-public address. External IP lookups skipped.")
                t_type = "unknown"
            elif t_type == "ip":
                st.subheader(f"Triaging IP: {target}")

                col_net, col_abuse = st.columns(2)

                with col_net:
                    with st.container(border=True):
                        st.markdown("### 🌐 DNS / Network Info")
                        try:
                            hostname, _, _ = socket.gethostbyaddr(target)
                            network["ptr"] = hostname
                            st.write(f"**Reverse DNS (PTR):** `{hostname}`")
                        except (OSError, UnicodeError):
                            st.write("**Reverse DNS (PTR):** `No record found`")

                with col_abuse:
                    if abuse_key:
                        with st.container(border=True):
                            st.markdown("### 🚨 AbuseIPDB")
                            ab_data = query_abuseipdb(target, abuse_key)
                            st.write(f"**ISP:** `{ab_data['ISP']}`")
                            score = ab_data.get("Score")
                            if isinstance(score, (int, float)) and 0 <= score <= 100:
                                st.progress(score / 100, text=f"Confidence Score: {score}%")
                            else:
                                st.warning("AbuseIPDB score unavailable.")

                vt_data = query_virustotal(target, "ip", vt_key)
                render_virustotal_results(vt_data)

            elif t_type == "domain":
                st.subheader(f"Triaging Domain: {target}")
                st.markdown("### 🌐 DNS / Network Info")
                try:
                    resolved_ip = socket.gethostbyname(target)
                    st.write(f"**Resolved IP (A Record):** {resolved_ip}")
                except (OSError, UnicodeError):
                    st.write("**Resolved IP:** Could not resolve domain")

                vt_data = query_virustotal(target, "domain", vt_key)
                render_virustotal_results(vt_data)

            elif t_type == "url":
                st.subheader("Triaging URL")
                with st.status("Analyzing Target Data...", expanded=True) as status:
                    st.write("🔗 Unshortening URL...")
                    final_url = unshorten_url(target)
                    st.write(f"**Original:** {target}")
                    st.write(f"**Destination:** {final_url}")

                    if urlscan_key:
                        st.write("📸 Submitting to urlscan.io...")
                        scan_res = scan_urlscan_io(final_url, urlscan_key)
                        if scan_res.get("error"):
                            st.error(f"Urlscan Error: {scan_res['error']}")
                        else:
                            st.success("Scan submitted successfully.")
                            st.markdown(f"[🔗 View Analysis Report]({scan_res['report']})")
                            time.sleep(10)
                            st.image(f"https://urlscan.io/screenshots/{scan_res['uuid']}.png",
                                     caption="Visual Sandbox Output", width="stretch")

                    st.write("🛡️ Cross-referencing VirusTotal...")
                    vt_data = query_virustotal(final_url, "url", vt_key)
                    status.update(label="Analysis Complete", state="complete", expanded=False)

                render_virustotal_results(vt_data)

            elif t_type == "hash":
                st.subheader(f"Triaging Hash: {target}")
                vt_data = query_virustotal(target, "hash", vt_key)
                render_virustotal_results(vt_data)
            else:
                st.error("Invalid indicator format.")

            otx_data = None
            # --- ALIENVAULT OTX INTEGRATION ---
            if otx_key and t_type != "unknown":
                st.write("---")
                # Use the unshortened URL if it's a URL, otherwise use the standard target
                otx_target = final_url if (t_type == "url" and 'final_url' in locals()) else target
                with st.spinner("Retrieving AlienVault OTX Context..."):
                    otx_data = query_alienvault_otx(otx_target, t_type, otx_key)
                    render_otx_results(otx_data)
            if vt_data:
                network.update(vt_data.get("network", {}))
                st.session_state.report_data["single_iocs"].append({
                    "Indicator": target, "Type": t_type.upper(),
                    "Timestamp": now_pht(), "vt": vt_data,
                    "abuse": ab_data, "otx": otx_data, "network": network,
                })

# --- TAB 2: EVTX FORENSICS ---
with tab2:
    col1, col2 = st.columns([1, 2])
    with col1:
        uploaded_file = st.file_uploader("Upload Windows Event Log (.evtx)", type=["evtx"])
    with col2:
        selected_eids = st.multiselect(
            "Filter by Event IDs (Leave blank to process all)",
            options=list(COMMON_EVENT_DESCRIPTIONS.keys()),
            format_func=lambda x: f"{x} - {COMMON_EVENT_DESCRIPTIONS[x]}"
        )

    if uploaded_file is not None and st.button("Parse EVTX"):
        with st.spinner("Parsing binary event records..."):
            tmp_file_path = None
            st.session_state.evtx_df = None
            try:
                from evtx import PyEvtxParser
                with tempfile.NamedTemporaryFile(delete=False, suffix=".evtx") as tmp_file:
                    tmp_file_path = tmp_file.name
                    tmp_file.write(uploaded_file.getbuffer())

                parser = PyEvtxParser(tmp_file_path)
                events = []
                for record in parser.records_json():
                    data = json.loads(record['data'])
                    sys_data = data.get('Event', {}).get('System', {})
                    ev_id = sys_data.get('EventID', 'N/A')
                    if isinstance(ev_id, dict):
                        ev_id = ev_id.get('#text', ev_id)
                    ev_id_str = str(ev_id).strip()

                    if selected_eids and ev_id_str not in selected_eids:
                        continue

                    raw_ts = sys_data.get('TimeCreated', {})
                    raw_ts = raw_ts.get('#attributes', {}).get('SystemTime', 'N/A') if isinstance(raw_ts, dict) else "N/A"
                    prov_data = sys_data.get('Provider', {})
                    provider = prov_data.get('#attributes', {}).get('Name', 'N/A') if isinstance(prov_data, dict) else "N/A"

                    events.append({
                        "Timestamp (PHT)": convert_to_pht(raw_ts),
                        "Event ID": ev_id_str,
                        "Provider": str(provider),
                        "Description": COMMON_EVENT_DESCRIPTIONS.get(ev_id_str, "Standard System/Application Event"),
                        "MITRE ATT&CK": MITRE_MAPPING.get(ev_id_str, "None"),
                        "Forensic Details": extract_event_details(data.get('Event', {}).get('EventData', {}))
                    })

                events.sort(key=lambda x: x['Timestamp (PHT)'])
                st.session_state.evtx_df = pd.DataFrame(events, columns=[
                    "Timestamp (PHT)", "Event ID", "Provider", "Description",
                    "MITRE ATT&CK", "Forensic Details",
                ])
                st.success(f"Parsed {len(st.session_state.evtx_df)} records.")
            except Exception as e:  # The external EVTX parser can raise extension-specific errors.
                st.error(f"Error parsing EVTX: {e}")
            finally:
                if tmp_file_path:
                    try:
                        os.remove(tmp_file_path)
                    except OSError:
                        st.warning("The temporary EVTX file could not be removed.")

    if st.session_state.evtx_df is not None:
        search_kw = st.text_input("🔍 Keyword Search (Process name, user, IP, PID...)")
        display_df = st.session_state.evtx_df

        if search_kw and not display_df.empty:
            mask = display_df.astype(str).apply(
                lambda col: col.str.contains(search_kw, case=False, regex=False, na=False)
            ).any(axis=1)
            display_df = display_df.loc[mask]

        st.dataframe(
            display_df,
            width="stretch",
            hide_index=True,
            column_config={
                "Timestamp (PHT)": st.column_config.TextColumn("Timestamp (PHT)", width="medium"),
                "Event ID": st.column_config.TextColumn("Event ID", width="small"),
                "Provider": st.column_config.TextColumn("Provider", width="medium"),
                "Description": st.column_config.TextColumn("Description", width="medium"),
                "MITRE ATT&CK": st.column_config.TextColumn("MITRE ATT&CK", width="medium"),
                "Forensic Details": st.column_config.TextColumn("Forensic Details", width="large"),
            }
        )
        csv_data = display_df.to_csv(index=False).encode('utf-8')
        st.download_button("⬇️ Download Filtered View (.csv)", data=csv_data,
                           file_name="evtx_forensic_timeline.csv", mime="text/csv")

# --- TAB 3: BULK IOC ANALYSIS ---
with tab3:
    st.subheader("📁 Bulk IOC Analysis")

    # Toggle switch to choose between pasting text or uploading a CSV
    input_method = st.radio("Select Input Method:", ["Paste IOCs Manually", "Upload CSV File"], horizontal=True)

    if input_method == "Paste IOCs Manually":
        st.info("VirusTotal lookups are spaced 15.5 seconds apart. Only submit indicators "
                "approved for sharing. Remove internal names, credentials and URL tokens.")
        bulk_input = st.text_area("Paste indicators (one per line: IPs, Domains, URLs, Hashes)")

        _vt_continue = _vt_resume_prompt()
        if _vt_continue:
            bulk_input = "\n".join(st.session_state["_vt_batch"]["items"])
        if st.button("Run Bulk Analysis", disabled="_vt_batch" in st.session_state) or _vt_continue:
            if not vt_key:
                st.error("VirusTotal API Key is required.")

            elif not bulk_input.strip():
                st.warning("Provide at least one indicator.")

            else:
                iocs = [line.strip() for line in bulk_input.split('\n') if line.strip()]
                results = []
                cache = dict(st.session_state["_vt_batch"]["completed"]) if _vt_continue else {}
                stop_reason = None
                prog = st.progress(0)
                status = st.empty()

                for index, ioc in enumerate(iocs, 1):
                    position = f"Processing {index}/{len(iocs)}"
                    status.text(position)
                    ioc_type = identify_input(ioc)
                    ip_type = "-"
                    ip = ipaddress.ip_address(ioc) if ioc_type == "ip" else None
                    if ip is not None:
                        scope = "Public" if is_public_ip(ip) else "Non-public"
                        ip_type = f"{scope} IPv{ip.version}"

                    if ip is not None and not is_public_ip(ip):
                        vt_data = {"Vendors": "Skipped non-public address"}
                    elif ioc_type == "unknown":
                        vt_data = {"Vendors": "Skipped invalid or unsupported indicator"}
                    elif ioc in cache:
                        vt_data = cache[ioc]
                    elif stop_reason:
                        vt_data = {"Vendors": f"Skipped · {stop_reason}"}
                    else:
                        # Only throttle real requests and keep the interval across reruns.
                        last = st.session_state.get("_last_bulk_vt")
                        if last is not None:
                            wait = 15.5 - (time.monotonic() - last)
                            if wait > 0:
                                status.text(f"{position} · Waiting {wait:.0f}s for the next request")
                                time.sleep(wait)
                        st.session_state["_last_bulk_vt"] = time.monotonic()
                        vt_data = query_virustotal(ioc, ioc_type, vt_key)
                        cache[ioc] = vt_data
                        if vt_data.get("HTTP Status") in (401, 403, 429):
                            stop_reason = vt_data["Vendors"]

                    results.append({
                        "Indicator": ioc,
                        "Type": ioc_type.upper(),
                        "IP Type": ip_type,
                        "Country": vt_data.get("Country", "-"),
                        "Organization": vt_data.get("Organization", "-"),
                        "ASN": vt_data.get("ASN", "-"),
                        "Network": vt_data.get("Network", "-"),
                        "Malicious": vt_data.get("Malicious"),
                        "Suspicious": vt_data.get("Suspicious"),
                        "Details": vt_data.get("Vendors", "-")
                    })
                    prog.progress(index / len(iocs))

                status.empty()
                if stop_reason:
                    st.warning(stop_reason)
                bulk_df = pd.DataFrame(results)
                # Ensure detection columns contain numeric values
                for col in ["Malicious", "Suspicious"]:
                    bulk_df[col] = pd.to_numeric(
                        bulk_df[col], errors="coerce"
                    ).astype("Int64")

                evaluated = bulk_df[["Malicious", "Suspicious"]].notna().all(axis=1)
                summary = {
                    "total_input": len(iocs),
                    "total_scanned": int(evaluated.sum()),
                    "malicious_found": int((bulk_df["Malicious"] > 0).sum()),
                }
                st.session_state.report_data["bulk_summary"] = summary
                st.session_state.bulk_results = bulk_df
                _vt_pause_or_finish(iocs, cache, stop_reason, _vt_continue)

        if "bulk_results" in st.session_state:
            bulk_df = st.session_state.bulk_results
            summary = st.session_state.report_data["bulk_summary"]
            st.caption(
                f"Last batch · {summary['total_scanned']} of {summary['total_input']} rows "
                f"with detection counts · {summary['malicious_found']} with malicious hits. "
                "Blank counts mean unavailable or skipped."
            )
            st.dataframe(
                bulk_df,
                width="stretch",
                hide_index=True,
                column_config={
                    "Indicator": st.column_config.TextColumn(
                        "Target IOC", width="medium"
                    ),
                    "Type": st.column_config.TextColumn(
                        "Type", width="small"
                    ),
                    "IP Type": st.column_config.TextColumn(
                        "IP Type", width="medium"
                    ),
                    "Country": st.column_config.TextColumn(
                        "🌍 Country", width="medium"
                    ),
                    "Organization": st.column_config.TextColumn(
                        "🏢 Network owner",
                        help="Network operator associated with the IP address",
                        width="medium"
                    ),
                    "ASN": st.column_config.TextColumn(
                        "ASN",
                        help="Autonomous System Number",
                        width="small"
                    ),
                    "Network": st.column_config.TextColumn(
                        "Network Range", width="medium"
                    ),
                    "Malicious": st.column_config.NumberColumn(
                        "Malicious Hits",
                        help="Number of security vendors flagging this IOC",
                        format="%d 🚨"
                    ),
                    "Suspicious": st.column_config.NumberColumn(
                        "Suspicious",
                        format="%d ⚠️"
                    ),
                    "Details": st.column_config.TextColumn(
                        "Vendors / status", width="large"
                    )
                }
            )
            st.download_button("⬇️ Download Bulk Report (.csv)", data=bulk_df.to_csv(index=False).encode('utf-8'),
                               file_name="bulk_ioc_results.csv", mime="text/csv")

    elif input_method == "Upload CSV File":
        st.write("Upload a CSV file to extract URLs or IP addresses.")
        uploaded_csv = st.file_uploader("Upload CSV File", type=["csv"], key="bulk_csv")

        if uploaded_csv is not None:
            try:
                from link_scanner import process_bulk_csv
            except ImportError:
                st.error("CSV import requires your project's link_scanner.py and its dependencies.")
            else:
                try:
                    uploaded_csv.seek(0)
                    extracted_links = process_bulk_csv(uploaded_csv)
                except (ValueError, KeyError, IndexError, pd.errors.ParserError, pd.errors.EmptyDataError):
                    st.error("Unable to read the CSV. Check its column names and encoding.")

# --- TAB 4: INCIDENT REPORT GENERATION ---
with tab4:
    st.subheader("Executive Incident Report Generation")
    st.write("Synthesize data from all investigation modules into a unified PDF brief.")
    
    analyst = st.text_input("Analyst name", key="report_analyst")
    case = st.text_input("Case / ticket reference", key="report_case")
    context = st.text_area("Investigation context (optional)", key="report_context")
    if st.button("Generate Formal PDF Report"):
        try:
            st.session_state["generated_pdf"] = generate_pdf(
                st.session_state.report_data, st.session_state.evtx_df,
                {"analyst": analyst, "case": case, "context": context})
            st.success("Report generated. Review the findings before sharing.")
        except Exception as e:
            st.session_state.pop("generated_pdf", None)
            st.error(f"Failed to generate report: {e}")
    if st.session_state.get("generated_pdf"):
        st.download_button("Download incident report (.pdf)",
                           data=st.session_state["generated_pdf"],
                           file_name="SOC_Investigation_Report.pdf", mime="application/pdf")
