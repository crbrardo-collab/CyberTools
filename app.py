import streamlit as st
import json
import os
import re
import requests
import pandas as pd
from link_scanner import process_bulk_csv
import tempfile
import time
import socket
import hashlib
from datetime import datetime, timedelta
from evtx import PyEvtxParser
from fpdf import FPDF

# ==============================================================================
# 1. PAGE CONFIGURATION & ACCESS CONTROL
# ==============================================================================
st.set_page_config(page_title="SOC Triage Tool", layout="wide")

APP_PASSWORD = st.secrets["APP_PASSWORD"]

if "authenticated" not in st.session_state:
    st.session_state["authenticated"] = False

if not st.session_state["authenticated"]:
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
    except Exception:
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
                        key = item.get("@Name") or item.get(
                            "#attributes", {}
                        ).get("Name", "Data")

                        data_dict[str(key)] = str(
                            item.get("#text", "")
                        )

            elif isinstance(data_items, dict):
                data_dict = data_items

        else:
            data_dict = event_data

    extracted = [
        f"{k}: {str(v).replace(chr(10), ' ').replace(chr(13), '').strip()}"
        for k, v in data_dict.items()
        if v and str(v).strip() != "-"
    ]

    return " | ".join(extracted) if extracted else "No specific metadata extracted"
