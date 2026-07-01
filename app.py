"""IOC Enrichment - Streamlit app.

Accepts an IP, domain, or file hash, queries AbuseIPDB, AlienVault OTX, and
VirusTotal in parallel, aggregates a threat score/verdict, and generates an
AI summary for a SOC analyst.
"""

import os

import streamlit as st
from dotenv import load_dotenv

from ioc_utils import detect_ioc_type, gather_reports, score_report
from llm_summary import summarize

load_dotenv()

REQUIRED_KEYS = ["ABUSEIPDB_API_KEY", "OTX_API_KEY", "VIRUSTOTAL_API_KEY"]

st.set_page_config(page_title="IOC Enrichment", page_icon="🔍")
st.title("IOC Enrichment")

missing = [k for k in REQUIRED_KEYS if not os.getenv(k)]
if len(missing) == len(REQUIRED_KEYS):
    st.error(
        "No threat intel API keys found. Copy `.env.example` to `.env` and "
        "fill in at least one of: " + ", ".join(REQUIRED_KEYS)
    )
    st.stop()
elif missing:
    st.warning(f"Missing keys (those sources will be skipped): {', '.join(missing)}")

ioc = st.text_input("IP address, domain, or file hash")
clicked = st.button("Enrich")

if clicked and not ioc.strip():
    st.warning("Enter an IOC first.")
elif clicked:
    ioc_type = detect_ioc_type(ioc.strip())
    if ioc_type == "unknown":
        st.error("Could not detect IOC type. Enter a valid IP, domain, or MD5/SHA1/SHA256 hash.")
        st.stop()

    st.caption(f"Detected type: **{ioc_type}**")

    with st.spinner("Querying threat intel sources..."):
        reports = gather_reports(ioc.strip(), ioc_type)
        score, verdict = score_report(reports)

    verdict_color = {"Clean": "green", "Suspicious": "orange", "Malicious": "red", "Unknown": "gray"}
    st.markdown(f"### Verdict: :{verdict_color[verdict]}[{verdict}]")
    st.metric("Threat Score", f"{score}/100")

    st.subheader("Per-source breakdown")
    rows = []
    for source, result in reports.items():
        if "error" in result:
            status = "Error"
        elif "skipped" in result:
            status = "Skipped"
        else:
            status = "OK"
        details = ", ".join(f"{k}={v}" for k, v in result.items())
        rows.append({"Source": source, "Status": status, "Details": details})
    st.table(rows)

    with st.spinner("Generating AI summary..."):
        aggregated = {"ioc": ioc.strip(), "type": ioc_type, "score": score, "verdict": verdict, "sources": reports}
        summary = summarize(aggregated)

    st.subheader("AI Summary")
    st.write(summary)
