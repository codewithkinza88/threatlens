"""
ThreatLens — IOC Safety Analyzer
Premium cybersecurity SaaS dashboard
Run with: streamlit run app.py
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from typing import Any

import streamlit as st
from google import genai
from google.genai import types

from sources import SOURCES, configure_credentials, is_valid_ioc


st.set_page_config(
    page_title="ThreatLens — IOC Safety Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _secret(name: str) -> str:
    """Retrieve API key from session state or secrets"""
    if name in st.session_state:
        value = st.session_state[name]
        return str(value).strip() if value is not None else ""
    try:
        value = st.secrets.get(name, "")
        return str(value).strip() if value is not None else ""
    except Exception:
        return ""


def _initialize_session_state():
    """Initialize session state for API keys and analysis history"""
    if "api_keys" not in st.session_state:
        st.session_state.api_keys = {
            "GEMINI_API_KEY": _secret("GEMINI_API_KEY"),
            "VIRUSTOTAL_API_KEY": _secret("VIRUSTOTAL_API_KEY"),
        }
    if "analysis_history" not in st.session_state:
        st.session_state.analysis_history = []


def _render_premium_sidebar():
    """Render premium configuration sidebar"""
    with st.sidebar:
        # Header
        st.markdown("""
        <div style='text-align: center; margin-bottom: 2rem; padding: 1.5rem 0; border-bottom: 1px solid rgba(255,255,255,0.1);'>
            <h2 style='margin: 0; font-size: 1.3rem; font-weight: 700; letter-spacing: -0.5px;'>ThreatLens</h2>
            <p style='margin: 0.5rem 0 0 0; font-size: 0.85rem; opacity: 0.7; letter-spacing: 0.5px;'>CONFIGURATION</p>
        </div>
        """, unsafe_allow_html=True)
        
        # API Keys Section
        st.markdown("### API Integrations")
        
        col1, col2 = st.columns([3, 1])
        with col1:
            st.markdown("**Google Gemini**")
        with col2:
            status = "🟢" if st.session_state.api_keys.get("GEMINI_API_KEY") else "🔴"
            st.markdown(f"<small>{status} {('Configured' if st.session_state.api_keys.get('GEMINI_API_KEY') else 'Pending')}</small>", unsafe_allow_html=True)
        
        if "gemini_input_value" not in st.session_state:
            st.session_state.gemini_input_value = st.session_state.api_keys.get("GEMINI_API_KEY", "")
        
        gemini_key = st.text_input(
            "Gemini API Key",
            value=st.session_state.gemini_input_value,
            type="password",
            help="Get from https://aistudio.google.com/apikey"
        )
        if gemini_key != st.session_state.api_keys.get("GEMINI_API_KEY", ""):
            st.session_state.api_keys["GEMINI_API_KEY"] = gemini_key
            st.session_state.GEMINI_API_KEY = gemini_key
            st.session_state.gemini_input_value = gemini_key
        
        st.divider()
        
        col1, col2 = st.columns([3, 1])
        with col1:
            st.markdown("**VirusTotal**")
        with col2:
            status = "🟢" if st.session_state.api_keys.get("VIRUSTOTAL_API_KEY") else "🔴"
            st.markdown(f"<small>{status} {('Configured' if st.session_state.api_keys.get('VIRUSTOTAL_API_KEY') else 'Pending')}</small>", unsafe_allow_html=True)
        
        if "vt_input_value" not in st.session_state:
            st.session_state.vt_input_value = st.session_state.api_keys.get("VIRUSTOTAL_API_KEY", "")
        
        vt_key = st.text_input(
            "VirusTotal API Key",
            value=st.session_state.vt_input_value,
            type="password",
            help="Get from https://www.virustotal.com/gui/settings/api"
        )
        if vt_key != st.session_state.api_keys.get("VIRUSTOTAL_API_KEY", ""):
            st.session_state.api_keys["VIRUSTOTAL_API_KEY"] = vt_key
            st.session_state.VIRUSTOTAL_API_KEY = vt_key
            st.session_state.vt_input_value = vt_key
        
        st.divider()
        
        # Analysis History
        if st.session_state.analysis_history:
            st.markdown("### Recent Analyses")
            for item in st.session_state.analysis_history[-5:]:
                ioc_display = item['ioc'][:25] + "..." if len(item['ioc']) > 25 else item['ioc']
                st.caption(f"`{item['ioc_type']}` → **{item['verdict']}** | {ioc_display}")


def _save_analysis(ioc: str, ioc_type: str, verdict: str, score: int):
    """Save analysis to history"""
    st.session_state.analysis_history.append({
        "ioc": ioc,
        "ioc_type": ioc_type,
        "verdict": verdict,
        "score": score,
        "timestamp": datetime.now().isoformat(),
    })


def _credential_fingerprint() -> str:
    # A hash lets the cache distinguish credential changes without caching the secret.
    key = _secret("VIRUSTOTAL_API_KEY")
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _safe_raw_for_ai(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "source": result.get("source"),
        "verdict": result.get("verdict"),
        "risk_score": result.get("risk_score"),
        "raw_data": result.get("raw_data", {}),
        "error": result.get("error"),
    }


@st.cache_data(ttl=900, max_entries=256, show_spinner=False)
def _run_source_cached(
    source_name: str,
    ioc: str,
    ioc_type: str,
    credential_fingerprint: str,
) -> dict[str, Any]:
    """Cache each registered source independently for 15 minutes."""
    source_function = SOURCES[source_name]
    return source_function(ioc, ioc_type)


def _fallback_result(source_name: str, exc: Exception) -> dict[str, Any]:
    return {
        "source": source_name,
        "verdict": "Unknown",
        "risk_score": 0,
        "raw_data": {},
        "error": str(exc),
    }


def aggregate_results(results: list[dict[str, Any]]) -> tuple[int, str]:
    available = [r for r in results if not r.get("error")]
    if not available:
        return 0, "Unknown"

    # Conservative, explainable aggregation: average available source scores.
    score = round(sum(float(r.get("risk_score", 0)) for r in available) / len(available))
    verdicts = [str(r.get("verdict", "Unknown")) for r in available]

    if len(available) >= 2 and all(v == "Malicious" for v in verdicts):
        verdict = "Malicious"
    elif score >= 80 and any(v == "Malicious" for v in verdicts):
        verdict = "Malicious"
    elif score >= 45 or "Suspicious" in verdicts or "Malicious" in verdicts:
        verdict = "Suspicious"
    elif all(v == "Safe" for v in verdicts):
        verdict = "Safe"
    else:
        verdict = "Unknown"

    return score, verdict


def build_gemini_prompt(
    ioc: str,
    ioc_type: str,
    knowledge_level: str,
    results: list[dict[str, Any]],
    overall_score: int,
    overall_verdict: str,
) -> str:
    level_instructions = {
        "Beginner": (
            "Use simple language. Explain what the verdict means, whether the user "
            "should be concerned, and one simple recommended action. Avoid unnecessary jargon."
        ),
        "Intermediate": (
            "Explain threat indicators, source agreement/disagreement, registration context, "
            "and practical security recommendations using moderate technical terminology."
        ),
        "Expert": (
            "Give an analyst-style assessment covering source confidence, detection ratios "
            "when available, WHOIS/registration context, source inconsistencies, and evidence limitations."
        ),
    }

    evidence = json.dumps(
        [_safe_raw_for_ai(result) for result in results],
        indent=2,
        ensure_ascii=False,
        default=str,
    )

    return f"""
You are the explanation layer for ThreatLens, a small IOC safety analyzer.

Knowledge level: {knowledge_level}
Instruction for this level: {level_instructions[knowledge_level]}

IOC: {ioc}
IOC type: {ioc_type}
Overall risk score: {overall_score}/100
Overall verdict: {overall_verdict}

Source evidence:
{evidence}

Rules:
- Do not perform or claim additional threat-intelligence lookups.
- Do not invent threat intelligence, detections, registrations, reputation, or facts.
- Use only the supplied source evidence.
- Clearly distinguish "Observed evidence" from "Interpretation".
- A missing or failed source is uncertainty, not proof of safety or maliciousness.
- WHOIS is contextual evidence and cannot by itself prove an IOC is malicious.
- Keep the response concise and useful.
- Recommended structure:
  1. Summary
  2. Why this matters
  3. Recommended action
  4. Confidence / limitations
""".strip()


def generate_gemini_insight(
    prompt: str,
    api_key: str,
) -> str:
    if not api_key:
        raise RuntimeError(
            "Gemini API key is missing. Add GEMINI_API_KEY to .streamlit/secrets.toml."
        )

    client = genai.Client(api_key=api_key)
    response = client.models.generate_content(
        model="gemini-3.7-flash",
        contents=prompt,
        config=types.GenerateContentConfig(
            temperature=0.2,
            max_output_tokens=900,
        ),
    )
    text = (response.text or "").strip()
    if not text:
        raise RuntimeError("Gemini returned an empty response.")
    return text


def verdict_icon(verdict: str) -> str:
    return {
        "Safe": "✓",
        "Suspicious": "⚠",
        "Malicious": "✕",
        "Unknown": "?",
    }.get(verdict, "?")


def verdict_css_class(verdict: str) -> str:
    return {
        "Safe": "safe",
        "Suspicious": "suspicious",
        "Malicious": "malicious",
        "Unknown": "unknown",
    }.get(verdict, "unknown")


def get_verdict_color(verdict: str) -> str:
    """Get color for verdict"""
    return {
        "Safe": "#10b981",
        "Suspicious": "#f59e0b",
        "Malicious": "#ef4444",
        "Unknown": "#6b7280",
    }.get(verdict, "#6b7280")


def get_verdict_class(verdict: str) -> str:
    """Get CSS class for verdict"""
    return {
        "Safe": "safe",
        "Suspicious": "suspicious",
        "Malicious": "malicious",
        "Unknown": "unknown",
    }.get(verdict, "unknown")



# ============================================================================
# PREMIUM STYLING - Dark Cybersecurity SaaS Aesthetic
# ============================================================================

st.markdown("""
<style>
:root {
    --bg-primary: #0f172a;
    --bg-secondary: #1e293b;
    --bg-tertiary: #334155;
    --text-primary: #f8fafc;
    --text-secondary: #cbd5e1;
    --text-tertiary: #94a3b8;
    --accent-blue: #3b82f6;
    --accent-safe: #10b981;
    --accent-suspicious: #f59e0b;
    --accent-malicious: #ef4444;
    --accent-unknown: #6b7280;
    --border-color: rgba(71, 85, 105, 0.3);
}

* {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', sans-serif;
}

html, body, [data-testid="stAppViewContainer"] {
    background-color: var(--bg-primary);
    color: var(--text-primary);
}

[data-testid="stAppViewContainer"] {
    padding: 0;
}

[data-testid="stSidebar"] {
    background-color: var(--bg-secondary);
    border-right: 1px solid var(--border-color);
}

.block-container {
    max-width: 1400px;
    padding: 2rem 3rem;
}

h1, h2, h3, h4, h5, h6 {
    color: var(--text-primary);
    font-weight: 600;
    letter-spacing: -0.01em;
}

p, span, .stCaption {
    color: var(--text-secondary);
}

/* Premium Hero Section */
.hero-section {
    background: linear-gradient(135deg, #1e3a8a 0%, #172554 50%, #0f172a 100%);
    border: 1px solid rgba(59, 130, 246, 0.2);
    border-radius: 20px;
    padding: 4rem 3rem;
    margin-bottom: 3rem;
    position: relative;
    overflow: hidden;
}

.hero-section::before {
    content: '';
    position: absolute;
    top: 0;
    right: -10%;
    width: 400px;
    height: 400px;
    background: radial-gradient(circle, rgba(59, 130, 246, 0.1) 0%, transparent 70%);
    border-radius: 50%;
    pointer-events: none;
}

.hero-section h1 {
    font-size: 2.8rem;
    font-weight: 800;
    margin: 0;
    letter-spacing: -0.03em;
    position: relative;
    z-index: 2;
}

.hero-section .subtitle {
    font-size: 0.9rem;
    letter-spacing: 0.15em;
    color: rgba(148, 163, 184, 0.8);
    margin: 0.5rem 0 0 0;
    text-transform: uppercase;
    font-weight: 600;
    position: relative;
    z-index: 2;
}

.hero-section p {
    font-size: 1.1rem;
    color: rgba(226, 232, 240, 0.8);
    margin: 1.5rem 0 0 0;
    max-width: 600px;
    line-height: 1.6;
    position: relative;
    z-index: 2;
}

/* Analysis Console */
.analysis-console {
    background-color: var(--bg-secondary);
    border: 1px solid rgba(59, 130, 246, 0.2);
    border-radius: 16px;
    padding: 2.5rem;
    margin-bottom: 2rem;
}

.analysis-console-title {
    font-size: 1.3rem;
    font-weight: 700;
    color: var(--text-primary);
    margin-bottom: 2rem;
    letter-spacing: -0.01em;
}

/* Verdict Container */
.verdict-container {
    background: linear-gradient(135deg, rgba(15, 23, 42, 0.5) 0%, rgba(30, 41, 59, 0.5) 100%);
    border: 2px solid;
    border-radius: 20px;
    padding: 3rem 2rem;
    margin-bottom: 2rem;
    text-align: center;
    position: relative;
    overflow: hidden;
}

.verdict-container::before {
    content: '';
    position: absolute;
    top: -50%;
    right: -50%;
    width: 400px;
    height: 400px;
    border-radius: 50%;
    pointer-events: none;
}

.verdict-container.safe {
    border-color: rgba(16, 185, 129, 0.3);
    background: linear-gradient(135deg, rgba(16, 185, 129, 0.05) 0%, rgba(15, 23, 42, 0.5) 100%);
}

.verdict-container.safe::before {
    background: radial-gradient(circle, rgba(16, 185, 129, 0.15) 0%, transparent 70%);
}

.verdict-container.suspicious {
    border-color: rgba(245, 158, 11, 0.3);
    background: linear-gradient(135deg, rgba(245, 158, 11, 0.05) 0%, rgba(15, 23, 42, 0.5) 100%);
}

.verdict-container.suspicious::before {
    background: radial-gradient(circle, rgba(245, 158, 11, 0.15) 0%, transparent 70%);
}

.verdict-container.malicious {
    border-color: rgba(239, 68, 68, 0.3);
    background: linear-gradient(135deg, rgba(239, 68, 68, 0.05) 0%, rgba(15, 23, 42, 0.5) 100%);
}

.verdict-container.malicious::before {
    background: radial-gradient(circle, rgba(239, 68, 68, 0.15) 0%, transparent 70%);
}

.verdict-container.unknown {
    border-color: rgba(107, 114, 128, 0.3);
    background: linear-gradient(135deg, rgba(107, 114, 128, 0.05) 0%, rgba(15, 23, 42, 0.5) 100%);
}

.verdict-label {
    font-size: 0.85rem;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    font-weight: 700;
    opacity: 0.8;
    margin-bottom: 1rem;
}

.verdict-badge {
    font-size: 3.5rem;
    font-weight: 800;
    letter-spacing: -0.02em;
    margin: 1rem 0;
    position: relative;
    z-index: 2;
}

.verdict-score {
    font-size: 1.3rem;
    font-weight: 600;
    margin-top: 1rem;
    position: relative;
    z-index: 2;
}

.verdict-score-bar {
    width: 100%;
    height: 8px;
    background: rgba(71, 85, 105, 0.3);
    border-radius: 10px;
    margin: 1.5rem 0;
    overflow: hidden;
    position: relative;
    z-index: 2;
}

.verdict-score-fill {
    height: 100%;
    border-radius: 10px;
    background: linear-gradient(90deg, var(--accent-color) 0%, var(--accent-color-light) 100%);
    transition: width 0.8s cubic-bezier(0.34, 1.56, 0.64, 1);
}

/* Source Card */
.source-card {
    background-color: var(--bg-secondary);
    border: 1px solid var(--border-color);
    border-radius: 14px;
    padding: 1.8rem;
    margin-bottom: 1.2rem;
    transition: all 0.3s ease;
}

.source-card:hover {
    border-color: rgba(59, 130, 246, 0.3);
    background-color: rgba(59, 130, 246, 0.05);
    transform: translateY(-4px);
    box-shadow: 0 12px 24px rgba(59, 130, 246, 0.1);
}

.source-header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 1rem;
    padding-bottom: 1rem;
    border-bottom: 1px solid rgba(71, 85, 105, 0.2);
}

.source-title {
    font-size: 1.1rem;
    font-weight: 600;
    color: var(--text-primary);
}

.source-verdict {
    display: inline-block;
    padding: 0.4rem 1rem;
    border-radius: 8px;
    font-size: 0.85rem;
    font-weight: 600;
    letter-spacing: 0.05em;
}

.source-verdict.safe {
    background: rgba(16, 185, 129, 0.15);
    color: #10b981;
    border: 1px solid rgba(16, 185, 129, 0.3);
}

.source-verdict.suspicious {
    background: rgba(245, 158, 11, 0.15);
    color: #f59e0b;
    border: 1px solid rgba(245, 158, 11, 0.3);
}

.source-verdict.malicious {
    background: rgba(239, 68, 68, 0.15);
    color: #ef4444;
    border: 1px solid rgba(239, 68, 68, 0.3);
}

.source-verdict.unknown {
    background: rgba(107, 114, 128, 0.15);
    color: #9ca3af;
    border: 1px solid rgba(107, 114, 128, 0.3);
}

/* Buttons */
.stButton > button {
    background: linear-gradient(135deg, #3b82f6 0%, #2563eb 100%);
    color: white;
    border: none;
    padding: 0.75rem 2rem;
    border-radius: 10px;
    font-weight: 600;
    font-size: 1rem;
    transition: all 0.3s ease;
    cursor: pointer;
    letter-spacing: 0.05em;
}

.stButton > button:hover {
    background: linear-gradient(135deg, #2563eb 0%, #1d4ed8 100%);
    box-shadow: 0 8px 16px rgba(59, 130, 246, 0.3);
    transform: translateY(-2px);
}

/* Text Input */
.stTextInput input {
    background-color: rgba(71, 85, 105, 0.2) !important;
    color: var(--text-primary) !important;
    border: 1px solid var(--border-color) !important;
    border-radius: 10px !important;
    padding: 0.75rem 1rem !important;
    transition: all 0.3s ease !important;
}

.stTextInput input:focus {
    border-color: rgba(59, 130, 246, 0.6) !important;
    background-color: rgba(71, 85, 105, 0.3) !important;
    box-shadow: 0 0 0 3px rgba(59, 130, 246, 0.1) !important;
}

/* Select */
[data-testid="stSelectbox"] > div > div {
    background-color: rgba(71, 85, 105, 0.2) !important;
    border: 1px solid var(--border-color) !important;
    border-radius: 10px !important;
    color: var(--text-primary) !important;
}

/* Radio */
[data-testid="stRadio"] > div {
    gap: 2rem;
}

/* Metrics */
[data-testid="stMetricContainer"] {
    background-color: rgba(71, 85, 105, 0.15);
    border: 1px solid var(--border-color);
    border-radius: 12px;
    padding: 1.5rem;
}

/* Tabs */
[data-testid="stTabs"] [role="tablist"] {
    border-bottom: 1px solid var(--border-color);
    gap: 0;
}

[data-testid="stTabs"] [role="tab"] {
    color: var(--text-tertiary);
    border: none;
    border-bottom: 2px solid transparent;
    padding: 1rem 1.5rem;
    font-weight: 600;
    transition: all 0.3s ease;
}

[data-testid="stTabs"] [role="tab"][aria-selected="true"] {
    color: var(--accent-blue);
    border-bottom-color: var(--accent-blue);
}

[data-testid="stTabs"] [role="tab"]:hover {
    color: var(--text-secondary);
}

/* Alerts */
.stAlert {
    background-color: var(--bg-secondary) !important;
    border: 1px solid var(--border-color) !important;
    border-radius: 12px !important;
    padding: 1rem !important;
}

.stError {
    background-color: rgba(239, 68, 68, 0.1) !important;
    border-color: rgba(239, 68, 68, 0.3) !important;
}

.stWarning {
    background-color: rgba(245, 158, 11, 0.1) !important;
    border-color: rgba(245, 158, 11, 0.3) !important;
}

.stSuccess {
    background-color: rgba(16, 185, 129, 0.1) !important;
    border-color: rgba(16, 185, 129, 0.3) !important;
}

.stInfo {
    background-color: rgba(59, 130, 246, 0.1) !important;
    border-color: rgba(59, 130, 246, 0.3) !important;
}

/* Expander */
[data-testid="stExpander"] {
    border: 1px solid var(--border-color) !important;
    border-radius: 12px !important;
    background-color: rgba(71, 85, 105, 0.1) !important;
}

/* JSON Display */
[data-testid="stJson"] {
    background-color: rgba(71, 85, 105, 0.1) !important;
    border-radius: 10px !important;
    padding: 1.5rem !important;
}

/* Divider */
hr {
    border-color: var(--border-color);
    margin: 2rem 0;
}

/* Footer */
.footer-text {
    text-align: center;
    color: var(--text-tertiary);
    font-size: 0.9rem;
    margin-top: 3rem;
    padding-top: 2rem;
    border-top: 1px solid var(--border-color);
}

@media (max-width: 768px) {
    .block-container {
        padding: 1rem;
    }
    
    .hero-section {
        padding: 2rem 1.5rem;
    }
    
    .hero-section h1 {
        font-size: 2rem;
    }
    
    .verdict-badge {
        font-size: 2.5rem;
    }
}
</style>
""", unsafe_allow_html=True)


# ============================================================================
# PAGE LAYOUT
# ============================================================================

_initialize_session_state()
_render_premium_sidebar()

# Hero Section
st.markdown("""
<div class="hero-section">
    <div class="subtitle">THREAT INTELLIGENCE PLATFORM</div>
    <h1>ThreatLens</h1>
    <p>Advanced IOC Safety Analyzer — Assess IP addresses, domains, and URLs using trusted threat intelligence from VirusTotal and WHOIS.</p>
</div>
""", unsafe_allow_html=True)

# Analysis Console
st.markdown('<div class="analysis-console">', unsafe_allow_html=True)
st.markdown('<div class="analysis-console-title">Analyze an IOC</div>', unsafe_allow_html=True)

col1, col2 = st.columns([1, 1])

with col1:
    st.markdown("**What do you want to check?**")
    ioc_type = st.radio(
        "IOC Type",
        ["IP Address", "Domain", "URL"],
        horizontal=True,
        label_visibility="collapsed",
    )

with col2:
    st.markdown("**Explanation Level**")
    knowledge_level = st.selectbox(
        "Knowledge Level",
        ["Beginner", "Intermediate", "Expert"],
        index=0,
        label_visibility="collapsed",
    )

type_map = {"IP Address": "IP", "Domain": "Domain", "URL": "URL"}
normalized_type = type_map[ioc_type]

placeholders = {
    "IP": "192.168.1.1",
    "Domain": "example.com",
    "URL": "https://example.com/security",
}

st.markdown("**Enter IOC to Analyze**")
ioc = st.text_input(
    "IOC Input",
    placeholder=placeholders[normalized_type],
    label_visibility="collapsed",
)

col_btn, col_empty = st.columns([1, 4])
with col_btn:
    analyze = st.button("Analyze IOC", use_container_width=True, type="primary")

st.markdown('</div>', unsafe_allow_html=True)



# ============================================================================
# ANALYSIS RESULTS
# ============================================================================

if analyze:
    ioc = ioc.strip()

    if not ioc:
        st.error("Please enter an IOC to analyze.")
        st.stop()

    if not is_valid_ioc(ioc, normalized_type):
        st.error(f"Invalid {ioc_type}. Please enter a valid {ioc_type.lower()}.")
        st.stop()

    configure_credentials({
        "VIRUSTOTAL_API_KEY": st.session_state.api_keys.get("VIRUSTOTAL_API_KEY", ""),
        "GEMINI_API_KEY": st.session_state.api_keys.get("GEMINI_API_KEY", ""),
    })

    results: list[dict[str, Any]] = []
    credential_fingerprint = _credential_fingerprint()

    # Fetch results
    with st.spinner("Analyzing IOC across threat intelligence sources..."):
        for source_name in SOURCES:
            try:
                result = _run_source_cached(
                    source_name,
                    ioc,
                    normalized_type,
                    credential_fingerprint,
                )
            except Exception as exc:
                result = _fallback_result(source_name, exc)
            results.append(result)

    overall_score, overall_verdict = aggregate_results(results)
    _save_analysis(ioc, normalized_type, overall_verdict, overall_score)

    # Verdict Container
    verdict_color = get_verdict_color(overall_verdict)
    verdict_class = get_verdict_class(overall_verdict)
    
    score_percentage = overall_score / 100

    st.markdown(f"""
    <div class="verdict-container {verdict_class}">
        <div class="verdict-label">THREAT ASSESSMENT</div>
        <div class="verdict-badge" style="color: {verdict_color};">{overall_verdict.upper()}</div>
        <div class="verdict-score-bar">
            <div class="verdict-score-fill" style="width: {score_percentage * 100}%; --accent-color: {verdict_color}; --accent-color-light: {verdict_color}88;"></div>
        </div>
        <div class="verdict-score">Risk Score: <strong>{overall_score}/100</strong></div>
    </div>
    """, unsafe_allow_html=True)

    # Results Tabs
    tab1, tab2, tab3 = st.tabs(["Threat Assessment", "Source Intelligence", "AI Analysis"])

    # TAB 1: Overall Assessment
    with tab1:
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric("IOC Type", normalized_type)
        with col2:
            st.metric("Risk Score", f"{overall_score}/100")
        with col3:
            st.metric("Verdict", overall_verdict)
        with col4:
            sources_available = len([r for r in results if not r.get("error")])
            st.metric("Sources", f"{sources_available}/{len(SOURCES)}")

        st.divider()
        st.markdown("#### Threat Summary")
        st.markdown("""
        The analysis above represents a conservative aggregation of available threat intelligence sources.
        Each source is evaluated independently and results are combined to produce an overall risk assessment.
        """)

    # TAB 2: Source Intelligence (Registry-Driven, No Hardcoding)
    with tab2:
        st.markdown("#### Threat Intelligence from Registered Sources")
        
        for result in results:
            source = result.get("source", "Unknown")
            verdict = result.get("verdict", "Unknown")
            risk_score = result.get("risk_score", 0)
            error = result.get("error")
            verdict_class = get_verdict_class(verdict)

            st.markdown(f'<div class="source-card">', unsafe_allow_html=True)
            
            col1, col2 = st.columns([2, 1])
            with col1:
                st.markdown(f"<div class='source-title'>{source}</div>", unsafe_allow_html=True)
            with col2:
                st.markdown(f"<span class='source-verdict {verdict_class}'>{verdict}</span>", unsafe_allow_html=True)

            if not error:
                st.caption(f"Risk Score: **{risk_score}/100**")
            
            if error:
                st.error(f"Analysis failed: {error}")
            else:
                st.success("Analysis complete")

            with st.expander("View Intelligence Details"):
                raw_data = result.get("raw_data", {})
                if raw_data:
                    st.json(raw_data)
                else:
                    st.info("No additional intelligence data available.")

            st.markdown('</div>', unsafe_allow_html=True)

    # TAB 3: AI Analysis
    with tab3:
        st.markdown("#### AI-Powered Security Analysis")
        st.caption("Analyst-style assessment powered by Google Gemini")
        
        gemini_key = st.session_state.api_keys.get("GEMINI_API_KEY", _secret("GEMINI_API_KEY"))
        
        if not gemini_key:
            st.warning("**Gemini API Key Required**")
            st.info("""
            To enable AI-powered threat analysis, configure your Google Gemini API key in the Configuration sidebar.
            [Get your API key](https://aistudio.google.com/apikey)
            """)
        else:
            prompt = build_gemini_prompt(
                ioc,
                normalized_type,
                knowledge_level,
                results,
                overall_score,
                overall_verdict,
            )

            try:
                with st.spinner("Generating security analysis..."):
                    insight = generate_gemini_insight(prompt, gemini_key)
                
                st.markdown(insight)
                st.success("Analysis generated successfully")
            except Exception as exc:
                st.error(f"AI analysis failed: {exc}")
                st.info("Review the source intelligence above for manual threat assessment.")

# Footer
st.divider()
st.markdown("""
<div class="footer-text">
<strong>ThreatLens</strong> — Premium IOC Security Analysis Platform<br>
Powered by VirusTotal, WHOIS, and Google Gemini<br>
<small>All data processed securely. API keys never logged.</small>
</div>
""", unsafe_allow_html=True)
