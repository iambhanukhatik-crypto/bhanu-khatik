"""Shared UI helpers: dark security theme, badges, and CSS."""
from __future__ import annotations

import html

import streamlit as st

from security_engine import DECISION_ALLOW, DECISION_BLOCK, DECISION_NEEDS_APPROVAL

# --- Palette (dark navy + cyan/blue accents) --------------------------------
COLOR_BG = "#0a0f1e"
COLOR_BG_CARD = "#111832"
COLOR_BG_ELEVATED = "#16203d"
COLOR_BORDER = "#233054"
COLOR_TEXT = "#e6edf7"
COLOR_TEXT_MUTED = "#8fa3c4"
ACCENT = "#22d3ee"       # cyan
ACCENT2 = "#3b82f6"      # blue
OK = "#34d399"
WARN = "#fbbf24"
DANGER = "#f87171"

DECISION_STYLES = {
    DECISION_ALLOW: (OK, "ALLOWED"),
    DECISION_BLOCK: (DANGER, "BLOCKED"),
    DECISION_NEEDS_APPROVAL: (WARN, "NEEDS APPROVAL"),
    "REDACTED": (WARN, "REDACTED"),
    "PENDING": (WARN, "PENDING"),
}

RISK_COLORS = {"LOW": OK, "MEDIUM": "#facc15", "HIGH": "#fb923c", "CRITICAL": DANGER}

_THEME_CSS = f"""
<style>
  .stApp {{ background: {COLOR_BG}; color: {COLOR_TEXT}; }}
  section[data-testid="stSidebar"] {{
      background: linear-gradient(180deg, {COLOR_BG_CARD} 0%, {COLOR_BG} 100%);
      border-right: 1px solid {COLOR_BORDER};
  }}
  .stApp header {{ background: transparent; }}
  h1, h2, h3, h4 {{ color: {COLOR_TEXT}; letter-spacing: -0.02em; }}
  p, span, label, li {{ color: {COLOR_TEXT_MUTED}; }}
  div[data-testid="stMetric"] {{
      background: {COLOR_BG_CARD}; border: 1px solid {COLOR_BORDER};
      border-radius: 12px; padding: 16px;
  }}
  div[data-testid="stMetric"] label {{ color: {COLOR_TEXT_MUTED}; }}
  div[data-testid="stMetric"] div[data-testid="stMetricValue"] {{
      color: {ACCENT}; font-weight: 700;
  }}
  .stTabs [data-baseweb="tab-list"] {{ gap: 8px; }}
  .stTabs [data-baseweb="tab"] {{
      background-color: {COLOR_BG_CARD}; border-radius: 8px 8px 0 0;
      color: {COLOR_TEXT_MUTED};
  }}
  .stTabs [aria-selected="true"] {{ color: {ACCENT} !important; }}
  .stButton > button {{
      border: 1px solid {COLOR_BORDER}; border-radius: 8px;
      color: {COLOR_TEXT}; background: {COLOR_BG_ELEVATED};
  }}
  .stButton > button:hover {{ border-color: {ACCENT}; color: {ACCENT}; }}
  .stTextArea textarea, .stTextInput input {{
      background: {COLOR_BG_CARD} !important; color: {COLOR_TEXT} !important;
      border: 1px solid {COLOR_BORDER} !important; border-radius: 8px;
  }}
  div[data-testid="stDataFrame"] {{ border: 1px solid {COLOR_BORDER}; border-radius: 8px; }}
  .agentguard-badge {{
      display: inline-block; padding: 4px 12px; border-radius: 999px;
      font-weight: 700; font-size: 0.8rem; letter-spacing: 0.06em;
  }}
  .agentguard-logo .shield {{
      width: 42px; height: 42px; border-radius: 12px; display: flex;
      align-items: center; justify-content: center; font-size: 22px;
      background: linear-gradient(135deg, {ACCENT2}, {ACCENT});
  }}
  .agentguard-logo .name {{ font-size: 1.25rem; font-weight: 800; color: {COLOR_TEXT}; line-height: 1; }}
  .agentguard-logo .tagline {{ font-size: 0.72rem; color: {COLOR_TEXT_MUTED}; margin-top: 3px; }}
</style>
"""


def inject_theme() -> None:
    """Apply the global dark security-dashboard look."""
    st.markdown(_THEME_CSS, unsafe_allow_html=True)


def sidebar_logo() -> None:
    st.markdown(
        f"""
        <div class="agentguard-logo">
          <div class="shield">&#128737;</div>
          <div>
            <div class="name">AgentGuard</div>
            <div class="tagline">Secure Every Action. Trust Every Agent.</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def decision_badge(decision: str) -> str:
    """Colored HTML badge for a decision (render with unsafe_allow_html=True)."""
    color, label = DECISION_STYLES.get(decision, (COLOR_TEXT_MUTED, decision))
    return (f'<span class="agentguard-badge" style="background:{color}22;'
            f'color:{color};border:1px solid {color}55">{html.escape(label)}</span>')


def risk_badge(level: str) -> str:
    color = RISK_COLORS.get(level, COLOR_TEXT_MUTED)
    return (f'<span class="agentguard-badge" style="background:{color}22;'
            f'color:{color};border:1px solid {color}55">{html.escape(level)} RISK</span>')


def status_banner(mode: str) -> str:
    """Top-of-page banner showing whether Gemini is live or demo mode."""
    if mode == "live":
        return (f'<div class="agentguard-badge" style="background:{OK}22;color:{OK};'
                f'border:1px solid {OK}55">GEMINI LIVE MODE</div>')
    return (f'<div class="agentguard-badge" style="background:{WARN}22;color:{WARN};'
            f'border:1px solid {WARN}55">DEMO MODE &mdash; deterministic simulated responses</div>')
