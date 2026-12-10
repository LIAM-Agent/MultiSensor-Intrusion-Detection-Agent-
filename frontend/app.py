"""Point d’entrée Streamlit de Sentinel AI."""

import sys
from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from frontend.components.layout import apply_style
from frontend.services.catalog import analyses

st.set_page_config(page_title="Sentinel AI", page_icon=":material/shield:", layout="wide")
apply_style()

pages = [
    st.Page("pages/overview.py", title="Vue d’ensemble", icon=":material/dashboard:", default=True),
    st.Page("pages/network.py", title="Analyse réseau", icon=":material/hub:"),
    st.Page("pages/agents.py", title="Agents IA", icon=":material/account_tree:"),
    st.Page("pages/incidents.py", title="Incidents", icon=":material/receipt_long:"),
    st.Page("pages/ml.py", title="Machine Learning", icon=":material/analytics:"),
    st.Page("pages/reports.py", title="Rapports", icon=":material/folder_open:"),
    st.Page("pages/status.py", title="État système", icon=":material/monitor_heart:"),
]
route = st.navigation(pages, position="hidden")

with st.sidebar:
    st.html('<div class="sentinel-brand"><span class="sentinel-mark" aria-hidden="true">◈</span>Sentinel AI</div>')
    for page in pages:
        st.page_link(page, label=page.title, icon=page.icon)
    st.divider()
    available = {entry.id: entry for entry in analyses()}
    st.selectbox("Analyse consultée", list(available), format_func=lambda key: available[key].label,
                 key="selected_analysis", placeholder="Aucune analyse disponible")
    st.caption("Console SOC · analyses hors ligne")

route.run()
