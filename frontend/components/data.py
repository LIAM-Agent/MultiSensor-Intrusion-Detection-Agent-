import streamlit as st

from frontend.services.catalog import analyses
from frontend.services.incidents import load_incidents


def selection():
    choices = analyses()
    selected = st.session_state.get("selected_analysis")
    return next((item for item in choices if item.id == selected), choices[0] if choices else None)


@st.cache_data(show_spinner="Lecture des archives SOC…", max_entries=4)
def cached_incidents(analysis, modified_ns):
    return load_incidents(analysis)


def incident_data(analysis):
    try:
        return cached_incidents(analysis, analysis.report.stat().st_mtime_ns)
    except (ValueError, OSError, KeyError) as error:
        st.error(f"Impossible de lire les preuves de cette analyse. {error}")
        return None
