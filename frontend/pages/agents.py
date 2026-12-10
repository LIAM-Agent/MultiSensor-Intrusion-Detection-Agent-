import streamlit as st

from frontend.components.layout import heading
from frontend.components.runs import AGENTS, run_panel

heading("Agents IA", "Les quatre étapes du graphe LangGraph dans leur ordre d’exécution.")
for col, (title, role) in zip(st.columns(4), AGENTS.values(), strict=True):
    with col.container(border=True):
        st.markdown(f"**{title}**")
        st.caption(role)
st.subheader("Suivi des exécutions")
run_panel(show_agents=True)
