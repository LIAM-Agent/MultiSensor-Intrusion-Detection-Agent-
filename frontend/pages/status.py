import streamlit as st

from frontend.components.layout import heading
from frontend.services.system import probes

heading("État système", "Services et versions détectés sur cette machine.")


@st.cache_data(ttl=30, show_spinner="Vérification des services locaux…")
def system_state():
    return probes()


if st.button("Actualiser", icon=":material/refresh:"):
    system_state.clear()
status = system_state()
for key, display in status.items():
    with st.container(border=True, horizontal=True, horizontal_alignment="distribute"):
        st.markdown(f"**{key}**")
        st.write(display)
st.link_button("Ouvrir le dashboard Kibana du jour 8", "http://127.0.0.1:5601/app/dashboards#/view/ids-soc-jour8",
               icon=":material/open_in_new:")
st.caption("Les vues et rapports locaux restent accessibles lorsque la pile Elastic est arrêtée.")
