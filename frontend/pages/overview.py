import pandas as pd
import streamlit as st

from frontend.components.data import incident_data, selection
from frontend.components.layout import format_count, format_percent, heading
from frontend.services.catalog import summary
from frontend.services.incidents import charts

heading("Vue d’ensemble", "Volumes, tendances et contexte des observations réseau.")
analysis = selection()
if analysis is None:
    st.info("Aucune analyse disponible. Lancez une analyse réseau pour créer un rapport.")
    st.stop()

try:
    metrics = summary(analysis)
except (OSError, ValueError, KeyError) as error:
    st.error(f"Métriques indisponibles. {error}")
    st.stop()

st.subheader(analysis.label)
for col, (label, value) in zip(st.columns(4), [
    ("Paquets analysés", metrics["packets"]), ("Alertes natives", metrics["alerts"]),
    ("Incidents", metrics["incidents"]), ("Incidents enrichis", metrics["enriched"]),
], strict=True):
    col.metric(label, format_count(value), border=True)
left, right = st.columns(2)
left.metric("Réduction du volume global", format_percent(metrics["reduction"]), border=True)
right.metric("Réduction hors checksum", format_percent(metrics["non_checksum_reduction"]), border=True)
if metrics["non_checksum_reduction"] is not None:
    right.caption(f"{format_count(metrics['non_checksum_alerts'])} alertes → "
                  f"{format_count(metrics['non_checksum_incidents'])} incidents")
if analysis.id == "day8":
    right.caption("Incidents de la vue globale comportant au moins une alerte hors checksum (jour 7).")
if metrics.get("ml_signals"):
    st.caption(f"{format_count(metrics['ml_signals'])} signaux ML détectés dans cette analyse. "
               "Le taux global utilise les signaux éligibles à la corrélation.")
st.caption("Le taux de réduction mesure le volume à examiner. Le taux de faux positifs nécessite une vérité terrain.")

rows = incident_data(analysis)
if rows is None:
    st.stop()
computed = charts(rows)
st.subheader("Évolution des incidents")
if computed["timeline"]:
    df = pd.DataFrame(sorted(computed["timeline"].items()), columns=["Minute", "Incidents"])
    df["Minute"] = pd.to_datetime(df["Minute"])
    st.area_chart(df, x="Minute", y="Incidents", color="#42dbed", height=255)
else:
    st.info("Aucun horodatage exploitable dans cette analyse.")
left, right = st.columns([3, 2])
with left:
    st.subheader("Signatures dominantes")
    if computed["signature"]:
        data = pd.DataFrame(computed["signature"].most_common(10), columns=["Signature", "Alertes"])
        st.dataframe(data, hide_index=True, width="stretch",
                     column_config={"Alertes": st.column_config.ProgressColumn(format="%d", min_value=0,
                                                                              max_value=int(data.Alertes.max()))})
    else:
        st.caption("Aucune signature Suricata disponible.")
with right:
    st.subheader("Gravités et protocoles")
    for key, label in (("severity", "Gravité native"), ("protocol", "Protocole")):
        if computed[key]:
            df = pd.DataFrame(computed[key].most_common(8), columns=[label, "Volume"])
            st.bar_chart(df, x=label, y="Volume", height=155, color="#31cddb")
        else:
            st.caption(f"{label} indisponible.")
if metrics.get("diagnostics"):
    st.subheader("Diagnostics Suricata")
    captions = {"checksum_diagnostic": "Checksum", "suricata_other": "Autres événements moteur",
                "ids_other": "Autres alertes IDS"}
    st.dataframe([{"Catégorie": captions.get(key, key), "Alertes": value}
                  for key, value in metrics["diagnostics"].items()], hide_index=True, width="stretch")
