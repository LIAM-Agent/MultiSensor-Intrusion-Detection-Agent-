from datetime import datetime

import pandas as pd
import streamlit as st

from frontend.components.data import incident_data, selection
from frontend.components.layout import heading
from frontend.services.incidents import filter_incidents, native, values

heading("Incidents", "Filtrer les dossiers SOC et remonter aux alertes et aux preuves d’origine.")
analysis = selection()
if analysis is None:
    st.info("Aucune analyse disponible.")
    st.stop()
rows = incident_data(analysis)
if analysis.snapshot:
    st.caption("L’archive partagée omet les adresses, les identifiants natifs et les chemins privés. Les preuves originales sont consultables avec les journaux locaux.")
if rows is None:
    st.stop()
if not rows:
    st.info("Aucun incident sur ce lot.")
    st.stop()

with st.expander("Filtres", expanded=True):
    a, b, c = st.columns(3)
    capture = a.selectbox("Capture", [None, *sorted({row["capture_id"] for row in rows})],
                          format_func=lambda value: value or "Toutes")
    signature = b.selectbox("Signature", [None, *sorted({value for row in rows for value in row["signatures"]})],
                            format_func=lambda value: value or "Toutes")
    severity = c.selectbox("Gravité Suricata", [None, *sorted({value for row in rows for value in values(row, "severity")})],
                           format_func=lambda value: "Toutes" if value is None else str(value))
    a, b, c = st.columns(3)
    src = a.text_input("Adresse IP source")
    dst = b.text_input("Adresse IP destination")
    protocol = c.selectbox("Protocole", [None, *sorted({p for row in rows for p in row["protocols"]})],
                           format_func=lambda value: value or "Tous")
    a, b, c = st.columns(3)
    sensor = a.selectbox("Source de preuve", [None, *sorted({s for row in rows for s in row["sensors"]})],
                         format_func=lambda value: value or "Toutes")
    checksum = b.selectbox("Diagnostic checksum", [None, True, False],
                           format_func={None: "Tous", True: "Présent", False: "Absent"}.get,
                           help="Filtre des incidents déjà regroupés. La vue recorrélée hors checksum a son propre total.")
    ml_labels = {None: "Tous", "abstained": "Abstention", "scored": "Score produit", "not_applicable": "Sans objet"}
    ml = c.selectbox("Statut ML", list(ml_labels), format_func=ml_labels.get)
    stamps = sorted(datetime.fromisoformat(row["timestamp_start"]).replace(tzinfo=None)
                    for row in rows if row.get("timestamp_start"))
    period = (None, None)
    if len(stamps) > 1 and stamps[0] != stamps[-1]:
        if st.checkbox("Limiter la période"):
            period = st.slider("Période dans l’horloge du rapport", min_value=stamps[0], max_value=stamps[-1],
                               value=(stamps[0], stamps[-1]), format="YYYY-MM-DD HH:mm:ss")

try:
    filtered = filter_incidents(rows, capture=capture, start=period[0], end=period[1], severity=severity,
                                signature=signature, source=src, destination=dst,
                                protocol=protocol, sensor=sensor, checksum=checksum, ml=ml)
except ValueError:
    st.warning("Saisir une adresse IPv4 ou IPv6 valide.")
    st.stop()
st.subheader(f"{len(filtered):,} incidents".replace(",", " "))
if not filtered:
    st.info("Aucun incident ne correspond aux filtres.")
    st.stop()

page_size = 100
page_total = (len(filtered) + page_size - 1) // page_size
page = int(st.number_input("Page de résultats", 1, page_total, 1)) if page_total > 1 else 1
visible = filtered[(page - 1) * page_size:page * page_size]
labels = {"high": "Haute", "medium": "Moyenne", "low": "Basse"}
frame = pd.DataFrame([{"Incident": row["incident_id"][:12], "Début": row.get("timestamp_start"),
                       "Priorité": labels.get(row["priority"], row["priority"]),
                       "Signatures": ", ".join(row["signatures"]), "Capteurs": ", ".join(row["sensors"]),
                       "Signaux": row["alert_count"], "ML": ml_labels.get(row["ml_status"], row["ml_status"])}
                      for row in visible])
st.dataframe(frame, hide_index=True, width="stretch", height=350)
by_id = {row["incident_id"]: row for row in visible}
identifier = st.selectbox("Consulter un incident", list(by_id),
                          format_func=lambda key: f"{key[:12]} · {by_id[key].get('timestamp_start') or 'heure inconnue'}")
incident = by_id[identifier]
with st.container(border=True):
    st.subheader(f"Incident {identifier[:12]}")
    st.caption(f"Début {incident.get('timestamp_start') or 'non renseigné'} · "
               f"Fin {incident.get('timestamp_end') or 'non renseignée'} · "
               f"Horloge {incident.get('clock_domain') or 'inconnue'}")
    if incident.get("summary"):
        st.write(incident["summary"])
    st.write({"Capture": incident["capture_id"], "Signatures": incident["signatures"],
              "Sources": incident["sensors"], "Statut ML": ml_labels.get(incident["ml_status"]),
              "Validation": incident.get("validation_status"), "Motif de clôture": incident.get("closure_reason")})
    if incident.get("verification_checks"):
        st.write(incident["verification_checks"])
    alerts, context, references = st.tabs(["Alertes et signaux", "Contexte Zeek", "Références"])
    for tab, records in (
        (alerts, [p for p in incident["evidence"] if native(p) or p["signal_count"]]),
        (context, [p for p in incident["evidence"] if p["sensor"] == "zeek"]),
        (references, incident["evidence"]),
    ):
        with tab:
            if records:
                fields = ["sensor", "timestamp", "signature", "severity", "source_ip", "destination_ip",
                          "protocol", "native_id", "path", "line", "abstention"]
                if tab == context:
                    fields += ["duration_us", "forward_packets", "backward_packets"]
                st.dataframe([{key: row.get(key) for key in fields} for row in records], hide_index=True,
                             width="stretch")
            else:
                st.info("Aucune preuve de ce type pour cet incident.")
