from pathlib import Path

import streamlit as st

from config import PROJECT_ROOT
from frontend.components.layout import heading
from frontend.components.runs import run_panel
from frontend.services.jobs import RunRequest, choices, local_input, start

heading("Analyse réseau", "Lancer le pipeline existant sur un fichier local ou des journaux déjà produits.")
labels = {"csv": "CSV CICIDS2017", "pcap": "PCAP / PCAPNG", "logs": "Journaux de capteurs"}
mode = st.segmented_control("Source", list(labels), format_func=labels.get, default="csv") or "csv"
files = choices(mode)
selected = st.selectbox("Fichier du projet", files, index=0 if files else None,
                        placeholder="Aucun fichier trouvé", key=f"file-{mode}")
path = st.text_input("Autre chemin local autorisé", key=f"path-{mode}",
                     help="Chemin relatif au projet ou chemin absolu dans un dossier autorisé. Aucun upload.")
source = path.strip() or selected or ""
if source:
    try:
        verified = local_input(source, {".csv", ".pcap", ".pcapng", ".json", ".ndjson"})
        st.caption(f"Fichier local · {verified.stat().st_size / 1024**2:,.2f} Mio")
    except (OSError, ValueError):
        st.caption("Le fichier sera vérifié avant le lancement.")
st.caption("Le mode CSV accepte l’export GeneratedLabelledFlows. Les journaux EVE peuvent être enrichis par conn.log.")
with st.form("launch-analysis"):
    left, right = st.columns(2)
    capture = left.text_input("Identifiant de capture", value=Path(source).name[:96] if source else "capture",
                              key=f"capture-{mode}-{source}")
    family = right.selectbox("Famille de modèles", [10, 4], help="L’abstention des capteurs est conservée.")
    left, right = st.columns(2)
    batch = left.number_input("Taille des lots", 1, 4096, 512, step=1)
    limit = right.number_input("Limite d’événements par journal", 1, 1_000_000, 2000, step=1)
    zeek = ""
    offset = duration = 0
    if mode == "logs":
        sibling = Path(source).parent.parent / "zeek/conn.log" if source else None
        default = str(sibling) if sibling and (PROJECT_ROOT / sibling).is_file() else ""
        zeek = st.text_input("Journal Zeek conn.log (optionnel)", value=default, key=f"zeek-{source}")
    if mode == "pcap":
        st.caption("Les deux capteurs rejouent le même extrait. Une durée est requise pour les fichiers de plus de 1 Gio.")
        left, right = st.columns(2)
        offset = left.number_input("Décalage depuis le premier paquet (s)", 0, 86_400, 0, step=1)
        duration = right.number_input("Durée du rejeu (s, 0 = fichier entier)", 0, 3600, 0, step=1)
    index = st.checkbox("Indexer dans Elasticsearch", help="Un préfixe distinct est attribué à cette exécution.")
    submit = st.form_submit_button("Lancer l’analyse", type="primary", icon=":material/play_arrow:")

if submit:
    try:
        directory, child = start(RunRequest(mode, source, capture.strip(), int(batch), int(limit),
                                            family, index, zeek.strip(), int(offset), int(duration)))
        st.session_state["active_run"] = directory.name
        st.session_state["active_worker"] = child
    except (OSError, ValueError) as error:
        st.error(str(error))

run_panel()
