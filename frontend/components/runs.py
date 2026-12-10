import streamlit as st

from frontend.services.catalog import list_runs, read_json

AGENTS = {
    "collect": ("Collecteur", "Normalise les événements et conserve leur provenance."),
    "detect": ("Détecteur", "Émet les signaux natifs et applique le contrôle de compatibilité ML."),
    "correlate": ("Corrélateur", "Regroupe les signaux et conserve les preuves."),
    "report_soc": ("Rapporteur", "Enrichit et produit les rapports SOC."),
}
STATES = {"queued": "En attente", "running": "En cours", "done": "Terminé", "error": "Erreur"}


@st.fragment(run_every="2s")
def run_panel(show_agents=False):
    directories = {path.name: path for path in list_runs()}
    if not directories:
        st.info("Aucune exécution Sentinel AI. Les analyses historiques restent disponibles dans le catalogue.")
        return
    active = st.session_state.get("active_run")
    keys = list(directories)
    selected = st.selectbox("Exécution", keys, index=keys.index(active) if active in keys else 0,
                            format_func=lambda key: f"{read_json(directories[key] / 'status.json')['capture']} · {key[:8]}")
    path = directories[selected]
    status = read_json(path / "status.json")
    state = status["state"]
    child = st.session_state.get("active_worker") if selected == active else None
    if state in {"queued", "running"} and child is not None and child.poll() is not None:
        state = "error"
        status["phase"] = "Le processus s’est arrêté sans écrire son statut final."
    display = {"queued": st.info, "running": st.info, "done": st.success, "error": st.error}
    display[state](f"{STATES[state]} · {status['phase']}")
    if status.get("indexation") == "failed":
        st.warning("Import Elasticsearch en échec. Les rapports locaux sont disponibles.")
    metrics_path = path / "metrics.json"
    if metrics_path.is_file() and state == "done":
        metrics = read_json(metrics_path)
        if show_agents:
            st.dataframe([{"Agent": AGENTS[key][0], "État": "Terminé", "Temps cumulé (s)": seconds}
                          for key, seconds in metrics["node_seconds"].items()], hide_index=True, width="stretch")
        report = metrics["pipeline"]
        columns = st.columns(4)
        for column, (label, key) in zip(columns, [
            ("Événements lus", "read"), ("Incidents", "incidents"),
            ("Abstentions ML", "abstentions"), ("Rejets", "rejected")
        ], strict=True):
            column.metric(label, report[key])
        with st.expander("Métriques de l’exécution"):
            st.json(metrics)
    elif show_agents:
        st.caption("Le statut ci-dessus concerne le processus. Les durées par agent sont disponibles après clôture.")
    log = path / "execution.log"
    if log.is_file():
        with st.expander("Journal d’exécution"):
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 16_384))
                excerpt = stream.read().decode("utf-8", errors="replace")
            st.code(excerpt or "Le processus n’a encore rien écrit.")
