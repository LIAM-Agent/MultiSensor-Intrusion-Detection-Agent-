import mimetypes
import re

import streamlit as st

from frontend.components.data import selection
from frontend.components.layout import heading
from frontend.services.catalog import DEMO, reports

heading("Rapports", "Consulter ou télécharger les artefacts générés par le projet.")
analysis = selection()
options = reports(analysis)
if not options:
    st.info("Aucun rapport disponible.")
    st.stop()
label = st.selectbox("Document", list(options))
path = options[label]
download_mime = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
st.download_button("Télécharger", data=path.read_bytes, file_name=path.name, mime=download_mime,
                   icon=":material/download:")
st.caption(f"{path.name} · {path.stat().st_size / 1024:,.1f} Kio")
if path.suffix == ".png":
    st.image(str(path), width="stretch")
elif path.name == "incidents.json.gz":
    st.info("Archive JSON compressée. Décompressez le fichier téléchargé pour consulter les lignes.")
else:
    with path.open("rb") as stream:
        excerpt = stream.read(80 * 1024).decode("utf-8", errors="replace")
    if path.suffix == ".md":
        # Les fichiers locaux restent accessibles via le catalogue, sans répertoire statique public.
        excerpt = re.sub(r"(?<!!)\[([^\]]+)\]\((?!https?://|#)[^)]+\)", r"\1", excerpt)
        position = 0
        public_figures = {entry for entry in options.values() if entry.suffix == ".png"}
        public_figures |= {(DEMO / "figures" / entry.name).resolve() for entry in public_figures}
        for figure in re.finditer(r"!\[([^\]]*)\]\(([^)]+)\)", excerpt):
            st.markdown(excerpt[position:figure.start()], unsafe_allow_html=False)
            candidate = (path.parent / figure[2]).resolve()
            if candidate in public_figures and candidate.is_file():
                st.image(str(candidate), caption=figure[1], width="stretch")
            else:
                st.caption(figure[1])
            position = figure.end()
        st.markdown(excerpt[position:], unsafe_allow_html=False)
    else:
        st.code(excerpt, language="json" if path.suffix in {".json", ".ndjson"} else "text", height=440)
    if path.stat().st_size > 80 * 1024:
        st.caption("Aperçu limité à 80 Kio. Le téléchargement contient le fichier complet.")
