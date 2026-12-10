import pandas as pd
import streamlit as st

from frontend.components.layout import heading
from frontend.services.catalog import MODELS, read_json

heading("Machine Learning", "Résultats enregistrés au jour 3 sur les flux CICIDS2017.")
if not (MODELS / "evaluation.csv").is_file():
    st.info("Les résultats ML du jour 3 sont indisponibles.")
    st.stop()
names = {"dummy_10": "Référence bénigne", "rf_10": "Random Forest · 10", "rf_4": "Random Forest · 4",
         "if_10": "Isolation Forest · 10", "if_4": "Isolation Forest · 4"}
metrics = pd.read_csv(MODELS / "evaluation.csv")
metrics = metrics[metrics["subset"] == "all"]
available = [model for model in names if model in set(metrics["model"])]
model = st.selectbox("Modèle", available, index=min(1, len(available) - 1), format_func=names.get)
row = metrics[metrics["model"] == model].iloc[0]
threshold = read_json(MODELS / "manifest.json")["models"].get(model, {}).get("threshold")
if threshold is not None:
    st.caption(f"Seuil expérimental du jour 3 · {threshold:.6f}")
for column, (label, key) in zip(st.columns(4), [("Précision", "precision"), ("Rappel", "recall"),
                                                ("FPR", "fpr"), ("Précision moyenne", "average_precision")], strict=True):
    column.metric(label, f"{row[key]:.2%}".replace(".", ","), border=True)
matrix, categories, curves = st.tabs(["Matrice de confusion", "Catégories", "Courbes"])
with matrix:
    st.dataframe(pd.DataFrame({"Prédit bénin": [int(row.tn), int(row.fn)],
                               "Prédit intrusion": [int(row.fp), int(row.tp)]},
                              index=["Bénin réel", "Intrusion réelle"]), width="stretch")
    st.dataframe(metrics[["model", "accuracy", "balanced_accuracy", "f1", "roc_auc", "average_precision"]],
                 hide_index=True, width="stretch")
with categories:
    categories_path = MODELS / "category_recall.csv"
    if categories_path.is_file():
        data = pd.read_csv(categories_path)
        data = data[data["model"] == model]
        st.dataframe(data[["category", "rows", "detected", "recall"]], hide_index=True, width="stretch")
        st.bar_chart(data, x="category", y="recall", color="#31d6e8")
with curves:
    for filename in ("roc_pr_test.png", "isolation_scores.png", "rf_importance.png"):
        if (MODELS / filename).is_file():
            st.image(str(MODELS / filename), width="stretch")
st.info("L’inférence sur Zeek et Suricata reste en abstention. Les unités et la segmentation des flux "
        "doivent être validées contre CICFlowMeter sur des observations communes.")
st.caption("Le test du vendredi est tabulaire. Ses mesures décrivent les flux et dépendent des catégories observées.")
