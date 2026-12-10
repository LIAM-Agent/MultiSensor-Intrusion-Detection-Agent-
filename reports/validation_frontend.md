# Validation du frontend Sentinel AI · Jour 10 A

## Lancement

Depuis PowerShell, à la racine du projet.

```powershell
.\start-frontend.ps1
```

Ou depuis un terminal où `intrusion_ai` est activé.

```powershell
python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
```

Ouvrir [Sentinel AI](http://127.0.0.1:8501). Python 3.11.18, Streamlit 1.68.0 et pandas 3.1.1 étaient déjà installés et déclarés dans le projet. `pip check` est passé sans conflit. La configuration Streamlit fixe l’adresse de boucle locale. Aucune dépendance supplémentaire n’a été nécessaire.

## Architecture et écrans

| Écran | Comportement |
| --- | --- |
| Vue d’ensemble | KPI, chronologie, signatures, gravité et protocoles. Catalogue de rapports locaux du pilote, des fenêtres de développement et de la finale. Les exécutions Sentinel terminées rejoignent la liste. |
| Analyse réseau | CSV GeneratedLabelledFlows, rejeu PCAP/PCAPNG avec Zeek et Suricata, ou journaux EVE avec contexte Zeek facultatif. Réglage du lot, de la limite, de la capture, de la famille ML et de l’indexation. |
| Agents IA | Rôle des quatre nœuds, état réel du processus, journal, compteurs et temps cumulés par agent après clôture. |
| Incidents | Filtres par capture, période, gravité native, signature, IP source et destination, protocole, capteur, checksum et statut ML. Détails par incident, avec alertes, contexte Zeek et références de preuve. |
| Machine Learning | Résultats Random Forest et Isolation Forest du jour 3, matrices de confusion, catégories, courbes et seuils historiques. |
| Rapports | Aperçu et téléchargement des artefacts sélectionnés dans le catalogue, notamment JSON, Markdown, NDJSON, CSV, graphiques et rapport académique. |
| État système | Sondes Python, artefacts ML, Zeek, Suricata, Elasticsearch et Kibana. Lien vers le tableau Kibana du jour 8. |

`frontend/app.py` gère la navigation. `frontend/pages/` contient les écrans, `frontend/components/` le rendu partagé et `frontend/services/` le catalogue, les filtres, les sondes et le lancement des traitements. `frontend/assets/sentinel.css` et `.streamlit/config.toml` définissent le thème. Les archives historiques sont lues localement. L’exécution réutilise `run_source`, le graphe LangGraph, le contexte Zeek SQLite, l’extracteur existant, le script de rejeu et l’importeur Elastic.

## Exécution et limites

Le formulaire accepte des fichiers résolus dans `data/raw/cicids2017`, `GeneratedLabelledFlows`, `MachineLearningCSV` et `reports/output`. Le format est vérifié avant traitement. Le CSV nécessite notamment les colonnes Flow ID, Timestamp et Flow Duration. La métadonnée Parquet est utilisée automatiquement lorsque le fichier officiel correspondant et son identifiant exact sont sélectionnés. EVE doit contenir des événements `flow` ou `alert` et le contexte Zeek provient d’un `conn.log`. Un même identifiant rattache les deux journaux à la capture choisie.

Les sources sont plafonnées à 16 Gio. Pour un PCAP de plus de 1 Gio, sélectionner une fenêtre d’au plus 3 600 secondes. L’extraction lit le fichier pour conserver l’ordre et calculer sa provenance. Les deux capteurs reçoivent le même extrait. La limite d’événements s’applique **par journal à l’entrée du graphe**, après le rejeu. Une limite basse peut donc réduire la couverture du contexte Zeek. Les sorties sont dans `reports/output/sentinel/<id>/`. Chaque import utilise `ids-sentinel-<id>-*`. Les processus sont appelés avec des arguments séparés et un profil Suricata WSL2 existant. Le frontend ne demande aucun accès sudo. L’authentification Elastic et la vérification de sa CA passent par le client existant.

Les données d’historique restent consultables sans Elastic. La réduction hors checksum reprend l’expérience correspondante lorsqu’elle est disponible, avec une mention spécifique pour la projection du jour 8. Le filtre checksum de l’écran Incidents agit sur les groupes déjà construits. Le total obtenu peut donc différer de celui d’un passage de corrélation sans les diagnostics. Les analyses de journaux et de PCAP conservent l’abstention ML.

## Vérifications

| Essai réel | Résultat |
| --- | --- |
| CSV du mardi, famille 4 | 128 lignes valides, 252 scores et 5 incidents. |
| Journaux existants avec Elastic délibérément inaccessible | 128 événements EVE valides, 40 incidents et 128 abstentions. Échec d’indexation visible et rapports locaux disponibles. |
| Extrait passif de 30 secondes réanalysé sous WSL2 | 10 234 paquets rejoués. Graphe limité à 128 événements EVE, 26 incidents, 128 abstentions et zéro prédiction. Import réel de 26 incidents, 128 alertes et 133 références sous un préfixe Sentinel dédié. |
| Soumission du formulaire avec AppTest | Nouveau processus lancé et terminé avec 32 événements lus, 64 scores et 3 incidents. |
| Serveur Streamlit | Réponse HTTP 200 sur `/_stcore/health`, écoute locale sur 8501. |
| Rendu navigateur | Vue d’ensemble du jour 9, cartes KPI et affichage étroit vérifiés. Navigation vers Incidents et Rapports, filtre checksum et onglet Contexte Zeek vérifiés. |
| Téléchargement | Réponse HTTP 200 et contenu du rapport académique identique octet pour octet au fichier source. |

La suite comprend les 59 tests unitaires existants et 5 tests frontend. Un test historique comparait deux scores Random Forest par égalité bit à bit. Une différence d’environ 2 × 10⁻¹⁸ a été observée. Le test vérifie maintenant les métadonnées, les seuils et les décisions à l’identique, avec une tolérance à 14 décimales pour la valeur flottante. Les modèles, les seuils et le moteur gardent leur comportement. Les deux tests d’intégration Elastic vérifient les services et les artefacts historiques du jour 8.

```powershell
python -m unittest discover -s tests -q
python -m unittest discover -s tests/integration -v
```

Le navigateur sert à vérifier le rendu et les interactions. AppTest teste les composants Streamlit et les filtres. Les essais de traitement utilisent les véritables exécutables et fichiers locaux. [Documentation Streamlit](https://docs.streamlit.io/develop/concepts/app-testing/cheat-sheet)

**Résultat final.** 64 tests unitaires et frontend ainsi que 2 tests d’intégration réussis. Le frontend local est disponible sur le port 8501.
