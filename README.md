# Sentinel AI · Détection d’intrusions réseau

Sentinel AI est un projet de Master Data Science. Il regroupe les signaux réseau en incidents à examiner et rattache des preuves de plusieurs capteurs. Les quatre agents Python sont orchestrés par LangGraph. Streamlit sert à consulter les résultats et lancer une analyse locale. Elasticsearch et Kibana apportent une indexation et une vue SOC optionnelles.

## Démarrage sur un autre ordinateur

Pour consulter la démonstration, il suffit de Git, Conda, Python 3.11 et d’un navigateur. Les archives partagées et les modèles enregistrés sont inclus dans le dépôt. Pour analyser un nouveau CSV, ajouter un export CICIDS2017. Pour lire un PCAP avec les deux capteurs, préparer WSL2 et les outils Linux. Docker Desktop avec moteur Linux et Compose v2 est requis uniquement pour la pile Elastic.

```powershell
git clone https://github.com/lina-akhouzine/MultiSensor-Intrusion-Detection-Agent.git
cd MultiSensor-Intrusion-Detection-Agent
conda create -n intrusion_ai python=3.11 pip -y
conda activate intrusion_ai
python -m pip install -r requirements.txt
python -m pip check
python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
```

Ouvrir [Sentinel AI](http://127.0.0.1:8501). Sous Windows, `.` devant `start-frontend.ps1` lance aussi la console. Le script d’activation recherche Conda via l’environnement ou les dossiers usuels. Pour une installation personnalisée, définir `SENTINEL_CONDA_ROOT` vers le dossier qui contient le Python de base de Conda. Dans VS Code, sélectionner l’interpréteur de `intrusion_ai`. Les chemins de données relatifs partent de la racine du projet.

### WSL2, Zeek et Suricata

Dans PowerShell, installer Ubuntu WSL2 si nécessaire et vérifier la version de la distribution. [Documentation Microsoft](https://learn.microsoft.com/windows/wsl/install)

```powershell
wsl --install -d Ubuntu
wsl -l -v
```

Dans Ubuntu, installer Zeek et Suricata à partir de leurs paquets officiels, puis rendre les règles nécessaires au rejeu disponibles localement. Zeek doit être dans le PATH ou dans `/opt/zeek/bin`. Installer aussi `python3-yaml` et les utilitaires de base utilisés par le script (`bash`, `sha256sum`, `unzip`). Installer `wireshark-common` pour les contrôles Editcap et Capinfos, et `time` pour la mesure RSS. Les expériences publiées utilisent Zeek 8.0.12 et Suricata 8.0.8. [Installation Zeek](https://docs.zeek.org/en/current/install.html) · [Installation Suricata](https://docs.suricata.io/en/suricata-8.0.8/install.html)

```bash
sudo apt install python3-yaml unzip time wireshark-common
sudo suricata-update
/opt/zeek/bin/zeek --version  # ou zeek --version si le paquet est dans le PATH
suricata -V
```

Copier `.env.example` vers `.env` et renseigner `SENTINEL_WSL_DISTRO`, `SENTINEL_SURICATA_RULES` et `SENTINEL_SURICATA_CONFIG` si différents des valeurs fournies. Si la configuration d’origine est en lecture réservée, copier le profil et les règles dans un dossier Linux que l’utilisateur WSL peut lire, puis indiquer leurs chemins. Le frontend exécute les capteurs en lecture hors ligne. Une autre version ou un autre jeu de règles peut produire des résultats différents.

### Docker, Elasticsearch et Kibana

Activer le moteur Linux de Docker Desktop et son intégration WSL2. Depuis PowerShell, utiliser `docker info` et `docker compose version`, puis lancer `.` devant `start-elastic.ps1`. Les services écoutent sur 127.0.0.1. Le script génère des secrets propres à cette installation et exporte la CA Elasticsearch. Les nouveaux imports de Streamlit utilisent un préfixe distinct. Le dashboard historique se restaure depuis les objets Kibana fournis après restauration et import de ses propres journaux et archives. [Backend Docker WSL2](https://docs.docker.com/desktop/features/wsl/) · [Validation du jour 8](reports/validation_jour8.md)

### Données, modèles et contribution

Les modèles et transformeurs Joblib du jour 3 sont fournis avec leurs métriques et leur manifeste. Utiliser uniquement ces artefacts de confiance ou des artefacts reconstruits localement. Les archives compressées de `reports/demo` alimentent la console sans installer Docker, sans dataset et sans capturer du trafic. Elles conservent les comptages, signatures, gravités, protocoles et références de ligne. Les preuves originales avec adresses et identifiants natifs sont disponibles uniquement avec les fichiers historiques locaux. Les liens historiques vers `reports/output` nécessitent les sorties de référence.

Exécuter `python -m unittest discover -s tests -q` pour les tests unitaires. Les cas qui lisent les partitions CICIDS2017 préparées sont ignorés lorsque celles-ci sont absentes. L’intégration Elastic historique nécessite le lot du jour 8 et ses index, puis `python -m unittest discover -s tests/integration -v`. Créer une branche personnelle et ouvrir une Pull Request vers `main`. [Contribution Git](CONTRIBUTING.md) · [Fichiers à transférer ou reconstruire](reports/transfert_collaboratif.md)

## Architecture

### Démonstration du pipeline complet

Depuis l’environnement `intrusion_ai`, lancer un traitement borné sur la capture de développement du mardi. Choisir un nouveau dossier de sortie à chaque exécution.

```powershell
$capture = 'Tuesday-WorkingHours.pcap_ISCX'
python main.py --sensor cicids2017 `
    --input "data/raw/cicids2017/GeneratedLabelledFlows/$capture.csv" `
    --metadata "data/processed/cicids2017/correlation/$capture.parquet" `
    --offset 131072 --limit 16384 --batch-size 512 --family 10 `
    --output-dir reports/output/demo-mardi
```

La CLI affiche les compteurs et écrit `incidents.json` et `incidents.md`. La fenêtre vaut 60 secondes et le retard toléré vaut 120 secondes par défaut. Les deux valeurs se configurent avec `CORRELATION_WINDOW_SECONDS` et `CORRELATION_LATENESS_SECONDS`. Le rapport du jour 5 donne la reproduction sur les trois captures, le sens des métriques et les limites des conclusions. [Validation du jour 5](reports/validation_jour5.md)

### Rejeu hors ligne de deux capteurs

Le script `sensors/replay_day6.sh` exécute Zeek et Suricata sous Ubuntu WSL2 sur le même extrait, avec vérification des règles chargées. L’intégration hors ligne a été validée sur un pilote de cinq minutes et une fenêtre de développement de trente minutes. Sur cette dernière, LangGraph a regroupé **36 801 alertes natives en 3 989 incidents**, dont **3 126 avec contexte Zeek**. Les divergences entre les caractéristiques mesurées et l’absence de validation avec CICFlowMeter maintiennent l’abstention ML. [Mesures, rapports SOC et reproduction](reports/validation_jour6.md)

`python benchmark_day6.py` compare les cinq capacités de corrélation sur la tranche de développement du mercredi. `CORRELATION_MAX_GROUPS` fixe le nombre maximal de groupes ouverts. Le réglage de 8 192 a éliminé les clôtures anticipées sur cette tranche. Le défaut reste 512.

### Validation scientifique du jour 7

Les expériences du jour 7 séparent les diagnostics de checksum des autres alertes et comparent ce traitement à un rejeu de sensibilité hors ligne. La fenêtre reste de 60 secondes. Pour les essais de développement, le rapport propose 8 192 groupes et `CORRELATION_MAX_EVIDENCE=128`, avec une archive de références vers toutes les preuves. Le mapping futur et l’export NDJSON sont disponibles sans installer de service d’indexation. [Résultats, graphiques et reproduction](reports/validation_jour7.md)

### Elasticsearch et tableau de bord SOC

Avec Docker Desktop démarré, lancer `.\start-elastic.ps1`, puis `python -m storage.elastic_index` et `python -m dashboard.elastic_soc` depuis l’environnement `intrusion_ai`. Le dashboard s’ouvre sur [Kibana local](http://127.0.0.1:5601/app/dashboards#/view/ids-soc-jour8). L’import réutilise les exports et les journaux existants du jour 7. Le pipeline peut aussi indexer un nouvel export avec `--output-dir` et `--elastic-prefix`. [Démarrage, validation et démonstration du jour 8](reports/validation_jour8.md)

### Évaluation finale du jour 9

Sur la fenêtre tenue à part T+180–210 min du mercredi CICIDS2017, **23 539 alertes forment 3 259 incidents** et la réduction du volume de revue est de **86,15 %**. Hors checksum, **1 025 alertes forment 836 incidents**, soit **18,44 %** de réduction. Zeek apporte du contexte à 2 515 incidents de la vue globale. Les résultats finaux utilisent des index `ids-soc-jour9-*` et le tableau Kibana du jour 8 reste la vue de développement. [Validation du jour 9](reports/validation_jour9.md) · [Rapport académique et reproduction](reports/rapport_academique.md)

### Console Sentinel AI · Jour 10 A

Démarrer avec `.\start-frontend.ps1` ou avec `python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501` depuis `intrusion_ai`, puis ouvrir [la console locale](http://127.0.0.1:8501). L’application consulte les analyses existantes, lance le graphe sur les CSV, captures hors ligne et journaux autorisés, et donne accès aux preuves, résultats ML et rapports. L’indexation optionnelle utilise un préfixe dédié à chaque exécution. [Pages, limites et validation](reports/validation_frontend.md)

### Rôles des agents

| Étape | Rôle cible |
| --- | --- |
| Collecteur-Flux | Lire les journaux Zeek et Suricata et normaliser l’horodatage UTC, la provenance et les identifiants de flux. |
| Détecteur-AnomaliesML | Produire des signaux d’inférence avec Random Forest supervisé et Isolation Forest pour la détection d’anomalies. Conserver les alertes natives des capteurs pour la corrélation. |
| Corrélateur-Temporel | Regrouper les signaux du même flux ou d’une activité liée au sein d’une capture. Garder une mémoire bornée des fenêtres ouvertes entre les lots et conserver les preuves. |
| Rapporteur-SOC | Produire un rapport déterministe JSON et Markdown sur les suspicions à examiner, avec priorités, preuves, limites et recommandations de vérification. |

LangGraph exécute ces étapes dans l’ordre. Les adaptateurs sont dans `sensors/`, l’écriture des rapports dans `storage/` et les validations dans `reports/`. `notebooks/` accueille l’exploration et `models/` les travaux de modélisation.

## Téléchargement des données

1. **CICIDS2017**. Sur la page du Canadian Institute for Cybersecurity, cliquer sur **Download this dataset**, puis récupérer `MachineLearningCSV.zip` pour les modèles. Extraire les CSV dans `data/raw/cicids2017/MachineLearningCSV/`. Si les colonnes d’identification des flux sont nécessaires à la corrélation, consulter également `GeneratedLabelledFlows.zip`. Citer Sharafaldin, Lashkari et Ghorbani (ICISSP 2018). [Source officielle de l’Université du Nouveau-Brunswick](https://www.unb.ca/cic/datasets/ids-2017.html)
2. **UNSW-NB15**. Sur la page d’UNSW Research, ouvrir le lien **HERE** des fichiers sources. Récupérer `UNSW_NB15_training-set.csv` et `UNSW_NB15_testing-set.csv` et les placer dans `data/raw/unsw-nb15/`. Consulter le dictionnaire des variables pour les fichiers bruts et les références exigées pour l’usage académique sur la page officielle. [Source officielle d’UNSW Canberra](https://research.unsw.edu.au/projects/unsw-nb15-dataset)

Pour analyser l’export avec identifiants de flux, extraire ses CSV dans `data/raw/cicids2017/GeneratedLabelledFlows/`. Ouvrir les notebooks du jour 2 dans JupyterLab depuis l’environnement `intrusion_ai`.

Pour la corrélation, comparer des événements issus d’une même observation réseau. Évaluer les deux jeux indépendamment et vérifier la disponibilité des horodatages et identifiants avant d’utiliser leurs CSV pour reconstruire des incidents.

## Planning sur 10 jours

Les expériences ML du jour 3 réutilisent les partitions CICIDS2017 préparées au jour 2. Les notebooks 05 à 08 présentent les résultats sans relancer l’entraînement. Voir [le rapport de validation du jour 3](reports/validation_jour3.md) et `models/jour3/manifest.json`.

Pour reproduire l’expérience depuis `intrusion_ai`, lancer `python train_day3.py --output models/jour3_reproduction`. Le dossier cible doit être neuf. Pour charger un modèle local, utiliser `IntrusionPredictor` dans `intrusion_prediction.py` avec son dossier d’artefacts et le nom du modèle, par exemple `rf_10` ou `if_4`. Les quatre variables candidates conservent leurs conventions CICIDS2017.

| Jour | Livrable |
| --- | --- |
| 1 | Environnement Python 3.11, squelette des agents, graphe et tests de démarrage. |
| 2 | Téléchargement des CSV, contrôle des colonnes et des labels, définition du protocole d’évaluation. |
| 3 | Entraînement et évaluation des familles Random Forest et Isolation Forest sur CICIDS2017. |
| 4 | Collecteur et détecteur, schéma d’événements, adaptateurs et abstention ML. |
| 5 | Corrélation par fenêtres entre lots, priorités qualitatives et rapports SOC JSON et Markdown. |
| 6 | Vérification des adaptateurs sur de vrais journaux Zeek et Suricata, obtenus sur des observations autorisées. |
| 7 | Vérification de l’équivalence des mesures et de la corrélation sur une observation multi-capteurs commune. |
| 8 | Import Elasticsearch, vues et tableau de bord SOC dans Kibana. |
| 9 | Évaluation sur une fenêtre tenue à part, conservation des preuves, audit des annotations et rapport académique. |
| 10 | Tests de bout en bout, démonstration et rapport avec mesures réelles et limites. |
