# Sentinel AI

Prototype de Master Data Science pour transformer des observations réseau en incidents à examiner. [Reprendre le projet](HANDOVER.md) · [Travaux restants](ROADMAP.md)

## Architecture et dépôt

```mermaid
flowchart LR
  A["CSV CICIDS2017 ou journaux Zeek et Suricata"] --> B["Collecter et normaliser"]
  B --> C["Détecter ou s'abstenir"]
  C --> D["Corréler et clôturer"]
  D --> E["Produire les preuves SOC"]
  E --> F["Streamlit et exports"]
  E --> G["Elasticsearch et Kibana, optionnels"]
```

LangGraph exécute les quatre étapes dans un processus Python. Les adaptateurs gardent la provenance des événements. Le détecteur peut utiliser Random Forest et Isolation Forest sur des caractéristiques CICIDS2017 compatibles. Les autres flux peuvent entraîner une abstention tout en conservant les alertes natives. Le corrélateur maintient un état borné entre lots. Les rapports JSON et Markdown alimentent la consultation locale.

| Emplacement | Contenu |
| --- | --- |
| `main.py`, `config.py`, `orchestration/`, `agents/` | CLI, paramètres, graphe, détection, incidents et rapports |
| `sensors/`, `sensor_day6.py`, `pcap_excerpt_day6.py` | Entrées CSV/JSON, normalisation, contexte et rejeu PCAP hors ligne |
| `storage/`, `dashboard/`, `frontend/` | Persistance des rapports, indexation, dashboard et console Streamlit |
| `prepare_day2.py`, `train_day3.py`, `evaluate_day7.py`, `evaluate_day9.py`, `notebooks/`, `models/` | Préparation, entraînement, évaluation et modèles |
| `ci/`, `tests/`, `reports/` | Verrou, recettes, preuves historiques et démonstrations versionnées |

## Installer sur Ubuntu 24.04 x86-64 ou WSL2

Utiliser Bash dans le système de fichiers Linux et un CPython 3.11 de confiance avec `venv` et pip. La reprise a été testée sous WSL2 avec CPython 3.11.18. Le verrou vise Linux x86-64; voir la procédure distincte pour reproduire exactement le bootstrap CI. [CI verrouillée](ci/README.md)

```bash
git clone https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-.git sentinel-ai
cd sentinel-ai
git rev-parse HEAD
python3.11 -VV
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --only-binary=:all: --require-hashes --no-deps -r ci/locks/linux-x86_64-py311.lock
python -m pip check
```

## Démarrer et tester

Lancer le graphe à vide avec `python -B main.py`. Pour consulter les données de démonstration incluses, lancer la console puis ouvrir `http://127.0.0.1:8501`.

```bash
python -m streamlit run frontend/app.py --server.address 127.0.0.1 --server.port 8501
```

Depuis la racine avec le venv actif, exécuter la recette contrôlée dans un shell Bash. Elle inclut un rejeu synthétique de deux journaux, sans données externes ni services Elastic.

```bash
set -e
export PYTHONDONTWRITEBYTECODE=1
evidence=$(mktemp -d)
mkdir "$evidence/raw" "$evidence/unit"
python -B -m unittest discover -s ci/tests -v
python -I -B ci/runtime_smoke.py "$evidence/runtime-smoke.json" "$evidence/raw"
python -I -B ci/unit_tests.py run "$evidence/raw"
python -I -B ci/unit_tests.py passed "$evidence/raw" "$evidence/unit" "$evidence/unit.md"
python -I -B ci/offline_acceptance.py "$evidence/raw" "$evidence/offline-acceptance.json"
python -B main.py
printf 'Preuves locales: %s\n' "$evidence"
```

En cas d'échec, garder le checkpoint et suivre la [finalisation CI](ci/README.md). Pour les profils optionnels, utiliser des entrées approuvées et des instances dédiées.

- **Capteurs.** La recette historique utilise Zeek 8.0.12 et Suricata 8.0.8, avec identité des binaires, règles et captures à relever avant le rejeu. Sous WSL2, vérifier la distribution avec `wsl -l -v` et adapter les variables de [.env.example](.env.example) dans un fichier `.env` local. Les utilitaires, commandes et jeux historiques sont dans la [recette capteurs](reports/validation_jour6.md).
- **Elastic/Kibana.** Pour le profil Windows avec moteur Docker Linux, vérifier `docker info` et `docker compose version`, puis suivre la [recette d’intégration](reports/validation_jour8.md). Elle décrit la configuration locale, les étapes TLS, l'import et le tableau de bord. Lancer `python -B -m unittest discover -s tests/integration -v` après préparation de la pile, de ses index et de sa CA.
- **Données et modèles.** Les archives de démonstration sont incluses. Les données brutes autorisées, les sorties historiques et les partitions préparées sont à fournir ou reconstruire. [Préparer les données](reports/validation_jour2.md) · [Reproduire les modèles](reports/validation_jour3.md) · [Protocole final](reports/validation_jour9.md)

## Contribuer

Configurer l’identité Git et son propre accès GitHub. Partir de `origin/main` du dépôt officiel sur une branche dédiée. Consulter [AGENTS.md](AGENTS.md) pour la vérification et le workflow de PR, et [SECURITY.md](SECURITY.md) pour les données et les signalements.
