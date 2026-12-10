# Validation du jour 8 · Elasticsearch et Kibana

## Audit de la machine et des sources

Windows dispose d’environ 31,7 Gio de RAM et le moteur Docker Linux de 15,5 Gio. Le lecteur C: disposait de 73,2 Gio libres avant le déploiement. Docker Engine 29.2.0 et Compose v5.0.2 répondent. Ubuntu et docker-desktop fonctionnent sous WSL2. Les ports 9200 et 5601 étaient libres avant le démarrage. Aucun réglage système n’a été nécessaire.

L’import réutilise `dev-128.incidents.ndjson`, `dev-128.proofs.ndjson`, le mapping strict du jour 7, la fonction `storage.incident_index.stable_id` et le classificateur checksum existant. Les lignes EVE référencées et les empreintes des deux journaux vérifient la provenance et fournissent la signature, la gravité native, les adresses IP et le protocole. Le lot est la fenêtre de développement CICIDS2017 du mercredi, avec le réglage à 128 preuves et tous les types d’alertes.

## Démarrage local

Depuis PowerShell, à la racine du projet, avec Docker Desktop démarré :

```powershell
. .\activate-intrusion.ps1
.\start-elastic.ps1
docker compose --env-file .env.elastic ps
python -m storage.elastic_index --validate-only
python -m storage.elastic_index
python -m storage.elastic_index
python -m dashboard.elastic_soc
python -m unittest discover -s tests/integration -v
```

Les deux services utilisent la version **9.6.0**, avec 2 Gio de mémoire maximale chacun et des volumes nommés. Le script génère trois secrets aléatoires dans `.env.elastic`, ignoré par Git. Il conserve ce fichier pour les démarrages suivants et récupère la CA publique dans `.env.elastic-ca.crt`. Elasticsearch impose l’authentification et le client Python vérifie le certificat TLS. Kibana utilise le compte interne `kibana_system` avec TLS jusqu’à Elasticsearch. La connexion du navigateur à Kibana est en HTTP sur la boucle locale. Les ports publiés se limitent à `127.0.0.1:9200` et `127.0.0.1:5601`. Pour mettre la pile en pause tout en conservant les volumes, utiliser `docker compose --env-file .env.elastic stop`.

Références : [Compose Elastic](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose) · [Kibana sous Docker](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-kibana-with-docker) · [API Dashboards](https://www.elastic.co/docs/api/kibana/operation/operation-upsert-dashboard).

## Architecture et contrats

```text
Exports du jour 7 + journaux locaux → projection et validation → Bulk Elasticsearch → Data Views et dashboard Kibana
Graphe LangGraph → rapports JSON et Markdown + export NDJSON optionnel → même importeur
```

| Index | Clé Elasticsearch | Contenu attendu d’après les sources |
| --- | --- | ---: |
| `ids-soc-incidents-v1` | `incident_id` du jour 7 | 3 801 |
| `ids-soc-alertes-v1` | `proof_id` d’une alerte Suricata native | 36 801 |
| `ids-soc-preuves-v1` | SHA-256 stable du couple `incident_id` et `proof_id` | 40 154 |

Une même observation Zeek peut enrichir plusieurs incidents. L’index des preuves représente ces rattachements séparément et conserve le `proof_id` d’origine sur chaque document.

Les champs du mapping d’incident du jour 7 sont conservés. La projection étend le contrat avec les champs réseau typés, l’indicateur à deux capteurs et le nombre d’alertes natives par incident. Les preuves gardent le capteur, le journal, son SHA-256, la ligne, l’identifiant natif, le type, le rattachement et le motif d’abstention. Le timestamp des alertes vient de l’événement EVE. Pour les autres preuves, le champ de filtrage temporel est celui de l’incident. Le journal référencé conserve l’heure d’origine.

La projection contrôle les empreintes et les pointeurs avant l’écriture. L’import valide les types, rejette les identifiants en double dans la source, écrit par lots de 500 et contrôle chaque résultat Bulk. Les erreurs transitoires sont réessayées. Une erreur persistante est visible et un import interrompu peut être relancé avec le même préfixe. La reprise rejoue les lots et remplace les documents de même ID. Utiliser un préfixe distinct pour chaque jeu de documents afin de conserver des comptages interprétables. Les trois index sont rafraîchis puis comparés aux nombres de documents attendus.

## Démonstration SOC

Ouvrir [le dashboard local](http://127.0.0.1:5601/app/dashboards#/view/ids-soc-jour8). Se connecter avec `elastic` et le mot de passe de `.env.elastic`. Le dashboard enregistre une plage absolue correspondant aux événements de 2017. Pour la modifier, utiliser le sélecteur de dates en haut à droite. Les contrôles en haut filtrent la capture, la signature, la gravité native et les capteurs présents parmi les preuves.

Les 13 panneaux configurés couvrent les compteurs, le gain de volume, l’enrichissement à deux capteurs, la série temporelle, les signatures, les gravités, les IP sources et destinations, les protocoles, le checksum, le statut ML et le détail des incidents récents. Les trois Data Views servent aussi à ouvrir les documents dans Discover. Chercher un `incident_id` dans la vue des preuves pour retrouver le journal et la ligne d’origine.

Les requêtes du dashboard renvoient **89,67 %** de réduction du volume de revue selon `1 − 3 801 / 36 801` et **2 952 incidents** avec contexte des deux capteurs. Les **36 801 alertes** comprennent **35 413 diagnostics checksum**, **1 283 autres événements du moteur Suricata** et **105 autres alertes IDS**. Les **3 801 incidents** affichent le statut ML `abstained`.

Le panneau de réduction calcule son ratio sur les incidents sélectionnés et leurs alertes rattachées. Les distributions des alertes se fondent sur l’heure et les attributs de chaque alerte, tandis que les incidents ont leur propre heure de début et peuvent porter plusieurs signatures ou gravités. Le ratio décrit la charge de revue des documents. L’évaluation des faux positifs exige une vérité terrain au niveau des incidents. Les priorités sont heuristiques.

[L’export NDJSON](../dashboard/soc-jour8.ndjson) contient le dashboard et ses trois Data Views. Pour le restaurer sur une autre instance Kibana 9.6.0, importer les données dans Elasticsearch, puis ouvrir **Stack Management → Saved Objects → Import** et sélectionner le fichier. Le tableau de bord est aussi reproductible via `python -m dashboard.elastic_soc`. Si le fichier d’export existe déjà, utiliser `--export` avec un nouveau chemin.

## Appel depuis LangGraph

Ajouter `--output-dir <nouveau-dossier> --elastic-prefix <prefixe-dedie>` à un appel à `main.py` sur une source locale. Les rapports restent dans ce dossier, avec `elastic.incidents.ndjson` et `elastic.proofs.ndjson`. La connexion est ouverte après la fermeture des rapports. Si l’indexation échoue, le résumé affiche `elastic.status=failed` avec l’erreur et le préfixe de chemin de l’export. La reprise utilise `python -m storage.elastic_index --export <nouveau-dossier>/elastic --prefix <prefixe-dedie>`. L’option est désactivée par défaut.

## Résultats des vérifications

- **Services réels.** Elasticsearch 9.6.0 joignable par HTTPS avec vérification de la CA et Kibana 9.6.0 disponible sur la boucle locale.
- **Double import réel.** Les deux imports ont donné exactement **3 801 incidents, 36 801 alertes et 40 154 références de preuve**. Les réponses Bulk et les requêtes de comptage ont confirmé l’écriture et la stabilité des totaux.
- **Kibana.** Trois Data Views et 13 panneaux enregistrés. Les 13 requêtes ES|QL ont renvoyé des résultats sur le lot réel. Le fichier NDJSON a été exporté depuis Kibana. La vérification a été effectuée par API.
- **LangGraph réel.** Une tranche de 128 alertes a produit 37 incidents, 128 alertes indexées, 128 références de preuve et les deux rapports locaux. Les 128 décisions ML étaient des abstentions. Les trois index de cet essai utilisent le préfixe séparé `ids-jour8-fumee`.
- **Panne et reprise réelles.** Avec `ELASTIC_URL=https://127.0.0.1:1`, la connexion a été refusée. LangGraph a terminé avec les rapports JSON et Markdown et les deux exports NDJSON. La relance de l’import depuis ces exports vers le port normal a indexé 9 incidents, 16 alertes et 16 références.
- **Tests.** 52 tests existants et 6 tests unitaires du jour 8 réussis avec `python -m unittest discover -s tests -q`. Deux tests d’intégration réussis avec `python -m unittest discover -s tests/integration -v`. Les tests d’intégration vérifient les services, les totaux, les Data Views et les requêtes du dashboard.

## Fichiers du jour 8

- Déploiement local dans `docker-compose.yml` et `start-elastic.ps1`.
- Import et intégration dans `storage/elastic_index.py` et `main.py`.
- Provisionnement et export dans `dashboard/elastic_soc.py` et `dashboard/soc-jour8.ndjson`.
- Vérifications dans `tests/test_day8.py` et `tests/integration/test_elastic_stack.py`.
- Documentation dans `README.md` et ce rapport.

**Statut.** Jour 8 validé sur la pile locale et le lot réel du jour 7.
