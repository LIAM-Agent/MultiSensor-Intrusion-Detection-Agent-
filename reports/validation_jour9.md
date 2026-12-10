# Validation du jour 9 · évaluation finale

Le [rapport académique](rapport_academique.md) présente la méthodologie, les modèles du jour 3, la discussion, la bibliographie et les commandes de reproduction. Cette fiche consigne les contrôles techniques et les résultats de l’expérience finale.

## Audit et paramètres figés

Les jours 1 à 8 ont été revus à partir du README et des rapports disponibles. Le jour 1 est documenté par le README et le test de démarrage. L’environnement `intrusion_ai` utilise Python 3.11.18. Zeek 8.0.12 et Suricata 8.0.8 sont présents dans Ubuntu WSL2. Les conteneurs Elasticsearch et Kibana 9.6.0 ont répondu aux tests d’intégration.

La tranche finale T+180–210 min a été fixée avant les comparaisons A/B/C. La présélection à T+120 a été écartée en auditant les horaires du lot tabulaire du jour 5, qui pouvait recouvrir le début sous l’hypothèse UTC−3. L’extrait final couvre le 5 juillet 2017, de 14:42:42.084372 à 15:12:42.084372 UTC. Le fichier original correspond au SHA-256 déclaré au jour 6.

| Paramètre | Valeur |
| --- | ---: |
| Fenêtre | 60 s |
| Retard toléré | 120 s |
| Groupes ouverts | 8 192 |
| Preuves par groupe avant enrichissement | 128 |
| Taille de lot | 512 |
| Règles Suricata | 53 700 |

Le plafond de preuves de corrélation a été repris du jour 7 et resté fixe. Les seuils et artefacts du jour 3 ont été archivés sous forme de paramètres et SHA-256. Le script vérifie leur identité avant l’évaluation. [Protocole](protocole_jour9.json) · [Modèles et paramètres figés](output/jour9/final/modeles-figes.json) · [Extrait](output/jour9/final/extraits/wednesday-t180-t210.json) · [Rejeu](output/jour9/final/rejeu/replay.json)

L’extrait final contient **350 540 paquets** et conserve 87 inversions adjacentes d’horodatage. Son SHA-256 est `0312c355f5000af4a4e4c77754fb2a3bda293ae8f8686b7f7b81beb74ca5daeb`. Le dossier de présélection du niveau supérieur reste exclu des résultats. [Audit de la fenêtre de développement tabulaire](output/jour9/final/audit-selection.json)

## Contrôles et séparation des expériences

A compte les lignes EVE natives. B passe par les quatre agents LangGraph sur Suricata. C utilise les mêmes agents et ajoute le contexte Zeek sans modifier la composition des groupes. Les vues globale et hors checksum utilisent le même journal EVE. Pour chaque variante corrélée, le multiensemble des lignes d’alertes dans les preuves est comparé à l’inventaire attendu.

D est non évaluée. Le rapprochement Zeek–Suricata décrit des écarts de mesure et ne fournit pas une preuve d’équivalence avec CICFlowMeter. Le taux de faux positifs, le rappel et la précision au niveau incident restent indéterminés faute de vérité terrain d’incidents. Les résultats ML historiques sont établis au niveau des flux sur le vendredi.

## Résultats et performances

| Vue | A · alertes | B · incidents | C · incidents | C · avec Zeek | Réduction B et C |
| --- | ---: | ---: | ---: | ---: | ---: |
| Globale | 23 539 | 3 259 | 3 259 | 2 515 | 86,15 % |
| Hors checksum | 1 025 | 836 | 836 | 311 | 18,44 % |

Les comptes EVE se répartissent en **22 514 checksums**, **929 autres événements du moteur** et **96 autres alertes IDS**. Toutes les alertes natives sont conservées dans les preuves globales. Les variantes B et C ont les mêmes ensembles d’identifiants d’incidents. La limite de preuves a provoqué 37 clôtures dans la vue globale et aucune hors checksum. Aucun groupe n’a été fermé par saturation des groupes ou des horloges. Le traitement a enregistré 42 206 abstentions par passage Suricata et 19 833 pour Zeek, avec zéro prédiction et zéro rejet.

Le rejeu Zeek a pris **11,18 s**, celui de Suricata **33,80 s**. Les passages LangGraph globaux ont pris **41,50 s** en B et **40,76 s** en C. Le RSS maximal de C, échantillonné à 20 ms, est **234,90 Mio**. L’indexation globale a pris **16,26 s**, puis **12,33 s**. La méthode de mesure, les temps par agent et les limites d’interprétation figurent dans le rapport académique.

| Index finaux | Documents à chacun des deux imports |
| --- | ---: |
| `ids-soc-jour9-incidents-v1` | 3 259 |
| `ids-soc-jour9-alertes-v1` | 23 539 |
| `ids-soc-jour9-preuves-v1` | 26 179 |

Sous l’hypothèse UTC−3, la jointure exploratoire trouve **15 290 candidats uniques, 3 224 ambigus et 153 absents** sur **18 667 flux**. Parmi les **3 259 incidents**, **1 681** ont un candidat unique pour chaque alerte. Ces comptes décrivent la couverture du rapprochement. [Audit des annotations](output/jour9/final/analyse/annotations.json)

## Fichiers et reproduction

Les **60 tests existants** ont réussi. Après ajout d’un test ciblé sur l’exclusion des checksums, la suite compte **59 tests unitaires** et **2 tests d’intégration**, tous réussis. Les deux tests réels ont revérifié Elasticsearch, Kibana, les totaux et les requêtes du tableau du jour 8 après le double import du jour 9.

La seconde exécution LangGraph sur les mêmes journaux a produit **huit exports NDJSON et un inventaire EVE identiques octet pour octet**, contrôlés par SHA-256. La comparaison valide le calcul sur des entrées figées. [Manifeste de reproduction](output/jour9/final/reproduction/reproductibilite.json)

- `evaluate_day9.py` orchestre le gel, l’évaluation, la comparaison des empreintes et l’indexation.
- `summaries_day9.py` produit les figures et l’audit de couverture des annotations.
- `sensors/replay_day6.sh` accepte une instrumentation RSS facultative. `orchestration/graph.py` accepte une instrumentation facultative des temps des nœuds.
- `tests/test_day9.py` vérifie que l’exclusion des checksums du comptage laisse les observations et l’abstention disponibles.
- [Tableau CSV des variantes](output/jour9/final/evaluation/comparaison.csv) · [Métriques JSON](output/jour9/final/evaluation/metrics.json) · [Inventaire des alertes originales](output/jour9/final/evaluation/native-alert-lines.json)
- [Audit des annotations](output/jour9/final/analyse/annotations.json) · [Écarts entre capteurs](output/jour9/final/compatibilite/ecarts-ml.json)
- [Vérification des empreintes](output/jour9/final/reproduction/reproductibilite.json) · [Vérification des deux imports](output/jour9/final/evaluation/indexation.json)
- [Annexe des commandes](rapport_academique.md#annexes--commandes-de-reproduction)

**Statut final.** Jour 9 validé pour l’évaluation hors ligne, la conservation des preuves et l’indexation de la fenêtre finale. La variante ML sur capteurs et les métriques de détection à l’échelle incident restent ouvertes.
