# Corrélation d’alertes pour la détection d’intrusions réseau

**Projet de Master Data Science · Rapport d’évaluation, jour 9**

## Résumé

Ce travail évalue un pipeline LangGraph qui regroupe les alertes Suricata et rattache des connexions Zeek aux incidents. Sur une tranche tenue à part du mercredi CICIDS2017, 23 539 alertes ont été regroupées en 3 259 unités de revue, soit une réduction de 86,15 %. Hors diagnostics checksum, la réduction atteint 18,44 %. L’enrichissement documente 2 515 incidents de la vue globale. Toutes les alertes originales sont conservées. La précision, le rappel et le taux de faux positifs au niveau incident restent indéterminés en l’absence d’annotations fiables à cette granularité. Les résultats de Random Forest et Isolation Forest sont rapportés séparément sur les flux tabulaires du test du vendredi.

## Introduction et problématique

Un IDS réseau signale des événements à partir du trafic qu’il observe. Un même épisode peut déclencher plusieurs règles ou plusieurs occurrences d’une règle. La file d’alertes brutes devient alors difficile à examiner. Ce projet étudie dans quelle mesure une corrélation temporelle peut réduire cette file tout en gardant la provenance des alertes, et ce que les journaux d’un second capteur apportent à la revue d’un incident.

L’objectif principal est de quantifier la variation des unités à examiner sur une fenêtre distincte de celle ayant servi au réglage du corrélateur. Les objectifs secondaires sont la conservation exacte des alertes, la mesure de la couverture du contexte Zeek, la caractérisation des diagnostics checksum et la reproductibilité jusqu’à l’indexation. L’étude sépare l’expérience de classification sur CSV de l’expérience de corrélation sur journaux.

## État de l’art

La détection par signatures utilise des règles identifiant des caractéristiques de trafic ou de protocole. Elle produit des événements interprétables dont la couverture dépend des règles et de la visibilité du capteur. L’analyse de connexions apporte un contexte réseau distinct, utile pour examiner les preuves. Les techniques supervisées nécessitent des exemples annotés. Random Forest agrège des arbres construits à partir d’échantillons et de sous-ensembles de variables [1]. Isolation Forest isole les observations dans des arbres aléatoires et utilise la longueur des chemins pour mesurer leur caractère atypique [2]. Une anomalie statistique peut correspondre à plusieurs causes.

CICIDS2017 associe des captures à des exports de flux annotés [3]. L’audit d’Engelen, Rimmer et Joosen documente des problèmes de collecte, de construction des flux et d’annotation [4]. La qualité du rapprochement entre exports constitue donc une question empirique, au même titre que la performance prédictive. Le protocole de ce projet réserve des captures à la validation et au test des modèles, puis traite séparément la question du rattachement des alertes aux lignes de métadonnées.

## Jeux de données et prétraitement

L’entraînement du jour 3 utilise uniquement **CICIDS2017 MachineLearningCSV**. Les colonnes ont été normalisées, le label `BENIGN` encodé en 0 et les autres catégories en 1. Les adresses, ports, identifiants et horodatages sont exclus des variables des modèles. L’imputation médiane est ajustée sur l’entraînement, puis appliquée aux autres partitions. Le découpage par captures complète le contrôle des signatures numériques récurrentes.

| Partition | Captures | Flux | Trafic bénin | Intrusions |
| --- | --- | ---: | ---: | ---: |
| Entraînement | Lundi, mercredi, jeudi | 1 681 589 | 1 426 701 | 254 888 |
| Validation | Mardi | 445 909 | 432 074 | 13 835 |
| Test | Vendredi | 703 245 | 414 322 | 288 923 |

**GeneratedLabelledFlows** fournit les identifiants et horaires locaux utiles au rapprochement exploratoire. Son ordre de lignes et sa segmentation diffèrent suffisamment de MachineLearningCSV pour écarter un alignement par position. Le PCAP du mercredi sert à l’expérience de capteurs. Le mercredi étant déjà inclus dans l’entraînement tabulaire, son extrait est tenu à part pour l’évaluation du **corrélateur**, à l’intérieur de la même capture et du même benchmark. **UNSW-NB15** [5] demeure un corpus de validation externe envisagé. Les CSV officiels nécessaires à cette expérience étaient absents lors du protocole du jour 2.

## Modèles Machine Learning

La famille à dix variables emploie les mesures CICFlowMeter retenues au jour 2. La famille à quatre variables utilise la durée, les paquets aller, les paquets retour et le débit de paquets, selon les conventions du même extracteur. Le jour 3 a comparé différentes stratégies Random Forest de gestion du déséquilibre et a entraîné Isolation Forest sur les exemples bénins. Le choix des seuils s’est effectué sur mardi selon le rappel avec un budget de faux positifs de 1 % et un départage documenté. La graine est 42. Les seuils et artefacts du jour 3 sont consignés avec leurs empreintes dans le [manifeste des modèles figés](output/jour9/final/modeles-figes.json).

Les seuils figés valent **0,763263** pour RF-10, **0,506027** pour RF-4, **0,849530** pour IF-10 et **0,865944** pour IF-4, arrondis à six décimales. Random Forest compare le score de la classe intrusion au seuil. Isolation Forest utilise `−score_samples` pour que les valeurs supérieures traduisent un caractère plus atypique. Aucun de ces scores n’a fait l’objet d’une validation de calibration dans le projet.

### Classification des flux sur le test du vendredi

Les métriques viennent des CSV du jour 3. VN et FP constituent la ligne réelle bénigne de la matrice de confusion. FN et VP constituent la ligne réelle intrusion. AP désigne la précision moyenne sur la courbe précision-rappel. La précision de la baseline sans positif prédit est reportée à zéro par convention.

| Modèle | Précision | Rappel | FPR | F1 | ROC-AUC | AP | VN | FP | FN | VP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline bénigne | 0,00 % | 0,00 % | 0,00 % | 0,00 % | 0,500 | 0,411 | 414 322 | 0 | 288 923 | 0 |
| Random Forest 10 | 99,01 % | 28,06 % | 0,195 % | 43,72 % | 0,773 | 0,756 | 413 514 | 808 | 207 860 | 81 063 |
| Random Forest 4 | 82,77 % | 11,86 % | 1,722 % | 20,75 % | 0,757 | 0,634 | 407 189 | 7 133 | 254 647 | 34 276 |
| Isolation Forest 10 | 0,00 % | 0,00 % | 0,00145 % | 0,00 % | 0,663 | 0,480 | 414 316 | 6 | 288 923 | 0 |
| Isolation Forest 4 | 0,00 % | 0,00 % | 0,00 % | 0,00 % | 0,608 | 0,436 | 414 322 | 0 | 288 923 | 0 |

| Catégorie du test | Effectif | RF-10 détectés | RF-4 détectés | IF-10 / IF-4 détectés |
| --- | ---: | ---: | ---: | ---: |
| Bot | 1 966 | 0 | 0 | 0 / 0 |
| DDoS | 128 027 | 80 950 (63,23 %) | 34 206 (26,72 %) | 0 / 0 |
| PortScan | 158 930 | 113 (0,071 %) | 70 (0,044 %) | 0 / 0 |

RF-10 concentre son rappel sur DDoS. RF-4 dépasse sur le vendredi le budget de FPR utilisé sur mardi, ce qui illustre le changement de distribution. Les deux modèles Isolation Forest classent certaines observations par score, mais leurs seuils conservés ne détectent aucune intrusion sur ce test. Les catégories inédites ici le sont relativement au train, au sein d’un benchmark connu. Une mesure externe, une calibration et une évaluation dans un autre contexte seraient nécessaires pour établir la transférabilité. [Validation du jour 3](validation_jour3.md) · [Métriques détaillées](../models/jour3/evaluation.csv) · [Résultats par catégorie](../models/jour3/category_recall.csv)

![Matrices de confusion du test tabulaire](demo/figures/matrices-jour3.png)

## Architecture générale et orchestration

```text
PCAP → Zeek conn.log
     → Suricata EVE (flow, alert)
                    ↓
     Collecteur → Détecteur → Corrélateur → Rapporteur
                                  ↑                ↓
                     contexte Zeek SQLite     JSON, Markdown et NDJSON
                                                   ↓
                                           Elasticsearch → Kibana
```

| Agent LangGraph | Responsabilité |
| --- | --- |
| Collecteur-Flux | Normalise le schéma, les temps, les quintuplets et la provenance. Rend explicites les champs manquants et les rejets. |
| Détecteur-AnomaliesML | Conserve les signaux natifs. Applique les modèles lorsque la source et les variables sont compatibles. Produit une abstention motivée dans les autres cas. |
| Corrélateur-Temporel | Maintient des groupes entre lots, fenêtre et watermark. Préserve les preuves natives et leur rattachement. |
| Rapporteur-SOC | Écrit des suspicions à examiner avec priorité qualitative, qualité des preuves, explications et actions de vérification. |

Le graphe exécute les quatre nœuds en série et ferme les groupes à la fin du flux. Un appel reçoit un lot et réutilise un état de corrélation borné. Quand le contexte est activé, le rapporteur enrichit l’incident après sa clôture et avant la sérialisation. Le graphe n’effectue aucun apprentissage pendant le rejeu. [Définition du graphe](../orchestration/graph.py) · [Documentation LangGraph, § Graph API](https://docs.langchain.com/oss/python/langgraph/graph-api)

## Zeek, Suricata et corrélation multi-capteurs

Zeek 8.0.12 et Suricata 8.0.8 analysent le même fichier en lecture hors ligne [6, 7]. EVE fournit les alertes et les observations de flux. Les connexions Zeek exploitables sont indexées temporairement dans SQLite. Une alerte peut recevoir du contexte lorsqu’une unique connexion Zeek du même quintuplet bidirectionnel couvre son horodatage. Les absences et ambiguïtés sont dénombrées. Le contexte n’ajoute aucun signal de vote et ne modifie ni la partition des alertes ni l’identifiant d’incident.

Les checksums constituent une famille diagnostique préspécifiée. La vue hors checksum applique le même traitement aux autres alertes. Les événements de diagnostic continuent à alimenter l’horloge de regroupement, et l’archive complète garde toutes les alertes avec leur classification. Cette séparation réduit le risque d’attribuer à des événements techniques la même interprétation qu’à des règles de détection.

## Elasticsearch et Kibana

Elasticsearch et Kibana 9.6.0 tournent en local sous Docker WSL2. Elasticsearch impose TLS et authentification. L’import Bulk utilise un ID stable pour chaque incident, alerte et rattachement de preuve. Le mapping strict, les contrôles de résultat Bulk et les vérifications de comptage lient l’index aux archives. Les résultats finaux ont un préfixe dédié `ids-soc-jour9`. Le dashboard du jour 8 reste le tableau de développement avec 13 panneaux et trois Data Views. [Validation du jour 8](validation_jour8.md) · [Documentation Elastic](https://www.elastic.co/docs/deploy-manage/deploy/self-managed/install-elasticsearch-docker-compose)

## Protocole expérimental

La fenêtre finale `[T+180 min, T+210 min[` correspond au **5 juillet 2017 de 14:42:42.084372 à 15:12:42.084372 UTC**. La fenêtre de développement sur PCAP s’arrête à T+90. L’audit des 8 192 lignes du développement tabulaire du mercredi a toutefois trouvé des horaires locaux de 08:54 à 10:56. Avec l’hypothèse UTC−3 et la précision à la minute, ce lot peut aller jusqu’à 13:57 UTC. La présélection T+120 a donc été écartée avant toute comparaison A/B/C. T+180 est le premier multiple de 30 minutes depuis le début de la capture qui laisse aussi une marge de 30 minutes après cette borne plausible. Le choix repose sur les horodatages historiques et la durée de développement. Les paquets de l’extrait sont conservés dans leur ordre de lecture et les règles, versions et empreintes sont documentées dans les manifestes.

La fenêtre est de 60 s avec un retard toléré de 120 s, par lots de 512, jusqu’à 8 192 groupes ouverts et 128 preuves de corrélation par groupe. L’enrichissement Zeek intervient après regroupement. A compte une unité par alerte, B compte un incident par groupe Suricata, C ajoute le contexte Zeek aux mêmes groupes. D demanderait une équivalence des caractéristiques avec CICFlowMeter. Les deux vues sont évaluées indépendamment sur le même journal avec les mêmes réglages.

La réduction est `100 × (nombre d’alertes − unités à examiner) / nombre d’alertes`. Une unité de revue désigne une ligne dans A ou un groupe dans B et C. Le temps réellement consacré par un analyste et la qualité de ces groupes nécessiteraient une mesure distincte. [Protocole figé](protocole_jour9.json) · [Manifeste de l’extrait](output/jour9/final/extraits/wednesday-t180-t210.json) · [Manifeste du rejeu](output/jour9/final/rejeu/replay.json)

## Résultats sur fenêtre tenue à part

Le rejeu de **350 540 paquets** a produit **23 539 alertes natives** et **18 667 événements de flux** Suricata. Zeek a fourni **19 833 connexions** au collecteur. La vue globale conserve **22 514 diagnostics checksum**, **929 autres événements du moteur Suricata** et **96 autres alertes IDS**. Les checksums représentent **95,65 %** du volume natif.

| Vue | A · alertes à examiner | B · incidents Suricata | C · incidents avec contexte optionnel | Réduction B et C | C · incidents avec les deux capteurs |
| --- | ---: | ---: | ---: | ---: | ---: |
| Globale | 23 539 | 3 259 | 3 259 | 86,15 % | 2 515 (77,17 %) |
| Hors checksum | 1 025 | 836 | 836 | 18,44 % | 311 (37,20 %) |

Les ensembles d’identifiants d’incident sont identiques en B et C dans chaque vue. L’enrichissement modifie le dossier de preuve sans modifier le nombre de groupes. Dans C global, **21 300 alertes** ont un contexte unique, **1 803** n’en ont aucun et **436** manquent des champs de jointure. Hors checksum, ces nombres sont **474**, **115** et **436**. Les archives C contiennent **26 179 références** dans la vue globale et **1 364** hors checksum, dont respectivement **2 640** et **339** rattachements Zeek. Une connexion peut documenter plusieurs groupes. La conservation a été contrôlée à la ligne EVE, avec multiplicité, pour les quatre sorties B et C.

La limite de preuves a provoqué **37 clôtures anticipées** dans la vue globale et **0** hors checksum. Les fermetures globales restantes sont **2 953 par watermark** et **269 en fin de flux**. Hors checksum, elles sont **782 par watermark** et **54 en fin de flux**. Les deux vues comptent zéro saturation de groupes ou d’horloges et zéro alerte tardive. Chaque passage Suricata enregistre **42 206 abstentions** sur les événements collectés, et la préparation du contexte Zeek **19 833 abstentions**. Les vues réutilisent les mêmes observations, donc ces comptes ne s’additionnent pas entre variantes. Aucune prédiction ML n’a été émise.

![Unités de revue par variante et par vue](demo/figures/volume-revue.png)

![Chronologie des incidents et distribution des diagnostics](demo/figures/chronologie-diagnostics.png)

### Performances techniques

| Étape | Temps mural (s) | Pic mémoire (Mio) |
| --- | ---: | ---: |
| Zeek, rejeu | 11,18 | 137,67 |
| Suricata, rejeu | 33,80 | 474,66 |
| A, inventaire EVE | 1,07 | 200,84 |
| LangGraph et préparation SQLite Zeek | 15,26 | 208,02 |
| LangGraph B global | 41,50 | 231,94 |
| LangGraph C global | 40,76 | 234,90 |
| LangGraph B hors checksum | 21,84 | 229,33 |
| LangGraph C hors checksum | 25,10 | 228,70 |

Les capteurs sont mesurés séparément sous WSL2 avec `/usr/bin/time` et son RSS maximal `%M`, converti de Kio en Mio. Le chronométrage de Suricata inclut son démarrage et la production des journaux, après le contrôle de configuration séparé. Côté Python, `perf_counter` mesure le temps mural et `psutil` échantillonne le RSS du processus toutes les 20 ms, avec valeur initiale et maximale. La lecture, le graphe, l’écriture des rapports et l’export sont compris dans les passages B et C. Les maxima échantillonnés peuvent sous-estimer des pointes courtes. Les phases réutilisent le même processus et les caches peuvent varier entre passages.

| Passage global | Collecteur (s) | Détecteur (s) | Corrélateur (s) | Rapporteur (s) |
| --- | ---: | ---: | ---: | ---: |
| Préparation Zeek | 10,43 | 0,17 | 0,18 | <0,01 |
| B | 21,11 | 0,22 | 4,72 | 8,56 |
| C | 17,42 | 0,21 | 4,56 | 12,26 |

L’enrichissement Zeek est compté dans le nœud rapporteur. Les coûts cumulés des nœuds excluent une partie des accès disque et de l’orchestration. Le temps mural global de C, légèrement inférieur à B dans cet essai, ne suffit pas à estimer un effet causal sur le temps de traitement. [Métriques JSON](output/jour9/final/evaluation/metrics.json) · [Comparaison CSV](output/jour9/final/evaluation/comparaison.csv)

La projection et la validation avant import ont pris **2,58 s** (pic du client **311,55 Mio**). Le premier import avec rafraîchissements et comptages a pris **16,26 s** (**316,01 Mio**), le second **12,33 s** (**317,07 Mio**). Les relevés ponctuels du tas JVM Elasticsearch étaient **521,53 Mio** avant, **481,03 Mio** entre les imports et **472,48 Mio** après. Le tas JVM instantané est une mesure distincte du RSS et du maximum de la JVM.

| Index finaux | Premier import | Second import |
| --- | ---: | ---: |
| `ids-soc-jour9-incidents-v1` | 3 259 | 3 259 |
| `ids-soc-jour9-alertes-v1` | 23 539 | 23 539 |
| `ids-soc-jour9-preuves-v1` | 26 179 | 26 179 |

Les compteurs sont cohérents avec les archives et un document de chaque index a été relu par son identifiant et comparé à sa projection. Les tests d’intégration du tableau de développement ont réussi après l’import. [Manifeste des deux imports](output/jour9/final/evaluation/indexation.json)

Une seconde exécution de A, B et C à partir des mêmes journaux et paramètres a donné les mêmes SHA-256 pour les huit archives d’incidents et de preuves ainsi que pour l’inventaire EVE. Les temps de cette seconde exécution sont conservés séparément. Les 59 tests unitaires et les deux tests d’intégration ont réussi. [Manifeste de reproduction](output/jour9/final/reproduction/reproductibilite.json) · [Validation du jour 9](validation_jour9.md)

## Discussion scientifique

La variante B agit sur la granularité de la revue. La variante C ajoute des informations de connexion aux mêmes groupes et permet à l’analyste de remonter à une observation indépendante du déclenchement de la règle. L’ajout de contexte ne transforme pas une règle en confirmation d’intrusion. La proportion d’incidents contextualisés renseigne sur la couverture de la jointure et dépend du trafic, des mesures de temps et des connexions effectivement reconnues par Zeek.

Une réduction élevée peut résulter de la répétition de signatures techniques. Le dénominateur hors checksum teste la sensibilité à cette population et doit accompagner le dénominateur global. Les tailles maximales de groupe, les clôtures anticipées et les alertes tardives peuvent scinder une même activité réelle. Une conservation exacte garantit que les analystes peuvent remonter aux signaux, mais l’adéquation du regroupement aux activités réelles reste à vérifier.

### Vérité terrain et validité des métriques

Les annotations CICIDS2017 s’appliquent à des lignes de flux avec une segmentation propre à CICFlowMeter. La jointure exploratoire utilise le quintuplet bidirectionnel et un intervalle lié à la précision de l’horodatage. Elle compte les orientations concordantes, les candidats multiples et les réutilisations d’une même ligne CSV. Les associations d’incidents passent par les alertes rattachées à un unique flux EVE par `flow_id`. Les labels n’interviennent dans aucun rapprochement. Une candidature unique constitue une hypothèse explicable, avec une date locale et une résolution souvent à la minute. Une grappe peut mêler plusieurs activités ou recouvrir une partie de l’activité annotée.

Une vérité terrain exploitable demanderait d’associer les connexions aux mêmes paquets, de contrôler l’horloge, puis d’annoter des épisodes et des unités négatives au niveau de l’incident. La précision, le rappel et le taux de faux positifs au niveau incident ne sont donc pas calculés. Les métriques du vendredi présentées plus haut restent des mesures de classification de **flux tabulaires**.

| Hypothèse d’horloge CSV | Flux EVE avec un candidat | Candidats multiples | Aucun candidat |
| --- | ---: | ---: | ---: |
| UTC | 250 | 0 | 18 417 |
| UTC−3 | 15 290 (81,91 %) | 3 224 | 153 |

Le dénominateur est **18 667 flux EVE TCP/UDP** avec quintuplet et début exploitables. Sous UTC−3, les **15 290** candidats uniques ont une précision à la minute et **15 266** partagent aussi l’orientation. À l’échelle des alertes de C global, le même scénario fournit un candidat unique pour **15 212 alertes (64,62 %)**, plusieurs candidats pour **7 890**, aucun candidat pour **1**, et aucun flux EVE exploitable lié pour **436**. Parmi **3 259 incidents**, **1 681 (51,58 %)** ont un candidat unique pour chacune de leurs alertes, **1** pour une partie seulement et **1 577** pour aucune. Sous UTC, aucune alerte de ces incidents n’obtient de candidat unique. Ces écarts mesurent la sensibilité à l’hypothèse d’horloge et ne valident pas le fuseau ou les labels. [Audit exploratoire des associations](output/jour9/final/analyse/annotations.json)

## Limitations et perspectives

L’évaluation utilise une seule fenêtre contiguë d’une capture historique. Elle ne quantifie ni la variabilité entre réseaux et créneaux ni la performance d’un service en continu. Une coupe temporelle peut laisser des connexions incomplètes. Les checksums observés dépendent de la chaîne de capture et du comportement des capteurs. L’avertissement Zeek sur le checksum offloading constitue un indice, avec une causalité par paquet non démontrée.

Le système hybride **D n’est pas évalué**. Les conventions d’orientation, de durée et de segmentation doivent être validées contre CICFlowMeter sur les mêmes observations avant toute inférence compatible. L’inférence sur Zeek et Suricata conserve l’abstention prévue au contrat.

Parmi les **16 680** paires Zeek–Suricata à candidat unique, orientées dans le même sens avec un écart de début d’au plus 1 ms, **10 827** ont une différence de durée d’au plus 1 µs. L’écart absolu médian de durée est **0,125 µs**, son 90e percentile **42,2 ms** et le maximum **1 743,9 s**. Les compteurs aller et retour sont exactement égaux pour **15 512** et **13 889** paires, respectivement. Ces écarts décrivent la comparaison de deux capteurs. Le rapprochement proposé ne valide pas leurs entrées par rapport à CICFlowMeter. [Données de comparaison](output/jour9/final/compatibilite/ecarts-ml.json)

![Écarts cumulés des mesures Zeek et Suricata](demo/figures/ecarts-ml.png)

Les prolongements scientifiques consistent à annoter un échantillon d’épisodes par plusieurs analystes, mesurer les regroupements corrects et incorrects, comparer les coûts de revue et répliquer sur d’autres captures. L’équivalence des variables doit être étudiée sur des paires vérifiées au paquet avant une comparaison hybride. Les priorités des incidents restent des heuristiques de triage.

## Conclusion

Sur la fenêtre finale, la corrélation ramène **23 539 alertes à 3 259 groupes** en préservant la totalité des alertes originales. Hors checksum, elle ramène **1 025 alertes à 836 groupes**. L’écart de **67,72 points** entre les deux taux de réduction montre combien l’estimation dépend des diagnostics techniques. Zeek apporte un contexte à **2 515 groupes** du lot global. La validité de la détection au niveau des incidents reste à établir à partir d’une annotation dédiée, et les résultats tabulaires motivent un contrôle de transférabilité avant l’usage des modèles sur capteurs.

## Bibliographie

1. Breiman, L. (2001). *Random Forests*. Machine Learning, 45, 5–32. [DOI](https://doi.org/10.1023/A:1010933404324)
2. Liu, F. T., Ting, K. M., et Zhou, Z.-H. (2008). *Isolation Forest*. IEEE International Conference on Data Mining, 413–422. [DOI](https://doi.org/10.1109/ICDM.2008.17)
3. Sharafaldin, I., Lashkari, A. H., et Ghorbani, A. A. (2018). *Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization*. ICISSP. [Publication](https://www.scitepress.org/Papers/2018/66398/66398.pdf) · [Données UNB](https://www.unb.ca/cic/datasets/ids-2017.html)
4. Engelen, G., Rimmer, V., et Joosen, W. (2021). *Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study*. IEEE SP Workshops, 7–12. [DOI](https://doi.org/10.1109/SPW53761.2021.00009)
5. Moustafa, N., et Slay, J. (2015). *UNSW-NB15: A comprehensive data set for network intrusion detection systems*. MilCIS. [DOI](https://doi.org/10.1109/MilCIS.2015.7348942) · [Page du jeu](https://research.unsw.edu.au/projects/unsw-nb15-dataset)
6. Zeek Project. *Quick Start Guide*, lecture hors ligne et journal de connexions. [Documentation](https://docs.zeek.org/en/current/quickstart.html)
7. Open Information Security Foundation. *Suricata 8.0.8 Command Line Options*. [Documentation](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html)
8. LangChain. *LangGraph Graph API*. [Documentation](https://docs.langchain.com/oss/python/langgraph/graph-api)
9. Elastic. *Kibana Dashboards API* et *Elasticsearch Bulk API*. [Dashboards](https://www.elastic.co/docs/api/kibana/group/endpoint-dashboards) · [Bulk](https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-bulk)

## Annexes · Commandes de reproduction

Exécuter depuis la racine du projet dans PowerShell. Utiliser des chemins de sortie neufs pour conserver intactes les exécutions précédentes. L’expérience peut repartir des journaux d’origine du jour 9 dont les empreintes sont vérifiées par le script, ou relire le même extrait par les deux moteurs.

```powershell
. .\activate-intrusion.ps1
$r = 'reports/output/reproduction-jour9'
$profile = '/chemin/vers/le/profil-suricata'
python evaluate_day9.py freeze "$r/modeles-figes.json"
python pcap_excerpt_day6.py data/raw/cicids2017/pcap/Wednesday-workingHours.pcap "$r/extraits/wednesday-t180-t210.pcapng" --offset-seconds 10800 --duration-seconds 1800
wsl -d Ubuntu --exec env IDS_REPLAY_RSS=1 bash sensors/replay_day6.sh "$r/extraits/wednesday-t180-t210.pcapng" "$r/rejeu" "$profile/var/lib/suricata/rules/suricata.rules" '-' "$profile/etc/suricata/suricata.yaml"
python evaluate_day9.py evaluate "$r/rejeu" "$r/evaluation" "$r/modeles-figes.json"
python evaluate_day9.py evaluate "$r/rejeu" "$r/reproduction" "$r/modeles-figes.json"
python evaluate_day9.py verify "$r/evaluation" "$r/reproduction"
python summaries_day9.py "$r/rejeu" "$r/evaluation" "$r/analyse"
python ml_day7.py "$r/rejeu" "$r/compatibilite"
python -m unittest discover -s tests -q
python -m unittest discover -s tests/integration -v
```

Pour vérifier les deux imports du jour 9 contre la pile locale, utiliser les archives de l’exécution de référence. Les identifiants des rattachements de preuves incluent l’empreinte du journal de leur capteur. Un nouveau rejeu peut produire des identifiants natifs Zeek différents et doit rester distinct des archives de référence.

```powershell
.\start-elastic.ps1
python evaluate_day9.py publish reports/output/jour9/final/evaluation
```

La commande `publish` conserve le premier rapport d’indexation. Pour relancer un import de référence avec contrôle de comptage, utiliser `python -m storage.elastic_index --export reports/output/jour9/final/evaluation/C-global --prefix ids-soc-jour9`.
