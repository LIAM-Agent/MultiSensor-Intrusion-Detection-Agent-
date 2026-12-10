# Validation du jour 2 · CICIDS2017

## Travaux réutilisés

Le projet conserve son environnement Python 3.11, son architecture LangGraph et ses quatre agents du jour 1. Cette étape réutilise les CSV déjà extraits, les trois notebooks d’EDA et de prétraitement, la lecture des CSV, la sélection des variables et la construction du transformeur dans `preprocessing.py`.

Le notebook 03 utilisait mercredi et vendredi DDoS pour vérifier rapidement que le transformeur pouvait être ajusté sur une capture puis appliqué à une autre. C’était une vérification technique sur deux captures entières. Les huit fichiers sont désormais utilisés et les quatorze catégories d’intrusion sont représentées dans l’ensemble des partitions.

## Variables expérimentales et équivalence des capteurs

Les dix variables sont numériques. L’expérience utilise leurs unités CICFlowMeter d’origine et une imputation médiane. La colonne protocole existe dans GeneratedLabelledFlows et reste hors du modèle MachineLearningCSV. Les adresses, ports, identifiants, horodatages et catégories restent hors de la matrice. Le tableau expose les transformations qui seraient requises pour une autre expérience, sur des capteurs.

| Variable | Sens, unité et intérêt défensif | Zeek conn.log | Suricata EVE flow | Transformation et limites |
| --- | --- | --- | --- | --- |
| `flow_duration` | Temps entre le premier et le dernier paquet du flux, µs. Sépare notamment des rafales et des échanges prolongés. | `duration`, secondes, optionnel | `flow.end − flow.start`, secondes | CIC divisé par 10⁶ pour comparer. Valider la segmentation, la précision et les paquets de fin retenus. |
| `total_fwd_packets` | Nombre de paquets aller. Mesure l’activité de l’émetteur initial. | `orig_pkts` | `flow.pkts_toserver` | Aligner le sens selon le premier paquet observable, la troncature et la segmentation. |
| `total_backward_packets` | Nombre de paquets retour. Une absence ou une asymétrie peut caractériser un flux atypique. | `resp_pkts` | `flow.pkts_toclient` | Même contrôle de direction. Distinguer zéro observé et compteur manquant. |
| `total_length_of_fwd_packets` | Somme des tailles de charge utile aller, octets, dans le calcul CICFlowMeter. Apprécie le volume envoyé. | `orig_bytes` mesure la charge utile avec une sémantique TCP fondée sur les séquences. | `flow.bytes_toserver` est un compteur d’octets du moteur. | Vérifier couche, retransmissions, pertes et fragmentation. Les octets IP Zeek incluent les en-têtes. |
| `total_length_of_bwd_packets` | Somme des tailles de charge utile retour, octets. Caractérise les réponses et leur asymétrie. | `resp_bytes`, avec les mêmes réserves que pour `orig_bytes`. | `flow.bytes_toclient` | Même contrôle de couche et de direction. |
| `flow_bytes_s` | Volume total par seconde, octets/s. Décrit les transferts intenses. | Recalcul possible à partir d’un volume Zeek défini et de sa durée. | Recalcul possible à partir des volumes EVE et de la durée. | Diviser le volume par une durée strictement positive. Une durée nulle ou manquante donne un débit indéfini. L’équivalence suppose un volume comparable. |
| `flow_packets_s` | Nombre total de paquets par seconde. Décrit les rafales indépendamment du volume utile. | Recalcul via les deux compteurs et `duration`. | Recalcul via les deux compteurs et `end − start`. | Diviser par une durée positive. Valider la segmentation et les compteurs avant transfert. |
| `flow_iat_mean` | Moyenne des intervalles entre paquets, µs. Décrit la cadence. | Agrégat absent du journal standard. | Agrégat absent des événements flow. | Pour une mesure équivalente, utiliser les horodatages par paquet et respecter les règles CICFlowMeter. Sur l’EDA, redondance forte avec paquets/s. |
| `packet_length_mean` | Moyenne des longueurs de paquet selon la convention CICFlowMeter, octets. Distingue des formes d’échanges. | Un ratio volume/paquets fournit un indicateur dans la convention Zeek. | Même possibilité dans la convention EVE. | Le ratio agrégé demande une validation de la couche et de la population de paquets. Les conventions de calcul peuvent différer. |
| `syn_flag_count` | Nombre de paquets comptés avec le drapeau TCP SYN. Renseigne sur les ouvertures et répétitions de tentatives. | `history` donne des informations d’état et de drapeaux, sans compteur SYN exhaustif équivalent. | Les informations TCP agrégées signalent des drapeaux sans donner un compteur SYN équivalent. | Compter les paquets concernés à partir de données par paquet et valider les conventions. |

Pour une future inférence, les premiers candidats sont la durée, les compteurs de paquets et leur débit après comparaison sur les mêmes observations. Aucune équivalence capteur n’a été validée sur des journaux synchronisés. Les descripteurs IAT et SYN restent réservés à l’expérience CSV en l’état.

[Documentation CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) · [Calcul CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java) · [Champs Zeek](https://docs.zeek.org/en/v5.0.10/scripts/base/protocols/conn/main.zeek.html) · [Champs Suricata](https://docs.suricata.io/en/suricata-7.0.15/output/eve/eve-json-format.html)

## Partitions et risque de fuite

| Ensemble | Captures | Lignes | Variables | Bénins | Intrusions |
| --- | --- | ---: | ---: | ---: | ---: |
| Train | Lundi, mercredi, jeudi matin et après-midi | 1 681 589 | 10 | 1 426 701 · 84,84 % | 254 888 · 15,16 % |
| Validation | Mardi, journée complète | 445 909 | 10 | 432 074 · 96,90 % | 13 835 · 3,10 % |
| Test | Vendredi matin, PortScan et DDoS | 703 245 | 10 | 414 322 · 58,92 % | 288 923 · 41,08 % |

Lundi apporte une journée bénigne complète. Mercredi et jeudi couvrent des attaques volumétriques et des catégories rares. Mardi sert à régler sur une journée distincte qui contient les deux classes. Vendredi reste le dernier jour et est entièrement tenu à part. Ce découpage évalue le transfert entre captures avec des catégories inédites. Il n’évalue pas le rappel des catégories rares du train sur une capture indépendante. Mardi précède une partie du train, donc la validation n’est pas strictement prospective.

Le train contient DoS Hulk, GoldenEye, Slowhttptest, slowloris, les trois Web Attack, Infiltration et Heartbleed. La validation contient FTP‑Patator et SSH‑Patator. Le test contient PortScan, DDoS et Bot. Pour chaque ensemble, les catégories présentes dans les deux autres sont absentes. Le manifeste et le notebook donnent les effectifs, les pourcentages par catégorie et les listes d’absences.

Les noms de capture et leurs lignes source sont disjoints entre ensembles. L’audit sans le label détecte toutefois des signatures identiques entre captures. Avec les 78 mesures numériques brutes communes, 19 935 lignes de validation et 32 272 lignes de test ont une signature présente dans le train. Avec les 10 variables imputées, les nombres passent à 143 323 et 231 765. Des flux distincts peuvent avoir des mesures identiques, surtout avec dix agrégats. Ces chiffres ne permettent pas d’établir une identité de session. Conserver les distributions et interpréter les futurs scores avec cet audit, par exemple en comparant les résultats sur observations aux signatures vues ou inédites. Aucun réglage ne doit utiliser le test.

Les trois variantes Web Attack contenant le caractère de remplacement ont été harmonisées en catégories avec tiret. Les libellés bruts sont conservés dans `label_original`, la catégorie corrigée dans `label_category` et la cible dans `target` (BENIGN 0, intrusion 1). Les effectifs harmonisés concordent par capture avec GeneratedLabelledFlows. Les paramètres du transformeur sont appris sur le train uniquement. Les dix colonnes sont conservées et aucun encodage catégoriel n’est nécessaire dans cette matrice.

## Random Forest et Isolation Forest

| Configuration du train | Bénins | Intrusions | Part d’intrusions |
| --- | ---: | ---: | ---: |
| A · Original | 1 426 701 | 254 888 | 15,16 % |
| B · Original, classe pondérée | 1 426 701 | 254 888 | 15,16 % |
| C · Ratio 0,5 | 509 776 | 254 888 | 33,33 % |
| C · Ratio 1 | 254 888 | 254 888 | 50,00 % |

Les poids calculés sur le train sont **0,58932776** pour BENIGN et **3,29868217** pour intrusion. Les deux tirages sans remise utilisent la graine 42, retirent seulement des flux bénins et conservent tous les flux malveillants, dont 11 Heartbleed. La validation et le test gardent leurs distributions originales.

Pour Isolation Forest, le fichier d’indices sélectionne **1 426 701 observations bénignes du train**. Cette expérience choisit de réutiliser l’imputation commune apprise sur l’ensemble du train. La forêt elle-même sera ajustée sur les seules observations bénignes. Les deux classes restent présentes en validation et test pour fixer puis évaluer un seuil.

Les données requises pour démarrer les deux entraînements expérimentaux binaires sur CICIDS2017 sont disponibles. Le protocole ne permet pas d’affirmer une généralisation à UNSW-NB15, aux catégories d’attaque vues uniquement au train ou à des journaux de capteurs non validés.

## Métadonnées de corrélation

Les huit Parquet de corrélation proviennent exclusivement de GeneratedLabelledFlows. Ils conservent IP et ports source/destination, protocole, timestamp brut, Flow ID, label original, nom de capture et numéro de ligne. Ils écartent uniquement les 288 602 lignes entièrement vides et gardent les 2 830 743 flux renseignés dans leur distribution originale. Aucun rééquilibrage de ces données n’a été réalisé.

Le tri utilise `timestamp_local_candidate`, puis la ligne source pour rendre les ex æquo stables. L’horodatage est lu jour/mois/année. L’après-midi est interprété à partir du créneau de capture et des horaires publiés. L’horloge reconstruite reste locale, sans fuseau assigné, et le champ source est préservé. La plupart des fichiers n’ont que la minute. Une fenêtre de 60 secondes ne permet donc pas de rétablir un ordre à la seconde à partir de ces CSV. L’usage futur exige de valider l’horloge, comparer les adresses et ports dans les deux directions et limiter les rapprochements à une même observation réseau. Les Flow ID servent de références de provenance, avec l’identité de la capture et la ligne source.

Une comparaison des signatures à 78 mesures par capture montre des candidats uniques et des signatures répétées. Le lundi, 519 172 lignes MachineLearningCSV n’ont aucun candidat dans GeneratedLabelledFlows avec ce critère exact. Une signature unique reste une hypothèse de rapprochement. L’égalité des effectifs ou la position de ligne ne suffit pas à associer les exports. Les fichiers restent indépendants.

Les deux CSV officiels UNSW-NB15 restent absents. Les journaux Bro sont conservés dans l’archive locale OneDrive pour les travaux futurs du Collecteur-Flux. Leur chronologie ne doit pas être mélangée aux captures CICIDS2017.

## Reproduction et livrables

Depuis `intrusion_ai`, exécuter `python prepare_day2.py` puis `python -m unittest discover -s tests -v`. Les matrices et métadonnées sont dans `data/processed/cicids2017/`. Le manifeste JSON contient les captures, distributions, règles d’encodage, poids, médianes, ordre des variables, résultats du contrôle de chevauchement et chemins des indices. Les trois Parquet ML contiennent chacun une seule matrice. Pour reproduire une variante, appliquer ses indices positionnels au train. Le transformeur ajusté est sauvegardé dans `preprocessing.joblib`.

### Notions à maîtriser

- Séparation par groupe de captures et différence entre identité de flux et égalité de mesures.
- Imputation et sélection apprises sur le train, puis appliquées aux ensembles d’évaluation.
- Ratio minoritaire/majoritaire, poids de classes et différence entre expérience de classification et conservation des événements temporels.
- Isolation Forest sur trafic bénin, seuil de détection et compromis entre rappel et faux positifs.
- Précision-rappel, rappel par catégorie et taux de faux positifs sur la distribution originale.
- Conventions de mesure du capteur et limites de la précision des horodatages.

## Vérifications exécutées et statut

Les cinq tests ajoutés et les quatre tests existants passent sous Python 3.11.18. Les nouvelles vérifications couvrent l’ordre et la finitude des variables, l’encodage des labels, l’affectation exclusive des captures et les distributions d’origine, la conservation des métadonnées temporelles et la reproductibilité des indices. Les trois cellules de code du notebook 04 ont été exécutées et le graphique est enregistré.

Jour 2 validé pour les expériences binaires CICIDS2017. L’extension UNSW-NB15 dépend des deux CSV officiels et l’inférence multi-capteurs dépend d’une validation sur observations communes. Aucun modèle n’a encore été entraîné.
