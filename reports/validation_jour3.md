# Validation du jour 3 · Expériences CICIDS2017

## Vérification des données

Le script réutilise les Parquet, le transformeur et les indices du jour 2. Il contrôle l’ordre des dix colonnes, leur finitude, la convention BENIGN = 0 / intrusion = 1, les distributions par catégorie, la provenance des captures et l’unicité du couple capture-ligne. Il vérifie les effectifs et l’intégrité des indices de sous-échantillonnage et confirme que les indices Isolation Forest sélectionnent exactement les flux normaux. La validation contient 445 909 flux du mardi, dont 13 835 intrusions. Le test contient 703 245 flux du vendredi, dont 288 923 intrusions. La sélection est enregistrée dans `selection.json` avant la lecture du test.

La famille à dix variables utilise le transformeur du jour 2. La famille à quatre variables ajuste une imputation médiane sur la projection du train déjà préparé et vérifie l’égalité exacte avec les médianes obtenues à partir du train avant imputation. La validation et le test conservent leurs distributions. Les caractéristiques sont `flow_duration` (µs), `total_fwd_packets` et `total_backward_packets` (paquets), puis `flow_packets_s` (paquets/s). Les valeurs d’inférence restent exprimées selon CICFlowMeter. L’équivalence des compteurs, de la direction et de la segmentation des flux doit être vérifiée sur une observation commune avant inférence Zeek et Suricata.

## Baseline et modèle supervisé

Le DummyClassifier prédit systématiquement BENIGN. Son accuracy vaut **96,90 %** en validation et **58,92 %** sur le test, avec un rappel d’intrusion de zéro. La balanced accuracy vaut 50 % dans les deux cas. La forte accuracy de validation vient donc de la proportion de flux bénins.

Les quatre Random Forest à dix variables partagent 24 arbres, une profondeur maximale de 12, au moins 12 observations par feuille et une sélection de variables candidates par racine carrée. Les arbres utilisent 160 000 tirages bootstrap chacun. Quatre workers sur huit cœurs logiques limitent les ressources. La graine est 42. A reçoit le train original, B le train pondéré, C1 et C2 les sélections préparées au jour 2.

La règle de validation maximise le rappel avec un FPR d’au plus 1 %, puis privilégie le FPR inférieur. L’Average Precision départage les configurations encore ex æquo. Le plafond est une hypothèse de travail qui limite la part d’alertes déclenchées sur le trafic bénin. Même un FPR inférieur à 1 % peut générer un volume d’alertes important. Le score RF provient de `predict_proba` et sa calibration n’a pas été établie.

| Essai | Seuil de validation | Intrusions détectées sur 13 835 | Faux positifs | AP validation |
| --- | ---: | ---: | ---: | ---: |
| RF-A | 0,763263 | 2 | 2 884 | 0,05859 |
| RF-B | 0,996580 | 0 | 0 | 0,06467 |
| RF-C1 | 0,902115 | 1 | 2 836 | 0,06871 |
| RF-C2 | 0,975775 | 1 | 2 658 | 0,05803 |
| RF-A profondeur 16 | 0,866667 | 1 | 2 676 | 0,05358 |
| RF-A feuilles ≥ 32 | 0,750760 | 2 | 2 978 | 0,07128 |
| RF à quatre variables | 0,506027 | 60 | 3 154 | 0,03469 |

Le RF-A initial reste retenu dans sa famille selon la règle annoncée. Le RF à quatre variables reprend sa configuration et reçoit son propre seuil de validation. La longueur moyenne des paquets est la variable la plus utilisée dans RF-10 selon l’importance par impureté (22,0 %). Le débit de paquets domine dans RF-4 (44,9 %). La corrélation entre variables et le nombre de seuils possibles influencent cette importance.

## Isolation Forest

Les deux forêts sont ajustées exclusivement sur les 1 426 701 flux bénins du train, avec 64 arbres et 1 024 observations tirées par arbre. Le score enregistré est `-score_samples`. Une grande valeur indique une anomalie. La convention native est +1 normal et −1 anomalie. L’offset associé à `contamination="auto"` gouverne la décision native, tandis que l’inférence du projet applique le seuil de validation et la convention 0/1. Sous le plafond de faux positifs, aucun seuil n’a obtenu de rappel positif en validation. Le départage conduit à une décision sans alertes en validation pour les deux forêts. Les seuils enregistrés sont **0,849530** et **0,865944**. Le score d’anomalie ne représente pas une probabilité d’intrusion.

## Test final

| Modèle | Accuracy | Balanced accuracy | Précision | Rappel | F1 | Macro F1 | FPR | FNR | ROC-AUC | AP |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Dummy | 0,5892 | 0,5000 | 0 | 0 | 0 | 0,3707 | 0 | 1 | 0,5000 | 0,4108 |
| RF-10 | 0,7033 | 0,6393 | 0,9901 | 0,2806 | 0,4372 | 0,6179 | 0,00195 | 0,7194 | 0,7733 | 0,7557 |
| IF-10 | 0,5891 | 0,5000 | 0 | 0 | 0 | 0,3707 | 0,000014 | 1 | 0,6634 | 0,4803 |
| RF-4 | 0,6278 | 0,5507 | 0,8277 | 0,1186 | 0,2075 | 0,4821 | 0,01722 | 0,8814 | 0,7574 | 0,6340 |
| IF-4 | 0,5892 | 0,5000 | 0 | 0 | 0 | 0,3707 | 0 | 1 | 0,6083 | 0,4358 |

La précision est comptée à zéro quand aucun flux n’est classé comme intrusion. Le classement des scores peut être informatif même lorsque le seuil retenu ne détecte aucun positif, comme pour Isolation Forest. La mesure des temps d’inférence couvre le calcul de score en lot sur le Parquet déjà transformé. Elle exclut la lecture disque et la préparation des journaux de capteurs.

| Modèle | Vrais négatifs | Faux positifs | Faux négatifs | Vrais positifs | Ajustement (s) | Score test (s) | Taille Joblib (octets) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Dummy | 414 322 | 0 | 288 923 | 0 | 0,14 | 0,005 | 422 |
| RF-10 | 413 514 | 808 | 207 860 | 81 063 | 7,04 | 0,285 | 325 721 |
| IF-10 | 414 316 | 6 | 288 923 | 0 | 1,36 | 2,585 | 239 377 |
| RF-4 | 407 189 | 7 133 | 254 647 | 34 276 | 5,52 | 0,362 | 622 876 |
| IF-4 | 414 322 | 0 | 288 923 | 0 | 0,96 | 2,573 | 279 378 |

Bot, DDoS et PortScan sont absents du train. RF-10 détecte respectivement **0 %, 63,23 % et 0,071 %** de ces catégories. RF-4 obtient **0 %, 26,72 % et 0,044 %**. Les deux Isolation Forest ont un rappel nul pour chacune. Le rappel RF-10 élevé sur DDoS explique la différence entre le résultat vendredi et le faible rappel sur les Patator de validation. Le FPR de RF-4 passe de 0,73 % lors de la validation à 1,72 % sur le test, illustrant qu’un plafond de validation ne garantit pas un plafond sur une autre distribution.

### Sensibilité aux signatures partagées

Sur le test, 231 765 observations partagent une signature de dix variables avec le train, et 32 272 ont une signature identique sur les 78 mesures brutes communes. Ces égalités ne suffisent pas à identifier une session. Les 471 480 lignes aux signatures inédites à dix variables donnent un rappel RF-10 de **43,55 %**. Sur les **321 074** lignes aux signatures inédites dans les deux familles, RF-10 obtient **62,18 %** et RF-4 **26,26 %**. La sélection du sous-ensemble change la composition des flux. Ces écarts ne suffisent pas à attribuer l’amélioration à l’absence de chevauchement.

### Lecture des notebooks et utilisation future

- **05_baseline** explique le repère majoritaire et la différence entre accuracy et détection d’intrusions.
- **06_random_forest** relit les comparaisons, balayages de seuil et importances. Les cellules rendent explicites les compromis entre détection et volume d’alertes.
- **07_isolation_forest** compare les distributions de scores par classe et relie le seuil à l’observation d’un trafic atypique.
- **08_model_evaluation** rassemble métriques, rappel par catégorie, matrices, courbes et analyse de sensibilité. Les courbes enregistrées sont amincies pour l’affichage. Les métriques utilisent tous les scores.

Les données, paramètres, versions, seuils, unités, métriques et artefacts sont référencés dans `models/jour3/manifest.json`. Les tableaux CSV et quatre graphiques PNG sont sauvegardés dans le même dossier. `IntrusionPredictor` charge des artefacts Joblib locaux de confiance et vérifie le schéma d’entrée. Il rend le score RF ou le score d’anomalie et la décision associée. Ces signaux séparés pourront être transmis à l’agent Détecteur-AnomaliesML. Les effets de la corrélation sur la fatigue d’alerte restent à mesurer.

### Reproduction

Depuis `intrusion_ai`, lancer `python train_day3.py --output models/jour3_reproduction` pour une nouvelle exécution. Le script exige un dossier de sortie neuf pour protéger les artefacts existants. Les notebooks livrés relisent le dossier original `models/jour3`. Les tests d’intégration vérifient notamment l’égalité des scores et décisions avant et après sauvegarde.

Les **13 tests** ont été exécutés sous Python 3.11.18 et passent, dont les neuf tests existants. Les quatre notebooks ont été exécutés et leurs quatre graphiques PNG vérifiés. Les nouveaux tests couvrent le chargement, le schéma, l’imputation, la décision au seuil, la convention des scores, la reproductibilité à graine fixe et la comparaison des prédictions avant et après sauvegarde.

[Documentation RandomForestClassifier](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html) · [Documentation IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)

**Statut.** Jour 3 validé comme expérience reproductible sur CICIDS2017. Le faible rappel de validation, la dépendance au type d’intrusion et la variation du FPR empêchent de valider les modèles comme détecteurs opérationnels. L’évaluation sur UNSW-NB15 reste en attente des deux CSV officiels. La comparaison sur un seul benchmark ne fournit pas une preuve de détection Zero-Day.
