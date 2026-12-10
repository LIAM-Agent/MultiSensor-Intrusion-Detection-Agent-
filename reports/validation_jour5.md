# Validation du jour 5 — Corrélation et rapports SOC

7 décembre 2026 · Python 3.11.18 · environnement Conda `intrusion_ai`

**Statut.** Pipeline complet validé sur un échantillon de trois captures CICIDS2017 de développement. La corrélation multi-capteurs a été vérifiée sur des fixtures synthétiques. La validation sur de vrais journaux Zeek et Suricata reste à réaliser.

## Audit

Les contrats du jour 4, les agents, l’état LangGraph, la configuration et les tests ont été relus. Les 25 tests existants ont réussi avant les changements. Les modèles, transformeurs, seuils et données des jours 1 à 4 ont été réutilisés. Les captures du vendredi réservées au test final restent hors de la démonstration du jour 5. [Validation du jour 3](validation_jour3.md) · [Validation du jour 4](validation_jour4.md)

## Du signal à l’incident

La classification attribue un score à un flux pour chaque modèle. La corrélation compare les signalements déjà produits et rassemble les preuves qui méritent un examen commun. Quatre opérations distinctes déterminent le contenu du rapport.

| Opération | Effet |
| --- | --- |
| Déduplication | Écarte le rejeu de la même référence de signal dans la mémoire de déduplication. L’identité dépend de l’événement, de l’origine, du modèle et de l’éventuelle observation comportementale explicite. Deux lignes différentes restent des preuves distinctes. |
| Agrégation temporelle | Vérifie que l’étendue de toutes les heures possibles du groupe tient dans la fenêtre. La comparaison porte sur l’étendue entière, ce qui empêche un chaînage de proche en proche. |
| Corrélation de signaux | Applique les critères réseau au sein de la même capture et du même domaine d’horloge. Les signalements isolés produisent aussi un incident à examiner. |
| Priorisation | Applique une règle qualitative et garde son motif. Chaque incident est une suspicion au statut `unverified`. |

Les références appartenant au même événement sont réunies par identité. Pour des événements distincts, chaque preuve du groupe doit être compatible avec la nouvelle preuve selon l’une des règles suivantes.

1. **Même flux présumé par quintuplet.** Les couples IP/port concordent dans les deux sens et le protocole est identique. L’identité du flux reste une hypothèse car un quintuplet peut être réutilisé.
2. **Même flux présumé par identifiant natif.** Quand un quintuplet est incomplet, l’identifiant de flux doit être commun au même capteur et les champs présents des deux côtés doivent être cohérents. Les identifiants natifs de capteurs différents ont des espaces de noms distincts.
3. **Activité plus large.** Deux alertes Suricata peuvent appartenir à la même activité si elles ont la même signature, les mêmes IP dans le même sens, le même protocole et le même port de destination. Cette règle permet de rapprocher des connexions successives qui utilisent des ports source différents.

Le corrélateur essaie les groupes encore ouverts dans leur ordre d’ouverture. Il conserve les scores RF et IF et leurs décisions individuelles, y compris une décision sous le seuil pour un événement dont l’autre modèle a déclenché un signal. Un flux Zeek ordinaire ne génère aucune alerte. Une observation comportementale Zeek issue d’une logique autorisée peut être fournie explicitement au graphe via `behavior_alerts`.

## Horodatages et mémoire entre lots

La fenêtre par défaut est de **60 secondes**. Un horodatage à la minute représente toutes les heures possibles de cette minute. Le rapport affiche la minute source sans ajouter de secondes. Si toutes les combinaisons d’heures tiennent dans la fenêtre, la proximité temporelle est certaine selon les mesures disponibles. Si seules certaines combinaisons conviennent, le rapprochement est indiqué comme plausible et les alertes restent séparées. Deux observations de la même minute peuvent tenir dans 60 secondes. Deux observations de minutes consécutives peuvent ou non tenir dans cette fenêtre. Les horloges locales CICIDS2017 et les horloges UTC sont maintenues dans des domaines distincts. Une preuve sans heure exploitable est conservée individuellement.

La CLI transmet un objet `CorrelationState` partagé entre les invocations LangGraph. Chaque lot est trié localement par capture, domaine d’horloge et heure. Pour chaque domaine, la date la plus avancée observée moins le retard toléré de **120 secondes** définit le seuil de traitement des arrivées tardives. Une fenêtre ferme quand même la borne la plus tardive de sa première preuve, augmentée de la fenêtre, est antérieure à ce seuil. Un signal entièrement antérieur au seuil est marqué tardif et rapporté séparément. Une invocation finale vide ferme les groupes restants. Les paramètres figurent dans `.env.example`.

La mémoire d’une exécution est bornée à 512 groupes ouverts, 64 événements de preuve par groupe, 128 domaines d’horloge et 8 192 identifiants récents de signal, avec conservation des références actives. Un dépassement ferme un groupe ou un domaine avec un motif visible. Ce fonctionnement préserve les preuves et peut séparer des alertes liées. La déduplication des groupes déjà fermés est bornée à l’historique récent. La mémoire est maintenue entre lots dans le processus courant. Les rapports sont écrits au fil des clôtures.

## Priorités et rapports

| Priorité | Condition initiale |
| --- | --- |
| Haute | Signature Suricata avec gravité native 1, ou signature Suricata accompagnée d’un signal comportemental Zeek explicitement fourni dans le groupe. |
| Moyenne | Signature Suricata à examiner ou score Random Forest ayant atteint son seuil sauvegardé. |
| Basse | Signal Isolation Forest seul ou observation sans signature. |

Ces règles définissent un ordre de revue expérimental. RF et IF restent deux modèles appliqués aux mesures d’une même source physique. Les scores, seuils et gravités natives restent distincts. En cas de désaccord, le rapport montre les deux décisions et le signale. Le rapporteur génère ses textes à partir de règles déterministes. L’interface Python facultative `ReviewNotesProvider.suggest_checks` permet à un module externe de suggérer des vérifications, affichées comme suggestions à vérifier. Les preuves du rapport proviennent des données originales.

Chaque incident conserve sa capture, ses dates et leur précision, les entités réseau, les identifiants des événements et signaux, les sources distinctes, les modèles, les signatures, les motifs, les limites et les preuves. Le JSON garde la provenance complète de chaque événement, y compris le fichier, la ligne, le Flow ID natif et le Parquet de métadonnées lorsqu’il est disponible. Le Markdown présente les résultats ML et des recommandations de vérification. La CLI écrit deux fichiers dans le dossier choisi. Une exécution vide produit une liste JSON vide et un Markdown indiquant qu’il n’y a aucun incident à examiner.

## Démonstration réelle sur CICIDS2017

Trois tranches de lignes contiguës et reproductibles couvrent des périodes différentes, deux captures d’entraînement et une de validation. Elles ont été traitées séparément avec la famille à 10 variables, la fenêtre de 60 secondes et des lots de 512. Les captures sont les fichiers GeneratedLabelledFlows et les métadonnées les Parquet du jour 2 du même export. Les tranches ne constituent pas un échantillon statistiquement représentatif du trafic réel. Les labels réels ont été exclus du pipeline.

| Mesure | Lundi, train | Mardi, validation | Mercredi, train | Total |
| --- | ---: | ---: | ---: | ---: |
| Index de départ, base 0 | 0 | 131 072 | 240 000 | — |
| Flux analysés | 8 192 | 16 384 | 8 192 | **32 768** |
| Flux compatibles | 8 174 | 16 372 | 8 154 | 32 700 |
| Prédictions | 16 348 | 32 744 | 16 308 | 65 400 |
| Signaux ML | 18 | 66 | 6 364 | 6 448 |
| Abstentions | 18 | 12 | 38 | 68 |
| Alertes éligibles avant déduplication | 18 | 66 | 6 364 | **6 448** |
| Incidents après corrélation | 17 | 65 | 5 758 | **5 840** |
| Incidents à une alerte | 16 | 64 | 5 169 | 5 249 |
| Incidents à deux alertes | 1 | 1 | 572 | 574 |
| Incidents à trois alertes | 0 | 0 | 17 | 17 |
| Taille moyenne du groupe | 1,0588 | 1,0154 | 1,1052 | **1,1041** |
| Réduction de volume | 5,5556 % | 1,5152 % | 9,5223 % | **9,4293 %** |
| Temps par exécution | 18,842 s | 43,243 s | 106,533 s | 168,618 s cumulées |

Les temps de la démonstration avec écriture incluent l’accès aux métadonnées, les lignes sautées, le chargement initial des modèles, la clôture des groupes et l’écriture des rapports. Les trois exécutions se chevauchaient. Le cumul additionne leurs temps individuels. Aucun événement n’a été rejeté. Les 68 abstentions se répartissent en 67 durées nulles et un flux aux mesures de durée, débit de paquets et intervalle moyen invalides. Aucun doublon exact n’a été détecté. Une alerte du lundi a été rapportée tardive. Mercredi, **5 246 incidents ont été clôturés à cause de la limite de 512 groupes ouverts**. La réduction observée dépend donc de la capacité mémoire, des tranches choisies et de l’ordre de lecture.

Le nombre de prédictions vaut deux par flux compatible. Les alertes avant corrélation comptent uniquement les signaux positifs et les alertes natives éligibles, avant déduplication. La taille moyenne divise le nombre d’alertes uniques représentées par le nombre d’incidents. La réduction vaut `100 × (alertes éligibles − incidents) / alertes éligibles`. Sans alertes, elle est indéfinie. Sur ces trois tranches, toute alerte était issue du ML et représentée dans les incidents. Une réduction du volume ne mesure pas les faux positifs ni le rappel d’incidents réels.

- Lundi · [JSON](output/jour5/lundi/incidents.json) · [Markdown](output/jour5/lundi/incidents.md)
- Mardi · [JSON](output/jour5/mardi/incidents.json) · [Markdown](output/jour5/mardi/incidents.md)
- Mercredi · [JSON](output/jour5/mercredi/incidents.json) · [Markdown](output/jour5/mercredi/incidents.md)

### Reproduction sous PowerShell

```powershell
. .\activate-intrusion.ps1
$day5Samples = @(
    @{ Name = 'lundi'; Capture = 'Monday-WorkingHours.pcap_ISCX'; Offset = 0; Limit = 8192 },
    @{ Name = 'mardi'; Capture = 'Tuesday-WorkingHours.pcap_ISCX'; Offset = 131072; Limit = 16384 },
    @{ Name = 'mercredi'; Capture = 'Wednesday-workingHours.pcap_ISCX'; Offset = 240000; Limit = 8192 }
)
foreach ($sample in $day5Samples) {
    $capture = $sample.Capture
    python main.py --sensor cicids2017 `
        --input "data/raw/cicids2017/GeneratedLabelledFlows/$capture.csv" `
        --metadata "data/processed/cicids2017/correlation/$capture.parquet" `
        --offset $sample.Offset --limit $sample.Limit --batch-size 512 --family 10 `
        --output-dir "reports/output/jour5-reproduction/$($sample.Name)"
    if ($LASTEXITCODE -ne 0) { throw "Échec de la démonstration $($sample.Name)" }
}
python -m unittest discover -s tests -v
```

## Tests logiciels synthétiques

Les **40 tests** ont réussi en 49,112 s dans `intrusion_ai`. Les 15 nouveaux tests vérifient notamment deux sources pour le même flux, les machines et captures distinctes, les horloges incompatibles, les signaux contradictoires, les fenêtres et leur frontière, les doublons, le traitement tardif, le dépassement de capacité, les lots, le maintien d’une alerte Suricata malgré l’abstention ML, ainsi que les rapports et leur provenance. Le test Suricata du jour 4 vérifie désormais que l’alerte conservée aboutit à un incident et à un rapport. Les deux fichiers générés par capture réelle ont également été relus pour vérifier le nombre d’incidents, les totaux d’alertes et les références de provenance. [Tests du jour 5](../tests/test_day5.py)

## Limites et suite

Le critère temporel et le quintuplet ne prouvent pas que des signaux décrivent la même attaque. La précision à la minute, les horloges non synchronisées et les arrivées hors délai réduisent les rapprochements justifiables. La démonstration réelle mesure le regroupement sur une seule source de données. La prochaine étape consiste à collecter des journaux autorisés Zeek et Suricata pour une même observation réseau, à vérifier la synchronisation des horloges et la compatibilité des mesures, puis à confronter les regroupements à des annotations d’incidents indépendantes.
