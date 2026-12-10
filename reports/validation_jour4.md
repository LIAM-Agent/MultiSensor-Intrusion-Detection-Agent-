# Validation du jour 4 — Collecte et inférence

Date de réalisation · 7 décembre 2026

## Audit et périmètre

L’audit a couvert la configuration, les quatre agents, le graphe LangGraph, le chargeur `IntrusionPredictor`, les artefacts et les rapports des jours 2 et 3. Les 13 tests existants ont réussi dans `intrusion_ai` avant les modifications. Les CSV CICIDS2017, les Parquet de corrélation et les modèles locaux étaient disponibles. L’inventaire du projet et du OneDrive accessible n’a retrouvé ni PCAP ni journal Bro/Zeek ou Suricata utilisable. L’archive Bro mentionnée dans le rapport du jour 2 reste à localiser. Les adaptateurs Zeek et Suricata ont été exercés avec des fixtures de test synthétiques. [Validation du jour 2](validation_jour2.md) · [Validation du jour 3](validation_jour3.md)

## Du flux à l’incident

| Terme | Rôle dans le projet |
| --- | --- |
| Événement | Observation individuelle, datée si le fichier le permet, émise par une source et conservée avec sa provenance. |
| Flux | Observation qui résume un échange réseau, avec les adresses, les compteurs et la durée que le capteur a effectivement fournis. |
| Signal | Indication produite par un capteur ou un modèle. Dans les compteurs de cette phase, un signal ML est une décision positive au seuil sauvegardé. |
| Alerte | Signal qu’un capteur ou le détecteur transmet pour examen. Une alerte Suricata conserve sa signature et sa gravité d’origine. |
| Incident | Regroupement futur d’alertes et d’observations liées à un même fait réseau, avec leurs preuves et leur chronologie. |

## Collecteur-Flux et contrat commun

Le lecteur parcourt une source locale progressivement. Le collecteur valide et normalise un lot. Un enregistrement structurellement illisible est rejeté et compté avec son motif. Un événement partiel est conservé avec les valeurs inconnues à `None` et des indicateurs `missing:…` ou `invalid:…`. Cette distinction permet de garder une alerte native dont certains champs sont absents.

| Champs | Convention |
| --- | --- |
| `event_id`, `capture_id`, `sensor`, `event_type` | L’identifiant d’événement combine source, chemin, capture et ligne. La capture est fournie par l’opérateur ou prend le nom du fichier. Le type indique flux ou alerte. |
| `timestamp_start`, `timestamp_end`, `timestamp_precision` | Précision du début dans la source. Les heures avec fuseau sont normalisées en UTC. Les heures CIC restent locales. Une date absente ou invalide reste nulle. Python représente les dates à la microseconde. Le texte source et un indicateur qualité préservent la trace d’une précision plus fine. |
| `source_ip`, `destination_ip`, `source_port`, `destination_port`, `protocol` | Adresses IPv4/IPv6 validées, ports de 0 à 65 535, protocoles courants normalisés. |
| `flow_duration_us`, `forward_packets`, `backward_packets`, `forward_bytes`, `backward_bytes` | Durée en microsecondes et compteurs natifs dans chaque sens. Le capteur détermine la sémantique du sens et des octets. |
| `features`, `signature`, `severity` | Mesures CIC candidates séparées de la signature et de la gravité natives Suricata. |
| `provenance`, `data_quality` | Chemin, ligne physique, identifiant natif, index de ligne CIC et métadonnées associées quand disponibles, texte temporel d’origine et indicateurs de qualité. |
| `observed_at`, `observed_at_precision` | Heure de l’enregistrement EVE, distincte du début de son flux. |

### Adaptateurs

- **CICIDS2017 GeneratedLabelledFlows.** Le lecteur sélectionne les champs réseau et numériques dans le CSV, en écartant le label. En mode échantillon borné, `--metadata` lit le Parquet de corrélation du jour 2 par lots, puis associe les métadonnées par capture et index de ligne **du même export**. L’adaptateur vérifie aussi le Flow ID et l’horodatage brut. L’horloge locale candidate reste une estimation sans fuseau et garde sa précision d’origine, généralement à la minute. Aucun rapprochement par position avec MachineLearningCSV n’intervient. La fin du flux reste inconnue dans le contrat CIC.
- **Zeek/Bro conn.log.** Le TSV utilise les déclarations du séparateur, des champs, des types et des marqueurs de valeurs absentes. Le JSON est lu ligne par ligne. Le collecteur garde le `uid`, lit les compteurs originator/responder et convertit la durée de secondes en microsecondes. La convention de durée Zeek exclut certains derniers paquets. La fin du flux reste nulle. [Documentation conn.log](https://docs.zeek.org/en/current/reference/logs/conn.html) · [Documentation du format Zeek](https://docs.zeek.org/en/current/tutorial/logs.html)
- **Suricata EVE JSON Lines.** Les types `flow` et `alert` sont conservés, avec le `flow_id` exact, y compris pour les grands entiers. Une durée est calculée à partir d’un début et d’une fin valides et ordonnés. Pour une alerte, `observed_at` peut exister avec un début de flux nul. La gravité reste la valeur Suricata. Les autres types EVE sont comptés comme hors périmètre. [Documentation EVE JSON](https://docs.suricata.io/en/latest/output/eve/eve-json-format.html)

## Caractéristiques et abstention

La famille à quatre variables attend, dans cet ordre, `flow_duration` (µs), `total_fwd_packets` (paquets), `total_backward_packets` (paquets), puis `flow_packets_s` (paquets/s). La famille à dix variables utilise l’ordre de `CIC_FEATURES`, vérifié avec les unités du manifeste de chaque modèle et avec le transformeur chargé. Les six autres mesures concernent le nombre d’octets dans les deux sens, le débit d’octets, l’intervalle moyen entre paquets, leur longueur moyenne et le compteur SYN. [Manifeste du jour 3](../models/jour3/manifest.json)

Pour CIC, on privilégie le débit fourni par CICFlowMeter. Quand il est indisponible et que la durée strictement positive et les deux compteurs sont valides, l’adaptateur calcule `(aller + retour) × 1 000 000 / durée_us` et le signale dans la qualité. Les autres caractéristiques exigées doivent être présentes et finies dans la plage numérique du modèle. Le filtrage préserve le prétraitement sauvegardé et s’abstient sur les entrées incomplètes.

| Compatibilité | Décision |
| --- | --- |
| Confirmée (`confirmed`) | Flux CICIDS2017 complet selon le contrat et la famille choisie. Les mesures proviennent de la convention CICFlowMeter. |
| Potentielle (`potential`) | Les compteurs et la durée permettent un calcul dans la convention du capteur Zeek/Suricata. L’équivalence avec les quatre mesures CIC reste à établir. Abstention. |
| Non validée (`unvalidated`) | Le schéma à dix variables d’un autre capteur ou une alerte native ne dispose pas d’un chemin d’inférence validé. Abstention. |
| Données insuffisantes (`insufficient`) | Une durée est nulle ou des variables requises sont indisponibles, invalides ou hors plage. Abstention. |

Les horodatages invalides et les IP absentes sont visibles dans les indicateurs qualité. Ces champs restent extérieurs à la matrice ML. Une observation peut donc recevoir un score si ses seules caractéristiques ML sont valides.

## Détecteur-AnomaliesML et LangGraph

Le détecteur charge à la première utilisation le couple Random Forest / Isolation Forest de la famille choisie via `IntrusionPredictor`. Un cache par dossier et famille réutilise les modèles et leurs transformeurs entre les lots. Chaque flux compatible donne deux résultats indépendants. Chaque résultat contient l’identifiant d’événement, l’identifiant et le nom du score du modèle, le score, le seuil sauvegardé et la décision. Le score RF est celui de `predict_proba` pour la classe intrusion, sans calibration établie. Le score IF est `-score_samples`, un score d’anomalie. Une décision positive crée une référence d’alerte ML.

Le graphe suit **Collecteur-Flux → Détecteur-AnomaliesML → Corrélateur-Temporel → Rapporteur-SOC**. Le collecteur remplace les enregistrements d’entrée par les événements normalisés du lot. Les modèles et les abstentions référencent `event_id` pour retrouver les champs et la provenance dans `flows`. Les alertes natives restent accessibles par référence même en cas d’abstention. Les deux derniers agents sont encore des squelettes. La CLI agrège seulement les compteurs entre les invocations. Le futur corrélateur devra gérer les rapprochements aux frontières des lots.

## Démonstration réelle

Échantillon déterministe constitué des 4 096 premiers enregistrements de l’export GeneratedLabelledFlows du vendredi après-midi DDoS, par lots de 512. Chaque famille utilise le même CSV et le même fichier de métadonnées, dans un processus Python distinct. Les résultats portent sur les entrées et les sorties du pipeline.

| Mesure | RF-10 + IF-10 | RF-4 + IF-4 |
| --- | ---: | ---: |
| Événements lus | 4 096 | 4 096 |
| Événements valides structurellement | 4 096 | 4 096 |
| Événements rejetés | 0 | 0 |
| Événements compatibles | 4 092 | 4 092 |
| Prédictions | 8 184 | 8 184 |
| Signaux ML, décisions positives | 6 | 23 |
| Abstentions | 4 | 4 |
| Motif des abstentions | Durée nulle | Durée nulle |
| Alertes natives | 0 | 0 |
| Temps mesuré, métadonnées et premier chargement inclus | 8,743 s | 9,164 s |

Les quatre flux à durée nulle avaient aussi un débit d’octets et un débit de paquets invalides. Les 4 096 horodatages sont locaux, au sens de l’horloge de la capture, sans fuseau assigné. Le nombre de signaux décrit la sortie opérationnelle de cet échantillon. La précision et le rappel nécessitent une évaluation avec les labels. Les seuils du jour 3 ont été appliqués tels que sauvegardés.

Reproduction depuis la racine du projet dans PowerShell.

```powershell
. .\activate-intrusion.ps1
$day4Capture = 'Friday-WorkingHours-Afternoon-DDos.pcap_ISCX'
foreach ($day4Family in 10, 4) {
    python main.py --sensor cicids2017 `
        --input "data/raw/cicids2017/GeneratedLabelledFlows/$day4Capture.csv" `
        --metadata "data/processed/cicids2017/correlation/$day4Capture.parquet" `
        --limit 4096 --batch-size 512 --family $day4Family
}
python -m unittest discover -s tests -v
```

## Tests et statut

Les **25 tests** ont réussi en 51,395 s sous Python 3.11.18 dans `intrusion_ai`. Les 12 nouveaux tests couvrent les trois formats, les champs manquants ou mal formés, les dates, les unités, les erreurs de lecture, la récupération après une ligne CSV illisible, les valeurs non finies ou hors plage, le chargement et le cache des modèles, l’inférence, les abstentions, la conservation des alertes natives, les lots et l’indépendance vis-à-vis des labels.

**Jour 4 validé sur l’intégration CICIDS2017.** La validation des adaptateurs Zeek et Suricata repose sur des fixtures. La validation multi-capteurs exige des journaux produits sur une même observation réseau, la vérification des horloges, du sens et de la segmentation des flux, puis la mesure de l’équivalence des variables. Sur CICIDS2017, le RF-10 reste une référence expérimentale avec 28,06 % de rappel au test du jour 3, et les deux Isolation Forest ont un rappel nul aux seuils retenus. La prochaine phase portera sur la corrélation et la mesure de la réduction du volume d’alertes. UNSW-NB15 reste en attente des CSV officiels. [Résultats du jour 3](validation_jour3.md)
