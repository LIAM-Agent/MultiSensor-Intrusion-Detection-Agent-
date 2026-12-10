# Validation du jour 7 — Checksums, corrélation et vérité terrain

## Protocole

L’analyse réutilise les deux extraits vérifiés du mercredi CICIDS2017. Le pilote contient **564 178 paquets**. La fenêtre fixée de développement T+60 à T+90 minutes en contient **470 016**. Les digestats PCAP et le SHA-256 des règles sont contrôlés par le rejeu. Les règles Suricata **53 700** restent identiques, ainsi que la fenêtre de corrélation de **60 s**, le retard accepté de **120 s**, le traitement par lots de **512** et la capacité de **8 192 groupes**. La comparaison A/B/C utilise **64 preuves** avant le balayage séparé des limites.

| Variante | Traitement |
| --- | --- |
| A | Journaux d’origine et corrélation commune des alertes natives. Pour le pilote, les incidents complets du jour 6 sont réutilisés. Pour le développement, le calcul reproduit les 3 989 incidents de référence. |
| B | Classer les signatures de checksum séparément. Corréler les autres alertes dans une vue dédiée. Les journaux A d’origine et les diagnostics restent disponibles, avec leurs références et distributions. Les observations sans signal continuent d’alimenter l’horloge du corrélateur. |
| C | Relire chaque PCAPNG en Suricata 8.0.8 avec `-k none`, après `suricata -T`, en conservant la configuration de détection, les règles et le même journal Zeek. Seuls les chemins de sortie et de cache sont isolés. |

C est une perturbation pour l’analyse de sensibilité, sans recommandation de déploiement. Le profil système et les fichiers bruts ne sont pas modifiés. Le pilote A inclut l’écriture des rapports SOC du jour 6. Les autres mesures utilisent une passe d’évaluation sans la rédaction SOC complète. L’essai à 128 preuves écrit en plus les documents et références d’indexation. Les temps muraux mesurés sous exécutions concurrentes indiquent un coût dans ces conditions. Le RSS est le pic du processus Python échantillonné à 50 ms, incluant l’interpréteur et ses bibliothèques. [Options de Suricata 8.0.8](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html) · [Traitement hors ligne des PCAP](https://docs.suricata.io/en/suricata-8.0.8/capture-hardware/pcap-file.html)

## Audit des signatures natives

Le CSV agrège les alertes par GID, SID, révision, signature, catégorie, gravité, classification et provenance `pkt_src`. La provenance reste consultable à la ligne EVE. Les diagnostics de checksum sont identifiés par le GID 1 et le libellé exact du diagnostic checksum du moteur. Les autres signatures préfixées par `SURICATA` sont comptées comme autres événements du moteur. Les autres règles constituent le reste des alertes IDS. Cette classification décrit l’origine ou la nature du diagnostic. Elle ne valide aucun événement comme incident d’intrusion.

| Signature principale | GID:SID:révision | Catégorie / gravité | Pilote A | Développement A |
| --- | --- | --- | ---: | ---: |
| SURICATA TCPv4 invalid checksum | 1:2200074:2 | Generic Protocol Command Decode / 3 | 150 538 | 35 413 |
| SURICATA UDPv6 invalid checksum | 1:2200078:2 | Generic Protocol Command Decode / 3 | 6 | 0 |
| Total des diagnostics checksum | | | **150 544** | **35 413** |
| Autres signatures Suricata | | | 203 | 1 283 |
| Autres signatures IDS | | | 28 | 105 |

Le SID TCPv4 provient de `wire/pcap`. L’enquête montre aussi des alertes EtherType, Kerberos, HTTP et ET. Certains libellés ET signalent une activité informative ou administrative. Le nombre brut d’alertes ne dénombre donc pas des attaques indépendantes. [Distributions du pilote](output/jour7/audit-pilote-verified/A-signatures.csv) · [Distributions de développement](output/jour7/audit-dev-verified/A-signatures.csv) · [Graphiques des signatures, catégories et gravités](output/jour7/distributions-alertes.png)

## Investigation TShark

L’installation 4.2.2 expose `tcp.checksum.status`, `tcp.checksum.partial`, `tcp.checksum_calculated`, `ip.checksum.status`, `frame.len` et `frame.cap_len`. Le contrôle active `tcp.check_checksum:TRUE` et `ip.check_checksum:TRUE`. Pour chaque extrait, 128 numéros sont pris systématiquement dans les `pcap_cnt` triés du SID 2200074 et 256 numéros dans une grille à pas 101 sans diagnostic checksum EVE connu. Le contrôle n’est pas une classe de vérité terrain. Le lien SID–paquet est revérifié par numéro, horodatage à 1 µs près et quadruplet d’adresses et ports. La troncature testée est `frame.cap_len < frame.len`.

| Contrôle reproductible | Pilote | Développement |
| --- | ---: | ---: |
| Paquets SID 2200074 reliés sans divergence de temps ni d’extrémités | 128 / 128 | 128 / 128 |
| Checksums partiels, statut numérique TShark 1 | 128 | 128 |
| Paquets SID tronqués au sens caplen < wirelen | 0 | 0 |
| Témoins TCP de statut 1, sans marqueur partiel | 252 | 231 |
| Témoins sans statut TCP disponible | 4 | 25 |
| Témoins tronqués | 0 | 0 |

Le statut `1` indique un checksum classé valide par le dissector, y compris la forme partielle signalée séparément par `tcp.checksum.partial`. Aucun des 256 paquets ciblés n’a le statut `0` pour un checksum déclaré mauvais par TShark. Les avertissements de dissection LDAP/CLDAP signalés pendant la lecture complète du pilote n’ont pas empêché la vérification des 128 paquets de l’échantillon. [Échantillon du pilote](output/jour7/audit-pilote-verified/packet-sample.tsv) · [Échantillon de développement](output/jour7/audit-dev-verified/packet-sample.tsv)

Un checksum partiel est compatible avec le calcul différé côté interface. La méthode de capture et les réglages du matériel d’origine ne sont pas établis par ces paquets. L’échantillon ne démontre pas que l’offloading soit à l’origine de chaque checksum signalé. Les compteurs et la longueur capturée doivent être lus conjointement. [Guide Wireshark sur les checksums et l’offloading](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvChecksums) · [Référence des champs TCP](https://www.wireshark.org/docs/dfref/t/tcp.html) · [Codes de statut Wireshark](https://www.wireshark.org/docs/wsar_html/proto_8h.html)

## Résultats de la corrélation

La réduction est `100 × (alertes éligibles − incidents correspondants) / alertes éligibles`. Si le dénominateur est nul, le taux est non applicable. Pour A et C, la vue hors checksum compte les incidents existants portant au moins une alerte hors checksum. B recalcule les incidents sur les alertes hors checksum seules. L’écart entre ces deux lectures mesure l’incidence du regroupement avec les diagnostics. Chaque vue conserve un dénominateur cohérent.

ABC_RESULTS

Le rejeu C utilise les mêmes empreintes et recharge les **53 700 règles** sur chaque extrait. Les diagnostics ne disparaissent pas avec `-k none`. Les deux expériences conservent exactement **150 544** et **35 413** diagnostics de checksum. Les alertes restantes diminuent de **5** et **19**, respectivement. Les **1 764** flows du pilote et les **23 749** flows de développement ont tous une correspondance unique entre A et C sur le quintuplet orienté et le début de flux, avec fin et compteurs identiques. Ce contrôle ne compare pas l’intégralité de la reconstruction applicative. Les compteurs `tcp.invalid_checksum` présents dans les statistiques A sont absents des statistiques C alors que les alertes de signature persistent dans EVE. L’expérience indique qu’appliquer l’option de sensibilité et exclure les diagnostics de la vue de revue ont des effets distincts. [Comparaison A/C du pilote](output/jour7/audit-c-pilote/audit.json) · [Comparaison A/C de développement](output/jour7/audit-c-dev/audit.json)

Les observations Zeek contextualisent des alertes Suricata. Elles ne fournissent pas un vote d’alerte indépendant. La réduction concerne le nombre d’objets à examiner dans ce pipeline. Elle ne mesure ni un changement du taux de faux positifs, ni le rappel, ni la fatigue d’analystes humains.

## Limite de preuves et risque de regroupement

| Limite | Incidents | Clôtures à la limite | Incidents à plusieurs quintuplets | Incidents avec contexte Zeek | Preuves natives conservées | RSS de pointe (Mio) | Temps (s) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 3 989 | 307 | 57 | 3 126 | 36 801 | 182,207 | 257,465 |
| 128 | 3 801 | 116 | 55 | 2 952 | 36 801 | 184,668 | 267,889 |
| 256 | 3 727 | 37 | 54 | 2 886 | 36 801 | 188,145 | 269,763 |
| 512 | 3 699 | 6 | 54 | 2 859 | 36 801 | 191,289 | 273,311 |

La portée temporelle maximale reste inférieure à **60 s**. Les incidents à plusieurs signatures passent de **203** à **201** et ceux qui mélangent checksums et autres signatures de **194** à **192** entre 64 et 512 preuves. Ces observations sont des indicateurs de risque de regroupement, sans annotation métier permettant de classer les regroupements comme corrects ou incorrects. Les fermetures par saturation des 8 192 groupes sont nulles. Les pics de preuves ouvertes après un lot passent de **3 299** à **7 142** sur le balayage.

**128 preuves est le réglage proposé pour le développement**, avec la vue B hors checksum et la conservation séparée de toutes les références. Par rapport à 64, il évite **191 clôtures** dues à la limite pour environ **2,46 Mio** de RSS mesuré de plus. Les limites 256 et 512 diminuent encore les découpages, avec un nombre maximal de preuves par incident et des pics de preuves ouvertes plus élevés. La valeur par défaut du projet reste 64 et le réglage proposé se choisit avec `CORRELATION_MAX_EVIDENCE=128`. [Mesures de capacité](output/jour7/limites.csv) · [Graphique de capacité](output/jour7/limites-preuves.png)

## Compatibilité ML et vérité terrain

L’étude reconstruit les **21 249 paires** uniques Zeek/Suricata déjà observées, à quintuplet identique, début à ±1 ms et orientation identique. Les variables sont la durée en µs, les deux compteurs en paquets et le débit en paquets/s dérivé des deux compteurs et d’une durée positive.

| Variable | Concordance exacte | Écart absolu médian | P90 | P99 |
| --- | ---: | ---: | ---: | ---: |
| Durée | 0 % | 0,116 µs | 29 227,753 µs | 270 410 288,471 µs |
| Paquets aller | 93,40 % | 0 | 0 | 3 |
| Paquets retour | 84,38 % | 0 | 1 | 23 |
| Débit | 0 % | 0,000281 paquet/s | 12,210 paquets/s | 250,222 paquets/s |

**14 570 durées** concordent à 1 µs près. L’égalité numérique exacte peut être affectée par la représentation décimale. Le maximum observé dépasse **1 733 s**. Les désaccords de comptage et les écarts en queue persistent après conversion des unités. Zeek et Suricata diffèrent dans leurs règles de segmentation, d’orientation et de fin des connexions. L’équivalence avec les mesures CICFlowMeter reste non prouvée. [Distributions ML](output/jour7/ml/ecarts-ml.json) · [Courbes cumulées des écarts](output/jour7/ml/ecarts-ml.png)

L’essai de rapprochement des métadonnées CICIDS2017 lit le Parquet de l’export GeneratedLabelledFlows du mercredi **sans colonne de label**, par quintuplet et intervalle permis par l’horodatage local. En supposant l’heure du CSV en UTC, **88** paires ont un candidat unique. Sous l’hypothèse exploratoire UTC−3, **17 793** paires ont un candidat unique, **3 359** sont ambiguës et **97** n’en ont aucun. Les **17 793** candidats uniques ont une résolution à la minute et correspondent à **17 792** lignes distinctes. Parmi eux, **17 786** concordent aussi en orientation. Le décalage est cohérent avec les volumes d’association et la première heure observable, mais le début réel reste discret à la minute. Un candidat unique ne prouve pas que les deux outils ont segmenté les mêmes paquets. Un incident peut réunir plusieurs connexions. Les labels du CSV ne fournissent pas de vérité terrain d’incidents pour ces rapports. Aucune prédiction ML, précision, rappel ou mesure de faux positifs n’est publiée pour ces capteurs.

## Contrat pour une future indexation

Le mapping versionné contient le digest de capture, l’horodatage source et sa précision, les capteurs, les signatures, la priorité, le nombre d’alertes, la qualité, les diagnostics, le statut ML et une référence vers les preuves. Un document d’incident reste compact même si son groupe agrège de nombreuses preuves. Chaque ligne de preuve contient l’empreinte du journal brut, le numéro de ligne, le capteur, l’identifiant natif et le rôle du signal. Les identifiants de preuves dépendent de la capture, du capteur, du SHA-256 du journal et de la ligne. L’identifiant d’incident dépend des preuves portant une alerte et reste stable lors d’un déplacement de fichiers qui conserve les octets. Une resegmentation des incidents ou un nouveau journal produit des identifiants différents.

L’export réel à **128 preuves** comporte **3 801 documents** et **40 154 références**, dont **36 801 alertes natives**. Le contrôle a vérifié les pointeurs, les deux empreintes de journaux et l’absence de double vote Zeek. Le prototype dissocie le résumé et l’archive de preuves en sortie. La mémoire de corrélation conserve encore les preuves du groupe tant qu’il est ouvert, dans la limite expérimentée. [Mapping d’indexation](../storage/incident-index-v1.json) · [Incidents NDJSON](output/jour7/dev-128.incidents.ndjson) · [Preuves NDJSON](output/jour7/dev-128.proofs.ndjson) · [Validation de l’export](output/jour7/validation-index.json)

## Reproduction et tests

Les commandes utilisent de nouveaux dossiers de sortie. Les rejeux C utilisent WSL Ubuntu. Les évaluations Python utilisent `intrusion_ai`. Pour le pilote, remplacer `rejeu-dev-t60-t90` par `rejeu-pilote-et` et adapter les suffixes. Les chemins `BASE`, `VARIANTE` et `SORTIE` représentent les dossiers du rejeu d’origine, du rejeu de sensibilité et du dossier de résultats.

```powershell
. .\activate-intrusion.ps1
$base = 'reports/output/jour6/rejeu-dev-t60-t90'
$variante = 'reports/output/reproduction-jour7/rejeu-c-dev'
wsl -d Ubuntu --exec bash sensors/replay_day7.sh $base $variante
wsl -d Ubuntu --exec python3 audit_alerts_day7.py $base reports/output/reproduction-jour7/audit-dev --variant $variante
python evaluate_day7.py $base reports/output/reproduction-jour7/B.json --non-checksum
python evaluate_day7.py $base reports/output/reproduction-jour7/C.json --replay $variante
foreach ($cap in 64,128,256,512) {
    python evaluate_day7.py $base "reports/output/reproduction-jour7/A-$cap.json" --max-evidence $cap
}
python ml_day7.py $base reports/output/reproduction-jour7/ml
python -m unittest discover -s tests -v
```

Pour recréer les figures et la synthèse à partir des résultats nommés comme dans ce rapport, lancer `python summaries_day7.py`. Les archives d’origine ne sont pas réécrites.

**47 tests existants réussis avant changement. 52 tests réussis après changement.** Les cinq ajouts vérifient la classification, la conservation sous plusieurs limites de preuves, la fenêtre temporelle, les dénominateurs et la projection d’incidents multi-capteurs avec identifiants et preuves stables.

**Statut du jour 7.** Validation scientifique des comparaisons hors ligne et de la conservation des preuves sur les deux extraits. L’explication du checksum reste partielle. La compatibilité ML, la validation des labels au niveau des incidents et l’effet auprès d’analystes restent ouverts. Le mapping et les exports sont préparés pour une étape d’indexation ultérieure.
