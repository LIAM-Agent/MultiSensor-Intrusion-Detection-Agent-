# Validation du jour 6 — Rejeu hors ligne et capacité de corrélation

8 décembre 2026

**Statut.** Le jour 6 est validé pour l’intégration multi-capteurs hors ligne. Le pilote de cinq minutes et l’expérience de développement de trente minutes ont produit des journaux réels Zeek et Suricata et des rapports SOC LangGraph. Chaque paire de capteurs a analysé le même PCAPNG. La copie privée du profil Suricata a permis de charger les règles installées sans modifier le profil système. L’équivalence avec CICFlowMeter n’est pas démontrée et l’inférence ML sur ces capteurs reste désactivée.

## Audit de l’environnement

| Élément | Vérification |
| --- | --- |
| Docker | Client 29.2.0 installé. Le contexte `desktop-linux` vise un moteur arrêté ou indisponible. |
| Compose | Version 5.0.2. `docker compose config` lit le fichier du dépôt, dont la liste de services reste vide. |
| WSL | Ubuntu 24.04.4 LTS démarre en version 2. La distribution Docker Desktop est aussi en version 2. Le premier inventaire était refusé dans le bac à sable et a réussi avec l’autorisation d’exécution. |
| Capteurs | Versions vérifiées sous Ubuntu WSL2 après l’installation manuelle. Zeek 8.0.12 sous `/opt/zeek/bin/zeek`, Suricata 8.0.8, TShark/Editcap/Capinfos 4.2.2 et jq 1.7. |
| Accès Suricata | Le profil système reste protégé. L’opérateur a créé `~/ids-jour6-profile/`. Le script dérive la configuration de cette copie et donne priorité aux fichiers auxiliaires lisibles. Le profil et les règles installés sont conservés. |
| Mémoire Windows | 31,69 Gio visibles et 19,33 Gio libres au moment de la mesure via CIM. |
| Disque | 123,25 Gio libres sur C: selon Windows. Le système de fichiers WSL déclarait 954 Gio libres dans son disque virtuel. L’espace disponible sur le disque hôte reste la contrainte matérielle. |
| Capture et journaux | Le PCAP déjà présent dans le projet a été réutilisé après vérification. Capinfos et SHA-256 confirment le format et l’intégrité. 84 Gio libres ont été vérifiés sur C: lors de cette reprise. |
| Conda | Les commandes de test et de mesure utilisent l’interpréteur `intrusion_ai`, Python 3.11.18. |

## Préparation manuelle et commandes

1. La capture **`data/raw/cicids2017/pcap/Wednesday-workingHours.pcap`** est prête. Les trois exemplaires locaux pèsent chacun **13 420 789 612 octets** et leur SHA-256 correspond à l’empreinte publiée, `cd2674db7559a53f24bc03be3239b315700174ccaef72d10f5edc4c1a08f6186`. [Fiche officielle CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) · [Miroir et SHA-256](https://huggingface.co/datasets/bvsam/cic-ids-2017/blob/main/pcap/Wednesday-workingHours.pcap)
2. Depuis PowerShell à la racine du projet, utiliser le profil privé déjà préparé. Utiliser de nouveaux dossiers de sortie pour répéter les commandes. Le dernier argument réutilise les journaux Zeek déjà associés à l’empreinte de l’extrait.

```powershell
wsl -d Ubuntu -- capinfos reports/output/jour6/extraits/wednesday-5min-editcap.pcapng
wsl -d Ubuntu -- bash sensors/replay_day6.sh reports/output/jour6/extraits/wednesday-5min-editcap.pcapng reports/output/jour6/rejeu-pilote-reproduction /chemin/vers/le/profil-suricata/var/lib/suricata/rules/suricata.rules '-' /chemin/vers/le/profil-suricata/etc/suricata/suricata.yaml reports/output/jour6/pilot-zeek
. .\activate-intrusion.ps1
$env:CORRELATION_WINDOW_SECONDS = '60'
$env:CORRELATION_MAX_GROUPS = '8192'
python sensor_day6.py reports/output/jour6/rejeu-pilote-reproduction reports/output/jour6/soc-pilote-reproduction
python -m unittest discover -s tests -v
```

L’extrait temporel couvre les **120 secondes** à partir de l’horodatage du premier paquet enregistré, borne finale exclue. La signature binaire indique du **PCAPNG**, malgré l’extension `.pcap` du téléchargement. `pcap_excerpt_day6.py` lit la capture entière pour tenir compte des enregistrements éventuellement désordonnés. Il conserve les sections, les descriptions d’interface, ainsi que les octets et l’ordre de lecture des blocs de paquets sélectionnés. Le manifeste JSON associe la fenêtre et les empreintes de la capture d’origine et de l’extrait. Le script de rejeu vérifie l’empreinte de l’extrait et reporte sa provenance dans `replay.json`. Une tranche peut couper une connexion à ses frontières et ne contient pas nécessairement de déclenchement de règle. Le script conserve aussi l’option de sélection par numéros de paquets avec `editcap -r`. [Manuel Editcap](https://www.wireshark.org/docs/man-pages/editcap.html)

Pour régénérer l’extrait dans un nouveau dossier, depuis le projet sous PowerShell.

```powershell
. .\activate-intrusion.ps1
python pcap_excerpt_day6.py data/raw/cicids2017/pcap/Wednesday-workingHours.pcap reports/output/jour6/reproduction/wednesday-120s.pcapng --duration-seconds 120
```

Les deux moteurs lisent le même fichier hors ligne. Zeek conserve `conn.log` et `notice.log` si celui-ci existe. Suricata reprend les réglages du paquet et écrit les types EVE `flow` et `alert`. `-S` force le jeu de règles indiqué. Le script exige un nombre positif de règles effectivement chargées à la validation `-T` et pendant le rejeu, puis écrit le compte, les versions et les empreintes dans `replay.json`. Un échec laisse les diagnostics à inspecter. [Rejeu Zeek](https://docs.zeek.org/en/current/quickstart.html) · [Options Suricata](https://docs.suricata.io/en/suricata-8.0.8/command-line-options.html)

### Contrôle initial de lisibilité, avant le pilote de cinq minutes

Le lecteur a analysé **13 788 878 paquets** dans la capture originale, avec un en-tête d’interface Ethernet et une résolution de **1 microseconde**. L’extrait initial contient **28 762 paquets**, pour **29 788 048 octets**, sur `[2017-07-05 11:42:42.084372 UTC, 2017-07-05 11:44:42.084372 UTC[`. La relecture a confirmé le nombre de paquets, l’appartenance à la fenêtre et le SHA-256 `f987333b354791d6ce46545897631d603082b732bf9350c27cf794fa0c361d37`. La capture complète compte **12 654 inversions adjacentes d’horodatage**. L’extrait initial en conserve **7**, avec leur position relative d’origine. Capinfos a depuis confirmé le format et l’empreinte de l’original et du pilote de cinq minutes. [Extrait PCAPNG initial](output/jour6/extraits/wednesday-120s.pcapng) · [Manifeste de l’extrait initial](output/jour6/extraits/wednesday-120s.json)

## Intégration LangGraph

### Résultats réels du pilote Zeek

Le pilote utilise les cinq premières minutes en UTC, définies avant le rejeu. L’expérience de développement de 30 minutes a été fixée à l’avance entre **T+60 et T+90 minutes**, soit de **12:42:42.084372 à 13:12:42.084372 UTC** le 5 juillet 2017. Cette seconde fenêtre est indépendante des alertes et de la réduction observées pendant le pilote.

```powershell
wsl -d Ubuntu -- env TZ=UTC editcap -A 2017-07-05T11:42:42.084372Z -B 2017-07-05T11:47:42.084372Z data/raw/cicids2017/pcap/Wednesday-workingHours.pcap reports/output/jour6/extraits/wednesday-5min-editcap.pcapng
wsl -d Ubuntu -- env TZ=UTC capinfos reports/output/jour6/extraits/wednesday-5min-editcap.pcapng
```

Le PCAPNG produit par Editcap a été relu intégralement. Il contient **564 178 paquets** dans la fenêtre, pèse **736 274 572 octets** et sa durée observée est de **299,999907 s**. Son SHA-256 est `21793fc33388e198490ef14b0b02ea8a0fba4730c39ca1bb0a8c306e3b1f84b9`. Les **86 inversions de paquets** sont d’au plus **1 µs** et l’extrait principal conserve leur ordre source. La différence d’une heure entre la sortie Capinfos manuelle et le relevé sous `TZ=UTC` correspond à l’affichage de l’horloge locale. Les horodatages CSV CICIDS2017 restent locaux avec fuseau non établi. Aucune association temporelle CSV–PCAP n’est effectuée. [Manifeste du pilote](output/jour6/extraits/wednesday-5min-editcap.json)

Zeek a relu le PCAPNG directement en **7,20 s**. Le pilote a produit **2 053 connexions**, **3 348 enregistrements DNS** et **420 enregistrements HTTP**, sans fichier `notice.log`. Les 2 053 connexions ont été analysées par les quatre agents avec une fenêtre de 60 s et une capacité de 8 192. Les IP, ports, protocoles, identifiants natifs et horodatages étaient disponibles dans les 2 053 événements valides. Aucun événement n’a été rejeté. Les **2 053 abstentions** se répartissent en 2 031 équivalences capteur non validées et 22 durées ou compteurs indisponibles. Il n’y a eu ni prédiction ML, ni alerte, ni incident, ni clôture anticipée sur ce passage Zeek. La réduction du volume y est indéfinie. Le passage LangGraph a pris **1,305 s**. [Audit du pilote](output/jour6/pilot-zeek/audit.json) · [Connexions](output/jour6/pilot-zeek/conn.log) · [DNS](output/jour6/pilot-zeek/dns.log) · [HTTP](output/jour6/pilot-zeek/http.log)

Pour mesurer l’influence de l’ordre, `reordercap` a produit une **copie de contrôle** de 564 178 paquets sans inversion. Le rejeu Zeek sur cette copie a conservé les mêmes volumes. Après exclusion des UID générés par chaque exécution, **deux enregistrements de connexion et cinq DNS** différaient sur chaque sortie. Les 420 lignes HTTP concordaient. Le journal de connexions présentait encore **465 inversions** de dates sur la copie ordonnée, contre **472** sur le pilote. Le tri des paquets n’impose donc pas l’ordre des horodatages des événements émis par Zeek. L’extrait principal reste le fichier d’origine produit par Editcap. L’influence de l’ordre sur Suricata et sur la corrélation conjointe reste à mesurer. [Comparaison du contrôle ordonné](output/jour6/pilot-zeek-ordered-control/comparison.json)

### Profil privé et résultat Suricata du pilote

La préparation déjà réalisée par l’opérateur a copié le profil et les règles dans un dossier privé. Le bloc ci-dessous documente cette étape pour un nouvel environnement.

```bash
umask 077
profil="$HOME/ids-jour6-profile"
mkdir -m 700 "$profil" && (
  set -o pipefail
  sudo tar -C / -cf - etc/suricata var/lib/suricata/rules/suricata.rules |
    tar --no-same-owner --no-same-permissions -xf - -C "$profil"
)
```

La vérification `suricata -T` et le rejeu du pilote ont chargé **53 700 règles**, avec zéro échec et zéro règle ignorée. Le SHA-256 des règles chargées est `4516701d928eb2b66a36b07854bff808a0ed8314d53250d054fbc670cb1212d3`. Suricata 8.0.8 a lu directement les **564 178 paquets** du PCAPNG et produit **150 775 alertes** et **1 764 événements flow** dans `eve.json`, ainsi que `fast.log` et `stats.log`. Les compteurs de lecture et d’alertes de `stats.log` concordent. Le compteur EVE a été recalculé depuis les lignes JSON. Le temps end-to-end de la commande Suricata était de **110,285 s** avec initialisation. Zeek n’a pas été relancé sur le pilote. Le manifeste enregistre le dossier réutilisé et conserve le même SHA-256 de capture pour les deux sources.

`HOME_NET` inclut `192.168.0.0/16`, `10.0.0.0/8` et `172.16.0.0/12`. Dans le pilote, **1 261 flows** vont d’une adresse interne à une autre, **466** vers l’extérieur, **6** de l’extérieur vers l’intérieur et **31** entre adresses externes au sens de cette configuration. Ces plages classent la majeure partie des flows observés et influencent l’orientation des signatures. Aucune plage n’a été modifiée pour augmenter les alertes.

Le pilote a produit **150 538 alertes `SURICATA TCPv4 invalid checksum`**, SID 2200074, soit **99,84 %** de toutes ses alertes. Elles décrivent une anomalie de décodage observée dans la trace et ne constituent pas des intrusions confirmées. Les réglages de vérification des sommes de contrôle restent ceux du profil. Au pilote, le moteur a signalé le chemin système inaccessible du fichier de seuils et du cache Hyperscan. La copie privée du fichier de seuils contient zéro directive active. La configuration de développement pointe vers la copie privée et vers un cache sous le répertoire du rejeu. [Manifeste du rejeu](output/jour6/rejeu-pilote-et/replay.json) · [Audit EVE et signatures](output/jour6/rejeu-pilote-et/audit-reel.json) · [Validation Suricata](output/jour6/rejeu-pilote-et/rules-check.txt)

### Résultat du pilote commun dans LangGraph

Les deux journaux portent l’empreinte de la même capture. Le SHA-256 de `conn.log` est identique avant et après sa réutilisation. La fenêtre reste de **60 s**, la capacité de **8 192 groupes ouverts** et la tolérance au retard de **120 s**.

| Mesure | Pilote réel |
| --- | ---: |
| Événements Zeek `conn` | 2 053 |
| Événements EVE `flow` / `alert` | 1 764 / 150 775 |
| Événements valides / rejetés | 154 592 / 0 |
| Prédictions / abstentions ML | 0 / 154 592 |
| Alertes avec un contexte Zeek unique | 148 439 |
| Alertes sans contexte / champs manquants | 2 248 / 88 |
| Incidents / avec preuve de plusieurs capteurs | 2 672 / 2 529 |
| Clôtures par limite de groupes / de preuves | 0 / 2 332 |
| Alertes tardives / doublons exacts | 0 / 0 |
| Réduction du volume à examiner | 98,2278 % |
| Temps LangGraph et écriture des rapports | 248,944 s |

La réduction vaut `100 × (150 775 − 2 672) / 150 775`. Les **148 439 associations** comptent les alertes Suricata rattachées à une connexion Zeek unique. Plusieurs alertes peuvent s’appuyer sur la même connexion. Les observations Zeek ne génèrent ici aucun vote d’alerte indépendant. Le volume est dominé par la répétition de diagnostics de checksum et ne permet aucune conclusion sur les faux positifs. Les sources ne fournissent pas de vérité terrain d’incidents au niveau de ces preuves. [Métriques du pilote](output/jour6/soc-pilote/metrics.json) · [SOC JSON](output/jour6/soc-pilote/incidents.json) · [SOC Markdown](output/jour6/soc-pilote/incidents.md)

### Expérience de développement, T+60 à T+90 minutes

Editcap a extrait **470 016 paquets** pour **279 658 604 octets**. Après relecture intégrale, la durée observée est de **1 799,791417 s**. Les **190 inversions** de paquets sont d’au plus **12 µs** et les deux moteurs reçoivent l’extrait dans son ordre source. Le SHA-256 est `29b37112ad591c4c3b79943f47f7a96ad57566806d3abaa398ac9b7fd56c2a14`. L’extraction a pris **178,58 s**, lecture de la capture intégrale incluse. [Manifeste de l’extrait de développement](output/jour6/extraits/wednesday-dev-t60-t90-editcap.json)

Zeek a produit **25 623 connexions**, **27 032 enregistrements DNS** et **5 833 HTTP** en **29,330 s**, sans créer de `notice.log`. Suricata a chargé le même jeu de **53 700 règles**, sans échec, sans règle ignorée et avec **zéro directive de seuil active**. Il a analysé les **470 016 paquets** et produit **23 749 flows** et **36 801 alertes** en **60,693 s** avec initialisation. EVE, les compteurs de décodage et le manifeste concordent. Sur ces alertes, **35 413** portent le SID 2200074 de checksum TCPv4 invalide, soit **96,23 %**. La configuration `HOME_NET` du pilote reste identique. Elle classe **17 093 flows** comme internes aux deux extrémités, **6 596** comme sortants, **1** comme entrant et **59** comme externes aux deux extrémités. [Manifeste du rejeu de développement](output/jour6/rejeu-dev-t60-t90/replay.json) · [Audit des journaux réels](output/jour6/rejeu-dev-t60-t90/audit-reel.json) · [Validation Suricata](output/jour6/rejeu-dev-t60-t90/rules-check.txt)

| Mesure LangGraph | Développement réel |
| --- | ---: |
| Événements Zeek `conn` | 25 623 |
| Événements EVE `flow` / `alert` | 23 749 / 36 801 |
| Événements valides / rejetés | 86 173 / 0 |
| Prédictions / abstentions ML | 0 / 86 173 |
| Alertes avec un contexte Zeek unique | 32 912 |
| Alertes sans contexte / champs manquants | 3 450 / 439 |
| Incidents / avec preuve de plusieurs capteurs | 3 989 / 3 126 |
| Clôtures par limite de groupes / de preuves | 0 / 307 |
| Alertes tardives / doublons exacts | 0 / 0 |
| Réduction du volume à examiner | 89,1606 % |
| Temps LangGraph et écriture des rapports | 105,932 s |

Compte tenu des **36 801 alertes natives** et des **3 989 incidents**, le nombre d’objets à examiner baisse de **89,16 %** dans ce flux de revue. Les **307** clôtures à 64 éléments de preuve résultent de la limite par incident. La limite des 8 192 groupes ouverts n’a provoqué aucune clôture sur les deux expériences. Sur la fenêtre de développement comme sur le pilote, une preuve Zeek reste une observation contextuelle et ne compte pas comme une alerte indépendante. Le volume reste sensible à la proportion de diagnostics natifs, particulièrement ceux de checksum. Ces résultats n’estiment ni la précision ni le rappel et ne démontrent pas une baisse des faux positifs. [Métriques de développement](output/jour6/soc-dev-t60-t90/metrics.json) · [SOC JSON](output/jour6/soc-dev-t60-t90/incidents.json) · [SOC Markdown](output/jour6/soc-dev-t60-t90/incidents.md)

Pour reproduire depuis PowerShell, utiliser des noms de sortie nouveaux. Sans argument final de réutilisation, le script exécute les deux capteurs sur l’extrait de développement.

```powershell
$extrait = 'reports/output/jour6/extraits/wednesday-dev-reproduction.pcapng'
wsl -d Ubuntu -- env TZ=UTC editcap -A 2017-07-05T12:42:42.084372Z -B 2017-07-05T13:12:42.084372Z data/raw/cicids2017/pcap/Wednesday-workingHours.pcap $extrait
wsl -d Ubuntu -- bash sensors/replay_day6.sh $extrait reports/output/jour6/rejeu-dev-reproduction /chemin/vers/le/profil-suricata/var/lib/suricata/rules/suricata.rules '-' /chemin/vers/le/profil-suricata/etc/suricata/suricata.yaml
. .\activate-intrusion.ps1
$env:CORRELATION_WINDOW_SECONDS = '60'
$env:CORRELATION_MAX_GROUPS = '8192'
python sensor_day6.py reports/output/jour6/rejeu-dev-reproduction reports/output/jour6/soc-dev-reproduction
```

`sensor_day6.py` vérifie les empreintes des deux journaux contre le manifeste et partage l’empreinte de la capture analysée comme identifiant de capture. Il fait passer les deux sources par le graphe du projet. Le premier passage recense les flux Zeek et indexe sur disque les connexions TCP/UDP utilisables. Le second conserve et corrèle les alertes Suricata, même avec abstention ML. À la génération du rapport, une alerte EVE reçoit le contexte Zeek seulement si un unique quintuplet bidirectionnel de la même capture couvre toute la plage de son heure d’observation UTC. Les cas sans correspondance ou ambigus sont comptés. Un événement Zeek dans les preuves conserve son `uid`, son fichier, sa ligne et ses mesures sans ajouter de signal de sécurité, de vote de priorité ou d’alerte au dénominateur. Le champ `multi_sensor_incidents` compte les incidents avec plusieurs sources de preuve. Les alertes restent toutes natives à Suricata dans ce chemin. Le journal `notice.log` est conservé par le rejeu pour inspection.

Le fichier `metrics.json` renseigne les volumes par capteur, les types, les champs disponibles, les inversions adjacentes d’horodatage par type, les alertes, les abstentions, les incidents, les incidents avec contexte multi-capteurs, le temps et la réduction. Le dénominateur de la réduction est le nombre d’alertes éligibles à la corrélation. La mesure reste indéfinie en l’absence d’alerte. Les champs incomplets et les motifs d’abstention restent traçables. Le manifeste permet de détecter une substitution involontaire de fichier. Il ne fournit pas une signature d’authenticité externe.

## Compatibilité des quatre caractéristiques

| Variable | CICFlowMeter | Zeek | Suricata |
| --- | --- | --- | --- |
| Durée | Convention CIC du premier au dernier paquet du flux retenu, en µs. | `duration` en secondes, convertie en µs. La définition Zeek peut exclure certains paquets TCP finaux. | Différence entre `flow.end` et `flow.start`, convertie en µs. |
| Paquets aller | Sens du flux établi par CICFlowMeter. | `orig_pkts`, paquets IP attribués à l’initiateur selon Zeek. | `pkts_toserver`, sens client vers serveur selon Suricata. |
| Paquets retour | Sens inverse dans le même flux CIC. | `resp_pkts`. | `pkts_toclient`. |
| Débit de paquets | Paquets par seconde calculés selon la durée et les compteurs CIC. | Candidat dérivé des deux compteurs et d’une durée strictement positive. | Même calcul avec les mesures EVE. |

Le passage de comparaison ne retient qu’un candidat Zeek unique avec le même quintuplet et un début à ±1 ms. Il compte les orientations opposées puis compare les quatre valeurs sur les directions concordantes. Un port réutilisé, une capture tronquée, des pertes ou des choix différents de fin et de segmentation peuvent modifier les correspondances et les valeurs. Même une égalité sur les deux capteurs ne prouve pas une équivalence avec CICFlowMeter. Les cas incomplets ou ambigus ne passent pas en inférence. La compatibilité reste expérimentale et les seuils sauvegardés sont inchangés. [Champs Zeek](https://docs.zeek.org/en/lts/scripts/base/protocols/conn/main.zeek.html) · [Champs EVE](https://docs.suricata.io/en/suricata-8.0.8/output/eve/eve-json-format.html) · [Implémentation CICFlowMeter](https://github.com/ahlashkari/CICFlowMeter/blob/master/src/main/java/cic/cs/unb/ca/jnetpcap/BasicFlow.java)

Sur les **1 764 flows Suricata du pilote**, **1 574** ont un candidat Zeek unique avec orientation alignée, **174** restent sans candidat, **11** ont une orientation différente et **5** n’ont pas la clé ou l’heure requise. Parmi les correspondances alignées, **1 371 compteurs aller** et **1 317 compteurs retour** sont identiques. La durée et le débit diffèrent numériquement pour les **1 574** paires, mais **1 265 durées** concordent à **1 µs près**. L’écart absolu médian de durée est de **0,089 µs**, son 90e percentile de **115,014 µs** et le maximum de **288,921 s**. Pour le débit, l’écart absolu médian est de **0,058 paquet/s** et le 90e percentile de **27,988 paquets/s**. Certains écarts relèvent de la représentation des décimales, tandis que les écarts importants restent compatibles avec des segments ou des compteurs différents. L’égalité entre capteurs serait de toute façon insuffisante pour valider l’équivalence avec CICFlowMeter. [Audit des écarts du pilote](output/jour6/rejeu-pilote-et/audit-ecarts-ml.json)

Sur les **23 749 flows** de développement, **21 249** ont un candidat Zeek unique d’orientation alignée, **2 452** restent sans candidat et **48** ont une direction différente. Pour les paires alignées, **19 847 compteurs aller** et **17 929 compteurs retour** concordent exactement. Les durées diffèrent à la comparaison numérique exacte, mais **14 570** sont à moins de **1 µs d’écart ou exactement à cette tolérance**, et **19 502** à 1 % près. L’écart absolu médian de durée est de **0,116 µs**, son 90e percentile de **29,259 ms** et le maximum de **1 733,942 s**. Pour le débit, l’écart absolu médian est de **0,00028 paquet/s** et son 90e percentile de **12,210 paquets/s**. Les écarts mesurés et les sens divergents confirment le choix de garder des abstentions explicites en l’absence de validation CICFlowMeter au niveau des mêmes connexions. [Audit des écarts de développement](output/jour6/rejeu-dev-t60-t90/audit-ecarts-ml.json)

## Mesure réelle de la capacité du corrélateur

Relecture de la **même tranche de développement du mercredi** que le jour 5. Les 8 192 flux, leurs métadonnées jour 2 et les 6 364 alertes RF/IF sont préparés une seule fois. Chaque seuil de capacité rejoue ces données en lots de 512, avec une fenêtre de 60 s et un retard maximal de 120 s. Les 8 192 événements sont datés. L’ordre source présente **219 diminutions adjacentes** sur les horodatages préparés. Le tri local par lot et le retard toléré laissent **zéro alerte tardive** sur cette tranche, à toutes les capacités.

| Capacité | Clôtures anticipées | Incidents | Réduction | Temps de corrélation | Pic Python |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 512 | 5 246 | 5 758 | 9,5223 % | 0,4748 s | 3,404 Mio |
| 1 024 | 4 506 | 5 530 | 13,1050 % | 0,6035 s | 4,636 Mio |
| 2 048 | 3 482 | 5 530 | 13,1050 % | 0,6195 s | 7,109 Mio |
| 4 096 | 1 434 | 5 530 | 13,1050 % | 0,7568 s | 12,446 Mio |
| 8 192 | 0 | 5 530 | 13,1050 % | 0,7915 s | 15,294 Mio |

La préparation commune a pris 12,354 s. Le temps par seuil couvre la corrélation et les clôtures après préparation, hors rapports. Le pic mesure les allocations Python via un second passage `tracemalloc` après préparation. Il exclut les données d’entrée déjà chargées, la RSS globale et les allocations natives. Le dénominateur de la réduction est 6 364 alertes et le numérateur est 6 364 moins le nombre d’incidents.

La capacité de 512 reproduit exactement les 5 246 clôtures du jour 5 sur cette tranche. Aucun incident n’a fermé par expiration temporelle pendant ce rejeu. Le nombre de groupes sature donc avant la fin du lot de développement. L’index des groupes réduit les candidats à examiner, sans relâcher les règles de décision. À partir de 1 024, le nombre d’incidents et l’histogramme se stabilisent à 4 714 incidents d’une alerte, 798 de deux et 18 de trois. **8 192 est le réglage proposé pour le rejeu de développement** puisqu’il élimine les clôtures forcées sur cette tranche. **1 024** atteint le même volume final ici avec moins de mémoire, mais 4 506 clôtures forcées. Le défaut de 512 est conservé pour la compatibilité avec les exécutions existantes. Le réglage est exposé via `CORRELATION_MAX_GROUPS`.

Plus de groupes ouverts rendent possibles davantage de regroupements. Le risque résiduel est de confondre deux connexions qui réutilisent un quintuplet pendant la fenêtre, surtout avec des horodatages à la minute. La concordance des histogrammes ne suffit pas à prouver que chaque regroupement est correct. Aucune vérité terrain d’incidents indépendante n’a été utilisée. La réduction ne mesure donc ni les faux positifs, ni la précision ou le rappel.

## Vérifications et blocages

Les **40 tests existants** ont réussi avant les changements. Les **45 tests** ont réussi ensuite dans `intrusion_ai`, dont cinq tests supplémentaires. Ils vérifient le contexte Zeek sans vote d’alerte, le maintien d’une alerte Suricata avec abstention ML, le rejet des associations ambiguës, la détection d’un journal modifié et la validation du réglage de capacité. Le test de clôture du jour 5 passe désormais la capacité par la configuration publique. La syntaxe de `replay_day6.sh` a été vérifiée par `bash -n` dans Ubuntu WSL2.

Après l’arrivée du PCAP, les 45 tests ont repassé puis la suite finale a atteint **47 tests réussis**. Les deux ajouts vérifient l’extraction classique et PCAPNG, la borne finale exclusive, la détection du format malgré l’extension et la conservation des octets des paquets.

Les **47 tests** ont été relancés avec succès après la reprise. Le contrôle des deux expériences réelles a relu les rapports JSON et Markdown, retrouvé les **150 775 alertes** du pilote et les **36 801 alertes** de développement dans les preuves liées aux incidents et revérifié les quintuplets, les heures et l’identifiant de capture de chaque preuve Zeek. Il n’a attribué aucun signal indépendant à ces preuves. Les captures originales, modèles et seuils n’ont pas été modifiés.
