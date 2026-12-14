# Reprendre Sentinel AI

Sentinel AI regroupe des signaux réseau en incidents examinables pour une démonstration et une étude académique. Pour démarrer, suivre le [README](README.md). Consulter ensuite les [règles de travail](AGENTS.md), les [limites de sécurité](SECURITY.md) et la [roadmap](ROADMAP.md).

## Référence vérifiée

Au 13 décembre 2026, le dépôt public de référence est **LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-**, branche `main`, SHA **`983a830b31034bee2e4d324be31f2f6c497b0e9e`**, arbre `e56c7ad8acc6c616bcd122c19cb2091a1ce19881`. Comparer `git rev-parse origin/main` à cette référence avant de réutiliser ses résultats. [Dépôt officiel](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-) · [Action 49049994264](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/actions/runs/49049994264)

- Le premier commit accessible `8ac3ab3` regroupe les travaux de préparation, modélisation, détection, corrélation, rejeu, Elastic/Kibana et console. Les [rapports académiques](reports/rapport_academique.md) documentent la progression.
- Les PR [#1](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/pull/1), [#2](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/pull/2) et [#3](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/pull/3) ont intégré la validation Linux, le verrou applicatif et la recette CI avec bootstrap et publication de preuves. Les branches `feature/s1-stabilization`, `feature/s1-06-linux-lock` et `feature/p0-01-locked-ci` restent visibles et leurs travaux sont intégrés. La [PR #4](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/pull/4) de gouvernance a été fermée sans fusion.
- Lors de la simulation acceptée, le clone public a été extrait dans un espace temporaire WSL2, avec CPython 3.11.18 préinstallé et un venv applicatif neuf. L’installation depuis l’index réseau, avec contrôle du verrou, et `pip check` ont réussi. **28 tests CI, 13 sondes, 53 tests applicatifs sélectionnés, deux passages du rejeu synthétique et le graphe à vide** ont réussi. Onze cas différés et deux tests Elastic exclus ne sont pas comptés parmi les succès.

## Limites à transmettre

Le rejeu testé en reprise commence aux journaux synthétiques. La qualification Docker live, Kibana/Elasticsearch, le rejeu PCAP récent, Windows natif et une installation Ubuntu native neuve restent ouverts. Le modèle s’abstient sur les mesures de capteurs dont l’équivalence n’est pas établie. Le RF-10 historique rapporte 28,06 % de rappel et 71,94 % de faux négatifs sur le vendredi CICIDS2017. Les mesures de réduction d’alertes ne remplacent pas des métriques d’incident sur vérité terrain. Les traces d’expériences hors Git sont à reconstruire à partir des corpus autorisés ou demander au dépositaire. Vérifier les droits de redistribution avant une release; aucun tag ni licence GitHub n’était visible au relevé. [Métriques historiques](models/jour3/evaluation.csv) · [Jour 9](reports/validation_jour9.md)

## Reprendre les candidats privés

Le mainteneur détient une sauvegarde vérifiée de **27 fichiers** avec trois patchs suivis, un manifeste et des empreintes SHA-256. Elle distingue l’ancien checkout (`8ac3ab3`, neuf fichiers), le candidat runtime P0-02 (`983a830`, seize fichiers) et les restes de stabilisation (`cf230c7`, deux fichiers). Les variantes de lancement et CI sont à rapprocher du code officiel; le lock de stabilisation est identique à celui du main contrôlé. La surcouche runtime ajoute notamment un profil WSL/Docker et une publication SOC expérimentale. Elle reste hors publication.

1. Demander au mainteneur l’archive et le manifeste via le canal privé chiffré approuvé. Vérifier le SHA-256 du paquet avec `sha256sum <archive>` ou `Get-FileHash -Algorithm SHA256 <archive>`, à partir de l’empreinte reçue par un canal authentifié.
2. Extraire dans un dossier de travail privé et vérifier les empreintes des fichiers. Retrouver la base Git indiquée, créer une branche distincte depuis cette base, puis examiner les patchs et fichiers de la surcouche ensemble. Reprendre seulement les changements autorisés et pertinents.
3. Confirmer la réception et les droits de lecture des preuves au mainteneur. La consultation du dépôt public est ouverte. L’écriture directe et la gestion des jalons exigent l’accès GitHub approprié; une contribution peut aussi partir d’un fork. La réception privée et l’accès du repreneur restent à confirmer. [Rôles GitHub](https://docs.github.com/en/organizations/managing-user-access-to-your-organizations-repositories/managing-repository-roles/repository-roles-for-an-organization)

## Première tâche et preuves

Commencer par **P0-02D**. Faire confirmer la référence candidate, traiter le contrat d’intégrité des rapports SOC, puis soumettre la correction à une revue indépendante. Les conditions d’acceptation figurent dans la [roadmap](ROADMAP.md). Les détails et les preuves de sécurité restent dans le canal privé.

Le run public du main a produit l’artefact **16648891526**, SHA-256 `daf24bd2c50296cb7d954fad73292db1f7e7602740ed8792093e9913cb3b5939`. Le verrou Linux de **144 paquets** a le SHA-256 `66ab491d03ed65dd3d7009c75f59f675a503b81863a48ff65bf15e6bfd710ed9`. Le digest sémantique du rejeu accepté est `c084465a427844ec473b120928802932462d9ff7fee89f67b31e3da9c6da2c80`. Le dépositaire conserve les rapports d’audit, les captures de preuves et les checksums hors GitHub, les artefacts GitHub ayant une durée de conservation. [Run de référence](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/actions/runs/49049994264) · [Verrou](ci/locks/linux-x86_64-py311.lock) · [Recette synthétique](ci/offline_acceptance.py)

> Pour reprendre avec un agent, indiquer le dépôt officiel et lui demander de lire HANDOVER.md, ROADMAP.md et AGENTS.md. Faire vérifier le SHA, les Actions, les tickets et les preuves disponibles. Démarrer par P0-02D, demander une référence de candidat si nécessaire et consigner les résultats par SHA avant revue indépendante. Garder les pièces privées hors des livrables publics.
