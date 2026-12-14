# Instructions pour les agents de développement

Lire [HANDOVER.md](HANDOVER.md), [ROADMAP.md](ROADMAP.md) et [SECURITY.md](SECURITY.md) avant toute intervention. Identifier le dépôt officiel, le SHA et le worktree actif. Vérifier l’état de l’index et les modifications locales avant d’écrire. Respecter les travaux d’autres personnes et isoler toute nouvelle tâche sur sa propre branche.

## Architecture et code

- Préserver les quatre étapes LangGraph, leurs contrats d’état et les limites entre normalisation, détection, corrélation et production de preuves. Garder provenance, bornes de lot et d’évidence, et abstention explicite pour les entrées hors contrat de caractéristiques.
- Réutiliser les adaptateurs, types et services existants. Éviter les changements de format, de règle capteur, de seuil ou de dépendance sans justification et tests appropriés. Maintenir la lecture des preuves antérieures prises en charge.
- Garder les profils de démonstration et la recette synthétique utilisables sans service distant. Traiter la pile Elasticsearch/Kibana et le rejeu PCAP comme des profils distincts. Ne pas confondre sources publiques, données de recherche et surcouches privées.
- Conserver le verrou de référence et les contrôles CI sauf tâche explicitement consacrée à leur maintenance. Le fichier de dépendances seul ne remplace pas le verrou de la plateforme validée.

## Validation et preuves

Utiliser les commandes du [README](README.md). Pour une modification purement documentaire, vérifier les commandes, liens et le diff; relancer un test runtime uniquement si la modification a un effet technique à vérifier. Pour une correction applicative, tester les parcours normaux, les entrées invalides pertinentes et les régressions ciblées. Pour chaque résultat utile, noter SHA, commande, environnement, code de sortie, nombre de tests, limites et empreinte des artefacts. Distinguer succès, échec, ignoré et bloqué. Séparer les preuves historiques, hébergées et locales. Aucun résultat non exécuté ne vaut validation.

Un changement de provenance, d’intégrité de preuve, de contrôles d’accès ou de politique CI exige une revue indépendante sur le SHA proposé avant publication. La revue doit couvrir les consommateurs réels, le comportement en erreur et la portée des tests, puis identifier le résultat qui autorise la promotion. La protection GitHub complète cette revue; elle ne la remplace pas.

## GitHub et opérations interdites

- Partir de `origin/main` du dépôt officiel sur une branche dédiée `codex/<sujet>`. Pour un fork, utiliser l’officiel comme `upstream`. Utiliser son identité Git et son propre accès; ne pas partager les identifiants.
- Vérifier les tickets ouverts et fermés avant de proposer un ticket. Soumettre une PR brouillon liée au sujet approuvé avec le SHA de preuve, les tests et les limites. Relire le diff et obtenir les autorisations demandées avant commit, push ou action de publication. Ne jamais forcer un push, fusionner automatiquement, contourner la protection de main ou intégrer un candidat en échec.
- Ne pas supprimer un fichier suivi, une branche, un worktree ou une preuve conservée sans autorisation explicite. Ne pas introduire de secrets, données sensibles, chemins locaux privés ou preuves de reproduction de vulnérabilité dans les commits, issues, PR ou artefacts publics. Respecter les règles de [SECURITY.md](SECURITY.md).
