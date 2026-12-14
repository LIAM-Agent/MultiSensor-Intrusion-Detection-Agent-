# Roadmap de continuation

Au 13 décembre 2026, la recherche GitHub sur les tickets et jalons ouverts et fermés a retourné zéro résultat. Les identifiants ci-dessous sont des références stables en attendant les numéros GitHub. Remplacer la référence textuelle par le lien du ticket après approbation et création. Réutiliser tout équivalent trouvé lors du dernier contrôle. [Tickets](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/issues) · [Jalons](https://github.com/LIAM-Agent/MultiSensor-Intrusion-Detection-Agent-/milestones)

| Jalon proposé | Tickets |
| --- | --- |
| Qualifier l’intégrité des preuves SOC | P0-02D puis P0-02D-A |
| Qualifier les profils et capteurs | P1-RUNTIME, P1-ELASTIC, P1-CAPTEURS |
| Qualifier détection et exploitation | P2-SCIENCE, P2-PERF, P2-E2E |
| Préparer les livraisons | P3-LIVRAISON |

| Priorité et état | Titre de ticket proposé | Périmètre et prérequis | Critères d’acceptation et de publication |
| --- | --- | --- | --- |
| P0-02D · FAIL | Garantir l’intégrité des preuves SOC consommées | Référence candidate gelée. Parcours SOC dans `storage/`, `frontend/` et producteur concerné. Garder les détails dans le dossier privé. | Démontrer que lecture, téléchargement, export et indexation consomment le contenu vérifié. Refuser l’usage vérifié d’une preuve manquante ou incohérente. Attendre la revue P0-02D-A. |
| P0-02D-A · BLOCKED | Auditer indépendamment la correction d’intégrité SOC | Correction P0-02D prête sur un SHA précis, relecteur distinct de l’auteur. | Vérifier les parcours, les erreurs et les tests de contrat sur ce SHA. Conserver la décision et ses preuves expurgées avant promotion. |
| P1-RUNTIME · BLOCKED | Qualifier Linux, WSL2 et Docker | Hôtes propres, hash du verrou, profils supportés et moteur Docker. Risque de dépendances implicites à l’hôte. | Prouver installation, tests, santé HTTP et arrêt propre par profil annoncé; relever la version du système et l’identité des images. Documenter le support Windows. |
| P1-ELASTIC · BLOCKED | Qualifier la pile Elasticsearch et Kibana | Instance dédiée, CA, accès minimaux, et P0 pour les parcours revendiquant l’intégrité. Risque de mélange d’index. | Réussir les deux tests live, vérifier TLS, import, retry et requêtes Kibana. Établir comptages expurgés et SHA du profil. |
| P1-CAPTEURS · BLOCKED | Refaire un rejeu autorisé Zeek et Suricata | Captures autorisées, binaires et règles identifiés. Des changements de versions modifient le résultat. | Fixer versions et empreintes; réconcilier compteurs, rejets, abstentions et provenance. Distribuer le protocole et les seuls agrégats approuvés. |
| P2-SCIENCE · BLOCKED | Réévaluer la détection sur données labellisées | Corpus gelé, folds de captures, labels d’incidents, baseline comparable. Vérifier doublons, fuite, déséquilibre et dérive. | Mesurer matrice, précision/rappel/F1, FPR/FNR, ROC/PR et abstention à seuil fixé. Chiffrer les incidents seulement avec vérité terrain. |
| P2-PERF · NOT STARTED | Mesurer capacité, latence et reprise | Charge et objectifs convenus, profils P1. Les mesures synthétiques constituent un point de comparaison borné. | Mesurer P50/P95/P99, débit, CPU/RSS, concurrence, durée et reprise. Comparer des répétitions à environnement et charge constants. |
| P2-E2E · NOT STARTED | Étendre les tests d’intégration et de bout en bout | P0/P1, profils isolés et jeux de test autorisés. Distinguer scénarios synthétiques et live. | Couvrir CLI, console, capteurs et SOC/Elastic, erreurs et reprise; publier les nombres exacts de cas exécutés, ignorés et bloqués. |
| P3-LIVRAISON · BLOCKED | Préparer la livraison académique et la qualification production | P0, droits de redistribution, version et décision de périmètre. La production dépend aussi de la qualification P1/P2. | Reproduire la démonstration et borner les affirmations. Pour la production, valider rôles, exploitation, rétention, sauvegarde et reprise. Obtenir autorisation et décision de livraison. |

Pour publication, ne mettre que le titre et l’état approuvés de P0-02D/P0-02D-A sur GitHub public. Le dossier privé conserve le diagnostic, les pièces et la revue. [Politique de sécurité](SECURITY.md)
