# Sécurité de Sentinel AI

## Signalement responsable

Signaler une vulnérabilité en privé à un mainteneur du dépôt officiel via un canal approuvé. Si le dépôt active le signalement privé GitHub, utiliser le formulaire de l’onglet Security. Fournir le SHA, le composant, l’impact, des conditions de vérification bénignes et une méthode de contact. Garder les pièces accessibles aux seuls responsables autorisés et convenir du calendrier de divulgation avant de publier un ticket. [Configuration du signalement privé GitHub](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/configure-vulnerability-reporting/configure-for-a-repository)

## Exigences de revue

- Le profil documenté est local et monoposte. Garder la console et les services sur les interfaces locales, préserver TLS et la CA d’Elasticsearch. Tout déploiement partagé exige des rôles, une authentification, une politique de rétention et des contrôles réseau validés.
- Joblib charge des objets Python. N’utiliser que des modèles approuvés dont la provenance et l’identité sont vérifiées avant chargement.
- Les parcours qui déclarent une preuve SOC vérifiée doivent utiliser le contenu effectivement validé. P0-02D reste un blocage de livraison pour cette garantie. Appliquer la [revue indépendante](AGENTS.md) avant publication et garder le diagnostic détaillé privé.

## Preuves publiques et privées

Publier uniquement les commandes de recette sûres, résultats agrégés, SHA, fixtures synthétiques approuvées et preuves expurgées. Garder secrets, configurations réelles, IP et identifiants sensibles, horodatages privés, chemins de poste, PCAP, journaux, détails de reproduction et candidats non approuvés dans un espace privé à accès nominatif. Transmettre les pièces par un canal chiffré approuvé, avec empreinte et confirmation de réception. Vérifier les sorties de CI et d’export avant de les partager.
