# Contribuer à Sentinel AI

Configurer Git avec son nom et son adresse de commit. Un compte GitHub autorisé à pousser sur le dépôt peut utiliser Git Credential Manager ou une autre méthode d’authentification approuvée. [Documentation GitHub sur les adresses de commit](https://docs.github.com/account-and-profile/setting-up-and-managing-your-personal-account-on-github/managing-email-preferences/setting-your-commit-email-address)

## Préparer sa branche

```powershell
git clone https://github.com/lina-akhouzine/MultiSensor-Intrusion-Detection-Agent.git
cd MultiSensor-Intrusion-Detection-Agent
git switch main
git pull --ff-only origin main
git switch -c feature/mon-sujet
```

Choisir une branche par sujet et convenir des responsabilités avant de modifier simultanément les mêmes fichiers. Le README décrit l’installation et les tests. Les réglages appris, résultats expérimentaux, jeux de règles et choix de fenêtres doivent rester traçables. Documenter l’origine de toute nouvelle mesure.

## Synchroniser et proposer une modification

```powershell
git fetch origin
git merge origin/main
python -m unittest discover -s tests -q
git status --short
git add -- chemin/du/fichier
git diff --cached
git commit -m "feat: describe the change"
git push -u origin feature/mon-sujet
```

Ouvrir sur GitHub une Pull Request de sa branche vers `main`. Décrire le résultat, préciser les tests exécutés et signaler les effets sur les formats ou les mesures. Pour résoudre un conflit, comparer les comportements attendus, conserver les modifications utiles de chacun, relancer les tests et pousser la branche de travail. Une fusion de `origin/main` évite de réécrire une branche déjà partagée.

Indexer les seuls fichiers utiles. Garder les secrets, captures, datasets complets et sorties de travail hors du dépôt. Les fichiers de démonstration doivent provenir d’une exécution identifiable et rester compatibles avec la consultation sans services externes.
