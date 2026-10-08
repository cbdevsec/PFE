# Guide de contribution

Ce dépôt contient le traitement des données, le modèle XGBoost de prédiction des pannes, l'API d'inférence et l'interface de consultation des scores. Il est écrit à deux (Aya et Sara). Ce document fixe les règles pour que chacune puisse reprendre le travail de l'autre sans poser de question, et pour que tout résultat soit vérifiable.

Les tâches, leurs responsables et leurs échéances sont dans le fichier de suivi (Notion ou Excel). Ce guide dit comment les réaliser dans le dépôt.

## 1. Structure du dépôt

```
docs/        Documentation, décisions, rapports d'évaluation, guides
src/         Code : cleaning/, features/, training/, api/
notebooks/   Exploration uniquement (jamais de code de production)
tests/       Tests pytest, miroir de la structure de src/
models/      Fiches et métriques des modèles (voir section 8)
preuves/     Captures, sorties de commandes, procès-verbaux de test
```

Les données ne sont **jamais** dans le dépôt (section 7).

## 2. Principe général

1. Une tâche du suivi correspond à une branche et à une pull request (PR).
2. Personne ne pousse directement sur `main`.
3. Une PR est relue et approuvée par **l'autre** avant d'être fusionnée.
4. Une tâche n'est « Terminée » dans le suivi que si l'autre l'a vérifiée, avec une preuve.

## 3. Branches

On part toujours de `main` à jour. Le nom de la branche commence par l'identifiant de la tâche :

```
<type>/<ID-tâche>-<description-courte>
```

Exemples : `feat/Q1-18-agregation-5min`, `fix/Q1-05-doublons`, `docs/Q0-12-note-smote`, `test/Q1-12-tests-nettoyage`.

Types : `feat` (nouvelle fonction), `fix` (correction), `docs`, `test`, `refactor`, `chore` (outillage, configuration).

Une branche vit au maximum quelques jours. Au-delà, on la découpe en tâches plus petites.

## 4. Commits

Format : `type(portée): message à l'impératif` suivi, si besoin, d'une ligne vide et d'un détail.

```
feat(features): ajoute les moyennes glissantes sur 5 minutes (Q1-19)
fix(cleaning): corrige la détection des doublons Wazuh (Q1-05)
test(api): couvre les entrées invalides de /predict (Q3-09)
```

- Un commit = un changement logique, qui fonctionne.
- Le message dit **quoi** et **pourquoi**, pas « modifs » ni « wip ».
- L'identifiant de tâche figure dans le message.

## 5. Pull requests et revue croisée

### Ouvrir une PR

- Titre : `[Q1-18] Agrégation par 5 minutes et par équipement`.
- Description : ce qui a été fait, comment le vérifier, lien vers la tâche.
- PR petite : idéalement moins de 400 lignes modifiées.

### Liste de contrôle de l'auteure (à cocher dans la PR)

- [ ] Les tests passent en local (`pytest`) et j'en ai ajouté pour mon code.
- [ ] Le code est formaté et passe le linter (`ruff` et `black`).
- [ ] Aucune donnée réelle, aucun mot de passe, jeton ou clé dans les fichiers ni dans l'historique.
- [ ] Les résultats sont reproductibles (graine fixe, configuration versionnée).
- [ ] La documentation concernée est à jour.
- [ ] La preuve demandée par le critère de fin de la tâche est dans `preuves/` ou dans la PR.
- [ ] **Pour tout code touchant au dataset ou au modèle** : la liste anti-fuite de la section 6 est cochée.

### Relecture par l'autre

La relectrice ne se contente pas de lire : elle **refait le test**. Elle vérifie le critère de fin de la tâche, la lisibilité et les points de la section 6, puis :

- commente les points à corriger,
- approuve la PR quand tout est bon.

Délai visé : une relecture sous 48 heures. Si c'est impossible, on le signale au point hebdomadaire.

### Fusion

- Stratégie : **squash and merge**, avec un message de commit conforme à la section 4.
- La branche est supprimée après fusion.
- Après la fusion, l'auteure passe la tâche à « À vérifier » dans le suivi, et la relectrice la passe à « Terminé » en indiquant son prénom dans « Vérifié par ».

> Selon l'offre GitHub utilisée, la protection de la branche `main` peut ne pas être disponible pour un dépôt privé. Dans ce cas, la règle reste une convention que nous respectons toutes les deux.

## 6. Liste anti-fuite d'information (modèle et dataset)

Une fuite donne un modèle qui paraît excellent et qui échoue en réel. Avant d'approuver toute PR qui touche au dataset, aux variables ou à l'entraînement, la relectrice vérifie :

- [ ] Le découpage entraînement, validation et test est **chronologique**, sans chevauchement de fenêtres.
- [ ] Le rééquilibrage (SMOTE ou pondération) est appliqué **uniquement** sur l'entraînement, et à l'intérieur de chaque pli de validation croisée.
- [ ] Aucune variable n'utilise une information postérieure à l'instant prédit (ni la panne elle-même, ni son ticket de résolution).
- [ ] Les statistiques (moyennes, bornes, encodages) sont calculées sur l'entraînement seulement, puis appliquées au reste.
- [ ] L'horizon de prédiction utilisé correspond à la décision écrite dans le registre des décisions.
- [ ] Un résultat très supérieur à la référence est traité avec méfiance et expliqué avant d'être accepté.

## 7. Données et secrets

- **Aucune donnée réelle dans Git** : ni brutes, ni nettoyées, ni datasets. Elles contiennent des noms d'hôtes, des adresses IP et des événements de l'entreprise. Le fichier `.gitignore` exclut `data/`, `*.csv`, `*.parquet`, `*.env`.
- Les tests et la documentation utilisent des **données fictives ou anonymisées**.
- Les secrets (mots de passe, jetons, identifiants de base) vivent dans un fichier `.env` local ou dans des secrets Docker, jamais dans le code. Un fichier `.env.example` sans valeurs réelles est versionné.
- Si un secret a été commité par erreur : on le **révoque d'abord**, puis on nettoie l'historique. Supprimer le fichier dans un commit ne suffit pas.
- Les notebooks sont commités **sans sorties** (outputs vidés), pour éviter de publier des données par accident.

## 8. Datasets et modèles

- Nommage et versions : `dataset_v1`, `dataset_v2`, `model_v1`, `model_v2`. Les conventions définitives sont fixées dans la tâche Q0-19 et notées dans `docs/`.
- Chaque dataset a une fiche : composition, période couverte, nombre de pannes distinctes, version du code qui l'a produit.
- Chaque modèle a une fiche : version du dataset, paramètres, graine, métriques, date. Elle est rangée dans `models/`.
- Les fichiers de modèle ne sont suivis par Git que s'ils pèsent moins de 50 Mo ; sinon ils sont stockés hors dépôt avec leur somme de contrôle notée dans la fiche.
- Tout entraînement est reproductible : mêmes données, même configuration, même graine, mêmes résultats.

## 9. Qualité du code

- Python 3.11, versions des dépendances figées dans `requirements.txt`.
- Formatage avec `black`, analyse statique avec `ruff`.
- Fonctions courtes, nommées pour ce qu'elles font, avec une docstring d'une ligne au minimum.
- Tests `pytest` pour le nettoyage, les variables, l'étiquetage et l'API. Les cas limites comptent autant que les cas normaux (valeurs manquantes, trous dans les séries, horodatages décalés).
- Les journaux (logs) remplacent les `print`, et ne contiennent aucun secret ni donnée sensible.

## 10. Docker

- Un `Dockerfile` par service (traitement, API), utilisateur non root, configuration par variables d'environnement.
- L'ensemble se lance avec `docker compose up -d` depuis un dépôt fraîchement cloné et un fichier `.env` rempli.

## 11. Documentation et décisions

- Toute décision qui change le résultat (définition d'une « panne », horizon, seuil d'alerte, échelle de sévérité, version du dataset) est écrite dans le **registre des décisions** avec la date, la raison et l'accord des deux.
- Les notes et rapports vont dans `docs/` en Markdown.
- Un guide ou une procédure est valide quand l'autre a réussi à le suivre seule.

## 12. Journal et point hebdomadaire

- Chaque jour de travail, avant de partir, chacune remplit le **journal** : ce qui a été fait, où elle s'est arrêtée (état exact), la prochaine action, les blocages.
- Le point hebdomadaire se tient au créneau fixé : on regarde les retards et les blocages, et on met le suivi à jour.
- Un blocage de plus d'un jour est déclaré dans le suivi (statut « Bloqué », cause dans Notes).

## 13. Versions et livraison

- La livraison finale est étiquetée `v1.0` sur `main`.
- Les jalons des phases peuvent être étiquetés (`jalon-phase-1`, etc.) pour retrouver l'état exact du code à une date donnée.

## 14. En cas de désaccord

On se réfère aux preuves : historique Git, PR, journal, registre des décisions et colonne « Vérifié par » du suivi. En cas de blocage persistant, on demande l'avis des maîtres de stage.


hello aya, sara been here!!
