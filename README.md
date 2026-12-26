# GoodHome pour Home Assistant — variante renforcée 1.0.1

Intégration communautaire non officielle pour les radiateurs connectés GoodHome (Castorama / Brico Dépôt).

Dérivée du projet [K0n3k/Goodhome_HomeAssistant](https://github.com/K0n3k/Goodhome_HomeAssistant/tree/971c4479e5e017cd8763fee8f85d1cb979f5b83d), sous licence MIT. Copyright original conservé dans LICENSE.

## Fonctionnalités

Les six plateformes d'origine sont conservées : thermostat, capteurs, capteurs binaires, interrupteurs, choix des modes, consignes confort/éco/hors-gel. Les identifiants d'entités et le domaine `goodhome` sont conservés pour permettre une migration sans recréer volontairement les entités.

## Sécurité

Cette variante ajoute une politique de sortie réseau au client GoodHome :
- HTTPS vers le seul hôte `shkf02.goodhome.com`, sans port alternatif.
- Vérification TLS active et refus des redirections HTTP (304 de cache GET excepté).
- Requêtes restreintes aux routes d'authentification, lecture des appareils, Socket.IO et mise à jour des appareils.
- Pas de proxy, de fichier netrc ou de certificat CA alternatif hérité de l'environnement Requests.
- Identifiants de périphériques et valeurs de commandes validés ; températures de 7 à 30 °C, conformément aux limites d'origine.
- Erreurs réseau journalisées sans URL ni réponse brute. Mot de passe masqué dans le formulaire.
- Aucune nouvelle dépendance tierce ; utilise Requests déjà fourni par Home Assistant. Cette variante cible Core 2026.12.3.

Cela n'est pas une isolation réseau de Home Assistant ni une certification de sécurité. GoodHome reste une intégration cloud : l'identifiant et le mot de passe sont envoyés à GoodHome pour la connexion, les jetons servent à la session, les identifiants d'appareils et les commandes nécessaires sont échangés avec GoodHome. Le mot de passe demeure dans les données de l'entrée de configuration de Home Assistant (masqué à l'écran, pas chiffré par ce composant). Protégez les sauvegardes, ne publiez ni `.storage` ni votre configuration et utilisez un mot de passe spécifique au compte GoodHome.

Voir [SECURITY.md](SECURITY.md) pour le périmètre et les limites.

## Installation

### Depuis un dépôt GitHub personnel

1. Créez un dépôt (idéalement un fork du projet d'origine).
2. Décompressez l'archive et placez son contenu à la racine du dépôt, avec `custom_components/goodhome/`, `hacs.json`, `README.md` et `LICENSE`.
3. Dans `custom_components/goodhome/manifest.json`, remplacez la valeur `documentation` par l'URL de votre dépôt ; le lien actuel pointe vers le projet d'origine. Ne changez pas `domain`.
4. Pour HACS, ajoutez votre URL dans Dépôts personnalisés, catégorie Intégration. La disponibilité des dépôts privés dépend du mode d'accès ; l'installation manuelle reste possible. N'installez jamais les deux variantes simultanément.

### Installation manuelle / remplacement

1. Faites une sauvegarde complète de Home Assistant. Conservez une copie du dossier existant `/config/custom_components/goodhome` à l'extérieur de `custom_components`.
2. Si HACS gère déjà GoodHome, évitez qu'une mise à jour de la version amont écrase cette variante. Ne supprimez pas l'entrée de configuration Home Assistant ni les entités si vous souhaitez les conserver.
3. Remplacez le dossier `/config/custom_components/goodhome` par celui de ce dépôt, sans mélanger les deux versions.
4. Redémarrez Home Assistant et vérifiez les journaux, les entités et une commande de température.
5. Pour une première installation, allez dans Paramètres → Appareils et services → Ajouter une intégration → GoodHome ; saisissez vos identifiants de l'application GoodHome.

En cas d'erreur, restaurez le dossier précédent et redémarrez. Restaurez la sauvegarde complète si nécessaire.

## Tests hors ligne

```bash
python -m unittest discover -s tests -v
```

Les tests utilisent des réponses HTTP simulées ; ils n'appellent aucun serveur ni aucun compte réel. Un essai réel sur HAOS et sur les radiateurs reste nécessaire.

## Licence

MIT — conserver le fichier LICENSE et l'attribution au projet d'origine.
