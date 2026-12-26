# Périmètre de la revue de sécurité

Version 1.0.1, dérivée du commit amont 971c4479e5e017cd8763fee8f85d1cb979f5b83d.

## Flux réseau autorisés

| Méthode | Route sur https://shkf02.goodhome.com | Données fonctionnelles |
|---|---|---|
| POST | /v1/auth/login | Adresse e-mail, mot de passe |
| POST | /v1/auth/refresh | Jeton de renouvellement |
| GET | /socket.io-v2/ | Jeton d'accès, ID utilisateur, SID, paramètres Socket.IO |
| GET | /v1/users/{id}/devices | Jeton et ID utilisateur |
| GET | /v1/devices/{id}/ | Jeton et ID appareil |
| PATCH | /v1/devices/{id}/state | Jeton, ID appareil, paramètres de commande |

Le client refuse les autres hôtes, chemins, redirections et HTTP non chiffré. La vérification TLS standard est maintenue (pas de pinning de certificat).

## Limites

- Le serveur GoodHome doit être considéré comme un tiers de confiance pour le fonctionnement cloud. Son code, son hébergement et son traitement des données ne sont pas audités.
- Pas d'audit complet de Home Assistant, des dépendances installées, du DNS, de l'OS ou de la chaîne de publication GitHub/HACS. Une modification ultérieure du code peut contourner la politique.
- Le stockage de l'entrée de configuration HA reste inchangé. Le masque du formulaire ne chiffre pas le mot de passe.
- Les tests sont des simulations hors ligne, pas une validation des radiateurs ni une analyse réelle du trafic de production.
- Un filtrage DNS/pare-feu distinct et une supervision réseau peuvent compléter cette protection.
- Pas de mise à jour automatique intégrée. Examiner les modifications avant d'installer une nouvelle version.
- Ne pas publier de secrets, sauvegardes ou journaux complets sur GitHub.

En cas de suspicion, désactiver l'intégration, changer le mot de passe GoodHome et révoquer les sessions si le service le permet. Signaler les problèmes au mainteneur du dépôt personnel sans joindre de données sensibles.
