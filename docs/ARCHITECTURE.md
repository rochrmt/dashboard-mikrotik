# Architecture technique

## Objectif

La console centrale doit permettre d’administrer plusieurs MikroTik sans exposer leurs interfaces sur Internet. Elle ne remplace pas Zabbix : Zabbix reste le système de supervision et d’historique, tandis que la console combine supervision, inventaire et actions de configuration.

## Composants

### Frontend React/Vite

- interface française ;
- tableau de bord des routeurs ;
- métriques Zabbix et trafic des interfaces ;
- fiches routeur avec accès WebFig/WinBox/SSH ;
- formulaires de provisionnement, sauvegarde, diagnostics et Wi-Fi ;
- journal d’audit.

Le frontend est compilé en fichiers statiques et servi par FastAPI. Aucun serveur de développement Vite n’est exposé en production.

### Backend FastAPI

Routes principales :

- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me` ;
- `POST /api/auth/change-password` ;
- `GET /api/overview` ;
- `GET/POST /api/routers` ;
- `POST /api/routers/sync-zabbix` ;
- `GET/PATCH /api/routers/{id}` ;
- `POST /api/routers/{id}/actions/provision-access` ;
- `POST /api/routers/{id}/actions/test-ssh` ;
- `GET /api/routers/{id}/diagnostics` ;
- `POST /api/routers/{id}/actions/backup` ;
- `GET /api/routers/{id}/backups` ;
- `POST /api/routers/{id}/actions/wifi` ;
- `POST /api/routers/{id}/actions/identity` (renommage appliqué au routeur, visible dans WebFig) ;
- `POST /api/routers/{id}/actions/temp-network` ;
- `GET /api/routers/{id}/temp-networks` ;
- `DELETE /api/routers/{id}/temp-networks/{iface}` ;
- `GET /api/audit`.

La documentation OpenAPI est volontairement désactivée en production.

Un concierge asynchrone (`temp_network_janitor`) parcourt chaque minute les réseaux Wi-Fi temporaires expirés, et resynchronise toutes les dix minutes les identités des routeurs : un nom modifié directement sur le routeur (WebFig, CLI) est repris dans l'inventaire avec trace d'audit. et les supprime du routeur puis de la base. La suppression vérifie l’absence de résidus sur le routeur ; en cas d’échec, la ligne est conservée et le nettoyage réessayé au cycle suivant. Succès et réconciliations sont tracés dans le journal d’audit avec l’acteur `console`, les erreurs dans le journal systemd.

### SQLite

Tables :

- `users` : utilisateurs de la console ;
- `sessions` : sessions sous forme de hash ;
- `routers` : inventaire central ;
- `audit_log` : actions sans secrets.

La base et les backups sont dans `/var/lib/dashboard-mikrotik`.

### Zabbix

La console lit uniquement :

- le groupe `MikroTik routers` ;
- les interfaces SNMP des hôtes ;
- les éléments ICMP, CPU, mémoire, uptime, modèle, nom système ;
- les compteurs de trafic et états des interfaces.

Aucune écriture de configuration n’est faite dans Zabbix. La synchronisation crée seulement l’inventaire local de la console.

### SSH RouterOS

La console utilise Paramiko avec une clé Ed25519 centrale. Elle ne stocke pas les mots de passe administrateur des routeurs.

Le provisionnement initial utilise une seule fois les identifiants administrateur saisis dans le formulaire, puis :

1. crée ou met à jour le groupe RouterOS `central-automation` ;
2. crée ou met à jour l’utilisateur `central-automation` ;
3. limite cet utilisateur à `10.20.0.1/32` ;
4. ajoute une règle firewall autorisant TCP/22 uniquement depuis `10.20.0.1/32` sur l’interface VPN lorsque la règle n’existe pas ;
5. importe la clé publique centrale ;
6. supprime le fichier temporaire de clé sur le routeur ;
7. vérifie la connexion SSH avec la clé privée centrale.

Le groupe contient `policy`, ce qui est nécessaire à la création des backups binaires RouterOS. Ce niveau est proche d’un accès administrateur : la protection repose donc sur la clé privée du VPS, la restriction d’adresse source et l’absence d’exposition publique.

## Flux réseau

```text
Poste administrateur
  └─ WireGuard ─ VPS 109.199.121.248 / 10.20.0.1
                   ├─ Nginx HTTPS 10.20.0.1:8443
                   ├─ Uvicorn 127.0.0.1:8787
                   ├─ Zabbix HTTPS 10.20.0.1:443
                   └─ SSH sortant vers les routeurs 10.20.0.X:22
```

Nginx écoute uniquement sur l’adresse VPN. Uvicorn écoute uniquement en loopback.

## Sauvegardes

Deux fichiers sont créés à chaque sauvegarde :

- `dashboard-<routeur>-<horodatage>.rsc` : export texte RouterOS ;
- `dashboard-<routeur>-<horodatage>.backup` : backup binaire chiffré AES-SHA256.

Le mot de passe du backup binaire est `BACKUP_ENCRYPTION_KEY` dans `/etc/dashboard-mikrotik/dashboard.env`. Ce fichier ne doit jamais être copié dans Git ni affiché dans un journal.

## Limites connues

- Le Wi-Fi géré est le menu moderne `/interface wifi` de RouterOS. Les anciens équipements utilisant uniquement `/interface wireless` ne sont pas encore pris en charge.
- L’application ne proxy pas WebFig : le navigateur ouvre directement `http://10.20.0.X` à travers le VPN.
- L’API RouterOS n’est pas utilisée ; SSH suffit et évite d’exposer les ports `8728/8729`.
- Les métriques Zabbix dépendent du modèle `Mikrotik by SNMP` et de la disponibilité SNMPv3.
- `npm audit` signale des vulnérabilités modérées dans la chaîne `@getpapillon/papicons` → `react-native-svg` → `css-select` (composants de build frontend). Le frontend est compilé en fichiers statiques et les `node_modules` sont supprimés après le build : ces dépendances ne tournent pas en production. À réévaluer lors des mises à jour de Papicons.

## Pare-feu du VPS

Le script d’installation ouvre uniquement le port nécessaire dans UFW :

```text
10.20.0.1 8443/tcp on wg0   ALLOW   10.20.0.0/16   # Dashboard MikroTik HTTPS via VPN
```

La console n’est donc joignable que depuis les postes du réseau WireGuard d’administration, comme Zabbix sur le port 443.
