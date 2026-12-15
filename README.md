# Dashboard MikroTik

Console web centrale pour superviser et administrer des routeurs MikroTik à travers un réseau privé WireGuard.

L’application combine :

- les métriques et la disponibilité lues depuis Zabbix ;
- un inventaire central des routeurs ;
- l’ouverture directe de WebFig/WinBox ;
- les diagnostics RouterOS en lecture seule ;
- les sauvegardes export `.rsc` et binaires `.backup` chiffrées ;
- le provisionnement d’un compte SSH central à clé ;
- la configuration Wi-Fi RouterOS moderne (`/interface wifi`) avec sauvegarde préalable ;
- un journal d’audit des actions.

## Architecture

```text
Navigateur administrateur
        │ HTTPS VPN uniquement
        ▼
Nginx sur 10.20.0.1:8443
        │ proxy local
        ▼
FastAPI / Uvicorn sur 127.0.0.1:8787
        ├── SQLite : utilisateurs, sessions, inventaire, audit
        ├── Zabbix API : supervision en lecture seule
        └── SSH RouterOS : diagnostics, sauvegardes et configuration

VPS 10.20.0.1 ── WireGuard ── routeurs MikroTik 10.20.0.X
```

Le service n’est pas destiné à être exposé publiquement. Nginx écoute uniquement sur l’adresse VPN du VPS.

## Structure

```text
backend/    API FastAPI, SQLite, clients Zabbix et RouterOS
frontend/   interface React/Vite en français
deploy/     unité systemd, vhost Nginx et script d’installation
scripts/    scripts d’exploitation
docs/       architecture et exploitation
```

## Sécurité

- Authentification locale par utilisateur de la console.
- Mots de passe PBKDF2-SHA256, 600 000 itérations.
- Sessions aléatoires stockées uniquement sous forme de hash SHA-256.
- Cookie `HttpOnly`, `SameSite=Lax`, `Secure` en production.
- Protection CSRF par en-tête `X-Requested-With` sur les méthodes de modification.
- Limitation des tentatives de connexion.
- Aucun mot de passe d’administration des routeurs n’est stocké.
- Les routeurs sont administrés avec une clé SSH centrale et un compte `central-automation`.
- Les backups binaires RouterOS sont créés avec chiffrement AES-SHA256.
- Les secrets applicatifs sont dans `/etc/dashboard-mikrotik/dashboard.env`, lisibles uniquement par root et le groupe `dashboard`.

## Déploiement VPS

Voir `docs/EXPLOITATION.md`. En résumé, sur le VPS :

```bash
git clone https://github.com/rochrmt/dashboard-mikrotik.git /opt/dashboard-mikrotik
cd /opt/dashboard-mikrotik
bash deploy/install.sh
```

Puis ouvrir depuis un poste connecté au VPN :

```text
https://10.20.0.1:8443
```

Le mot de passe initial est écrit dans le fichier protégé `/root/mikrotik-admin/secrets/dashboard-admin-bootstrap.env` lors de la première installation. Il doit être changé à la première connexion.

## Développement local

Backend :

```bash
cd backend
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt   # Windows
# ou: .venv/bin/python -m pip install -r requirements.txt  # Linux
.venv/Scripts/python -m uvicorn app.main:app --host 127.0.0.1 --port 8787
```

Frontend :

```bash
cd frontend
npm ci
npm run build
```

Pour servir le frontend par le backend, copier `frontend/dist/` dans `backend/static/`.

## Licence

Projet interne d’exploitation MikroTik.
