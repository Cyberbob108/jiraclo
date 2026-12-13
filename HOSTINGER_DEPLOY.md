# Hostinger KVM VPS Deployment Guide — MyMiTRAA Project & Task Tracker (`jiraclo`)

This guide mirrors the exact Docker + Nginx setup used for the **My MiTRAA Live Quiz MVP**, tailored for a live production Hostinger KVM VPS (Ubuntu 22.04 / 24.04) with **zero demo data**.

---

## 1. Prerequisites on Hostinger KVM

SSH into your VPS (`ssh root@<YOUR_VPS_IP>`) and ensure Docker & Docker Compose plugin are installed:

```bash
curl -fsSL https://get.docker.com | sh
docker --version
docker compose version
```

Open firewall ports if UFW is active:

```bash
ufw allow OpenSSH
ufw allow 8080/tcp   # HTTP test mode
ufw allow 80/tcp     # Production HTTP -> HTTPS redirect
ufw allow 443/tcp    # Production HTTPS
```

---

## 2. Quick Live Deploy (HTTP on Port 8080 — 2 Minutes)

```bash
# 1. Clone repository
git clone https://github.com/Cyberbob108/jiraclo.git
cd jiraclo

# 2. Create .env with strong SECRET_KEY and initial Admin password
cp .env.example .env
sed -i "s/CHANGE_ME_GENERATE_AT_LEAST_32_CHARS_HEX_SECRET/$(openssl rand -hex 32)/" .env
nano .env   # Set ADMIN_BOOTSTRAP_PASSWORD to your chosen strong Admin password

# 3. Build and start app + Nginx reverse proxy
docker compose up -d --build

# 4. Verify health and logs
docker compose ps
docker compose logs --tail=20 app
curl -s http://127.0.0.1:8080/health
```

Open **`http://<YOUR_VPS_IP>:8080`**, sign in as `admin` with your `ADMIN_BOOTSTRAP_PASSWORD`, and add your real team members in **User Management** (`/admin/users`) and real projects in **Projects** (`/projects/new`).

---

## 3. Production HTTPS Setup (Custom Domain on Ports 80 & 443)

If pointing a domain (e.g., `tasks.mymitraa.com`) to your Hostinger KVM IP:

```bash
# 1. Install Certbot and obtain Let's Encrypt certificate (temporarily stop nginx if running)
docker compose down
apt-get update && apt-get install -y certbot
certbot certonly --standalone -d tasks.mymitraa.com

# 2. Copy certs into ./certs directory mounted by docker-compose.prod.yml
mkdir -p certs
cp /etc/letsencrypt/live/tasks.mymitraa.com/fullchain.pem certs/fullchain.pem
cp /etc/letsencrypt/live/tasks.mymitraa.com/privkey.pem certs/privkey.pem

# 3. Launch in HTTPS production mode (enforces COOKIE_SECURE=true & TLS 1.2/1.3)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build

# 4. Verify HTTPS health
curl -sk https://127.0.0.1/health
```

Open **`https://tasks.mymitraa.com`**.

---

## 4. Updating, Backups & Maintenance

### Pull Latest Updates from GitHub
```bash
cd jiraclo
git pull origin main
docker compose up -d --build
```

### WAL-Safe Database Backup & Restore
SQLite data persists inside the Docker volume `jiraclo_data` (`/app/data/tracker.db`).
```bash
chmod +x scripts/backup.sh scripts/restore.sh

# Create backup in ./backups/tracker_YYYYMMDD_HHMMSS.db
./scripts/backup.sh

# Restore from a backup file
./scripts/restore.sh ./backups/tracker_20261214_010000.db
```
