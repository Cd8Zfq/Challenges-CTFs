#!/usr/bin/env bash
# =============================================================================
#  deploy-vps.sh — mise en place des 3 challenges CTF sur le VPS Hetzner
#
#  Challenges : safe32 (pwn 32b, jail nsjail privilegie), ret2kart, heif-heist.
#  A executer EN ROOT depuis la RACINE du projet (le dossier qui contient
#  safe32/ ret2kart/ heif-heist/).
#
#  Usage :
#    sudo ./deploy-vps.sh            # build + (re)lance les 3 services
#    sudo ./deploy-vps.sh down       # stoppe et supprime les 3 conteneurs
#    sudo ./deploy-vps.sh status     # etat des conteneurs
#    sudo ./deploy-vps.sh logs NAME  # logs (ctf-safe32 | ctf-ret2kart | ctf-heif-heist)
#
#  IMPORTANT (pre-requis de fichiers) :
#    Copier le projet ENTIER sur le VPS (rsync/scp), PAS un simple `git clone` :
#    safe32/deploy/chall et safe32/deploy/vault_real.enc ne sont pas versionnes,
#    et le binaire safe32 ne doit PAS etre recompile ici (son offset doit rester
#    identique au binaire remis aux joueurs). Exemple de transfert depuis le PC :
#      rsync -av --exclude '.git' ./Challenges-CTFs/ root@2.25.17.20:/opt/ctf/
# =============================================================================
set -euo pipefail

# --- Configuration (surchargeable par variables d'environnement) -------------
PUBLIC_IP="${PUBLIC_IP:-2.25.17.20}"     # IP publique du VPS Hetzner
SAFE32_PORT="${SAFE32_PORT:-1337}"       # safe32   -> 5000 interne
RET2KART_PORT="${RET2KART_PORT:-1338}"   # ret2kart -> 1337 interne
HEIF_PORT="${HEIF_PORT:-1339}"           # heif     -> 1337 interne

# --- Jolis logs --------------------------------------------------------------
if [ -t 1 ]; then C_G="\033[1;32m"; C_Y="\033[1;33m"; C_R="\033[1;31m"; C_B="\033[1;34m"; C_0="\033[0m"
else C_G=""; C_Y=""; C_R=""; C_B=""; C_0=""; fi
log()  { printf "${C_B}[*]${C_0} %s\n" "$*"; }
ok()   { printf "${C_G}[+]${C_0} %s\n" "$*"; }
warn() { printf "${C_Y}[!]${C_0} %s\n" "$*"; }
die()  { printf "${C_R}[-] %s${C_0}\n" "$*" >&2; exit 1; }

REPO="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO"

# --- Doit tourner en root ----------------------------------------------------
if [ "$(id -u)" -ne 0 ]; then
  die "A executer en root (ex: sudo ./deploy-vps.sh)"
fi

# --- Sous-commandes utilitaires ----------------------------------------------
cmd_down() {
  log "Arret et suppression des conteneurs..."
  docker rm -f ctf-safe32 ctf-ret2kart ctf-heif-heist 2>/dev/null || true
  ok "Conteneurs supprimes (images conservees)."
  exit 0
}
cmd_status() {
  docker ps -a --filter 'name=ctf-' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
  exit 0
}
cmd_logs() {
  local name="${1:-}"
  [ -n "$name" ] || die "usage: $0 logs <ctf-safe32|ctf-ret2kart|ctf-heif-heist>"
  exec docker logs -f --tail 100 "$name"
}
case "${1:-up}" in
  down)   cmd_down ;;
  status) cmd_status ;;
  logs)   shift; cmd_logs "${1:-}" ;;
  up|"")  : ;;   # continue le deploiement
  *)      die "commande inconnue: $1 (up|down|status|logs)" ;;
esac

# --- 1. Verifier qu'on est bien a la racine du projet ------------------------
for d in safe32 ret2kart heif-heist; do
  [ -d "$d" ] || die "Dossier '$d' introuvable. Lance ce script depuis la racine du projet."
done
ok "Racine du projet : $REPO"

# --- 2. Verifier les artefacts safe32 (NON recompiles ici) -------------------
log "Verification des fichiers safe32..."
missing=0
for f in safe32/deploy/chall safe32/deploy/vault.enc safe32/deploy/vault_real.enc safe32/deploy/crack.py; do
  if [ ! -f "$f" ]; then warn "manquant : $f"; missing=1; fi
done
if [ "$missing" -ne 0 ]; then
  die "Artefacts safe32 manquants. Copie le projet ENTIER (rsync/scp), ces fichiers
      ne sont pas versionnes et le binaire 'chall' ne doit pas etre recompile ici."
fi
# Garde-fou : le vault distribue (leurre) NE DOIT PAS etre le vrai vault.
if cmp -s safe32/deploy/vault.enc safe32/deploy/vault_real.enc; then
  die "DANGER : safe32/deploy/vault.enc (leurre) == vault_real.enc (vrai). Abandon."
fi
ok "safe32 OK (leurre != vrai coffre)."

# --- 3. Normaliser les fins de ligne (eviter le bug CRLF du shebang) ---------
log "Normalisation des fins de ligne (LF)..."
for f in ret2kart/deploy/run.sh heif-heist/deploy/run.sh \
         ret2kart/deploy/flag.txt heif-heist/deploy/flag.txt; do
  [ -f "$f" ] && sed -i 's/\r$//' "$f"
done
ok "Fins de ligne normalisees."

# --- 4. Installer Docker si absent -------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  log "Docker absent : installation via get.docker.com..."
  curl -fsSL https://get.docker.com -o /tmp/get-docker.sh
  sh /tmp/get-docker.sh
  rm -f /tmp/get-docker.sh
  ok "Docker installe."
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker info >/dev/null 2>&1 || die "Le daemon Docker ne repond pas."
ok "Docker operationnel."

# --- 5. Build des 3 images ---------------------------------------------------
log "Build de l'image safe32 (jail nsjail)..."
docker build -t ctf-safe32 safe32/deploy
log "Build de l'image ret2kart..."
docker build -t ctf-ret2kart -f ret2kart/deploy/Dockerfile ret2kart
log "Build de l'image heif-heist..."
docker build -t ctf-heif-heist -f heif-heist/deploy/Dockerfile heif-heist
ok "Images construites."

# --- 6. (Re)creation des conteneurs ------------------------------------------
log "Relance des conteneurs..."
docker rm -f ctf-safe32 ctf-ret2kart ctf-heif-heist 2>/dev/null || true

# safe32 : nsjail -> --privileged obligatoire ; service interne sur 5000
docker run -d --name ctf-safe32 --restart unless-stopped --privileged \
  -p "${SAFE32_PORT}:5000" ctf-safe32 >/dev/null

# ret2kart / heif-heist : socat sur 1337 interne
docker run -d --name ctf-ret2kart --restart unless-stopped \
  -p "${RET2KART_PORT}:1337" ctf-ret2kart >/dev/null
docker run -d --name ctf-heif-heist --restart unless-stopped \
  -p "${HEIF_PORT}:1337" ctf-heif-heist >/dev/null
ok "Conteneurs lances."

# --- 7. Pare-feu (best-effort) -----------------------------------------------
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  log "ufw actif : ouverture des ports..."
  for p in "$SAFE32_PORT" "$RET2KART_PORT" "$HEIF_PORT"; do ufw allow "${p}/tcp" >/dev/null || true; done
  ok "Ports ouverts dans ufw."
else
  warn "ufw inactif/absent : si un Hetzner Cloud Firewall est attache a ce serveur
      (Console Hetzner > Firewalls), autorise-y le TCP entrant sur
      ${SAFE32_PORT}, ${RET2KART_PORT}, ${HEIF_PORT}. Sans Cloud Firewall, Hetzner
      laisse ces ports ouverts par defaut."
fi

# --- 8. Recapitulatif --------------------------------------------------------
sleep 1
echo
docker ps --filter 'name=ctf-' --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
echo
ok "Deploiement termine. Connexions joueurs :"
echo "    safe32     :  nc ${PUBLIC_IP} ${SAFE32_PORT}"
echo "    ret2kart   :  nc ${PUBLIC_IP} ${RET2KART_PORT}"
echo "    heif-heist :  nc ${PUBLIC_IP} ${HEIF_PORT}"
echo
warn "Rappel : le dossier handout/ (binaires + flag.txt/vault.enc LEURRES) est ce
      qu'on distribue aux joueurs. Les vrais flags (deploy/flag.txt, vault_real.enc)
      restent sur le serveur et ne se distribuent jamais."
