# safe32 - deploiement derriere nsjail via redpwn/jail
#
# Build : docker build -t safe32 .
# Run   : docker run -p 1337:5000 --privileged safe32
#         (le flag --privileged est requis par nsjail)
#
# Le binaire etant 32 bits, l'environnement du joueur est en i386.

FROM pwn.red/jail

# Environnement i386 pour executer un binaire 32 bits
# (Ubuntu ne publie plus d'image i386 depuis 18.04 -> base Debian i386)
COPY --from=i386/debian:12-slim / /srv

# Le binaire vulnerable (doit etre compile AVANT le build : make -C ../src)
COPY chall      /srv/app/run

# Le VRAI coffre chiffre (vault_real.enc) va dans le jail sous le nom vault.enc.
# Le handout distribue aux joueurs (deploy/vault.enc) est un LEURRE : ne jamais
# le copier ici, sinon le vrai flag ne serait plus exclusif au serveur.
COPY vault_real.enc  /srv/app/vault.enc
COPY crack.py        /srv/app/crack.py

ENV JAIL_TIME=120
ENV JAIL_POW=0
