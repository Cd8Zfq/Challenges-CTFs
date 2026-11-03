# safe32 - deploiement derriere nsjail via redpwn/jail
#
# Build : docker build -t safe32 .
# Run   : docker run -p 1337:5000 --privileged safe32
#         (le flag --privileged est requis par nsjail)
#
# Le binaire etant 32 bits, l'environnement du joueur est en i386.

FROM pwn.red/jail

# Environnement i386 pour executer un binaire 32 bits
COPY --from=i386/ubuntu:22.04 / /srv

# Le binaire vulnerable (doit etre compile AVANT le build : make -C ../src)
COPY chall      /srv/app/run

# Le coffre chiffre et le script de crack, dans l'environnement du joueur
COPY vault.enc  /srv/app/vault.enc
COPY crack.py   /srv/app/crack.py

ENV JAIL_TIME=120
ENV JAIL_POW=0
