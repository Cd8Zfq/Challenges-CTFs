# safe32 - deploiement via socat (un process par connexion), base i386.
#
# Build : docker build -t safe32 .   (contexte = ce dossier deploy/)
# Run   : docker run -p 1337:1337 safe32
#
# NB : on n'utilise PAS pwn.red/jail ici. Son filtre seccomp est compile pour
# l'arch native (x86-64) et tue (SIGKILL) les syscalls i386 (int 0x80) du
# binaire 32 bits avant toute sortie. socat fork donne la meme isolation par
# connexion (un process neuf par joueur, canary/ASLR re-randomises) sans ce
# probleme, et comme ret2kart/heif-heist.

FROM i386/debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends socat \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --create-home --uid 1000 ctf
WORKDIR /app

# Binaire vulnerable (compile AVANT le build : make -C ../src)
COPY chall          /app/chall
# Le VRAI coffre chiffre va dans le conteneur sous le nom vault.enc.
# Le handout distribue aux joueurs (deploy/vault.enc) est un LEURRE : ne jamais
# le copier ici, sinon le vrai flag ne serait plus exclusif au serveur.
COPY vault_real.enc /app/vault.enc
COPY crack.py       /app/crack.py
COPY run.sh         /app/run.sh

RUN chown -R ctf:ctf /app \
 && chmod 555 /app/chall /app/run.sh \
 && chmod 444 /app/vault.enc /app/crack.py
USER ctf
EXPOSE 1337
CMD ["socat", "TCP-LISTEN:1337,reuseaddr,fork", "EXEC:/app/run.sh"]
