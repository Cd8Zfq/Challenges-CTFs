#!/bin/sh
# win via ret2system -> system("/bin/sh"). Le vrai vault.enc est dans /app,
# a exfiltrer apres avoir obtenu le shell (base64 vault.enc).
# timeout borne la session (y compris le shell) pour eviter les sessions zombies.
cd /app
exec timeout 120 /app/chall
