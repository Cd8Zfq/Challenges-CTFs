#!/usr/bin/env python3
"""
Genere vault_dummy.enc : un coffre LEURRE distribue avec le handout.

But : empecher le raccourci "je casse le coffre sans toucher au service".
Le leurre se casse bien avec rockyou (mot de passe faible), mais il ne
contient PAS le vrai flag -> il revele un flag factice qui dit au joueur
d'aller exploiter le binaire distant. Le VRAI coffre (make_flag.py) n'existe
que sur le serveur, dans le jail, et doit etre exfiltre apres exploitation.

Memes parametres de derivation que le vrai coffre (SHA-256 -> AES-256-ECB,
padding PKCS7), pour que crack.py fonctionne a l'identique sur les deux.

Dependance : pip install pycryptodome
Usage      : python3 make_dummy.py
"""
import hashlib
from Crypto.Cipher import AES

# Flag factice : respecte le format GCDxGLORY{...} pour que crack.py le
# rapporte comme un succes, mais signale clairement que c'est un leurre.
DECOY_FLAG = b"GCDxGLORY{f4k3_vault___pwn_th3_r3m0te_f0r_th3_r34l_fl4g}"
PASSWORD = b"password"   # present dans rockyou.txt -> leurre bien crackable

key = hashlib.sha256(PASSWORD).digest()

pad = 16 - (len(DECOY_FLAG) % 16)
data = DECOY_FLAG + bytes([pad]) * pad

enc = AES.new(key, AES.MODE_ECB).encrypt(data)

with open("vault_dummy.enc", "wb") as f:
    f.write(enc)

print("[+] vault_dummy.enc genere (LEURRE, mot de passe : %s)" % PASSWORD.decode())
print("[+] flag factice : %s" % DECOY_FLAG.decode())
