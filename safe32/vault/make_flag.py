#!/usr/bin/env python3
"""
Genere vault.enc : le flag chiffre AES, cle derivee d'un mot de passe faible
facon coffre KeePass. Le joueur devra le bruteforcer avec rockyou une fois
le shell obtenu (voir solve/crack.py).

Dependance : pip install pycryptodome
Usage      : python3 make_flag.py
"""
import hashlib
from Crypto.Cipher import AES

FLAG = b"GCDxGLORY{r3t2system_0n_Th3_5t4ck}"
PASSWORD = b"bullshit"   # present dans rockyou.txt, clin d'oeil a la box Safe

# Derivation facon coffre : SHA-256 du mot de passe -> cle AES-256
key = hashlib.sha256(PASSWORD).digest()

# Padding PKCS7
pad = 16 - (len(FLAG) % 16)
data = FLAG + bytes([pad]) * pad

enc = AES.new(key, AES.MODE_ECB).encrypt(data)

with open("vault.enc", "wb") as f:
    f.write(enc)

print("[+] vault.enc genere (flag chiffre, mot de passe : %s)" % PASSWORD.decode())
