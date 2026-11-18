#!/usr/bin/env python3
"""
A lancer une fois le shell obtenu sur la box.
Bruteforce le coffre vault.enc avec rockyou.txt.

Dependance : pip install pycryptodome
Usage      : python3 crack.py [vault.enc] [rockyou.txt]
"""
import hashlib
import sys
from Crypto.Cipher import AES

vault_path = sys.argv[1] if len(sys.argv) > 1 else "vault.enc"
dict_path = sys.argv[2] if len(sys.argv) > 2 else "rockyou.txt"

enc = open(vault_path, "rb").read()

for line in open(dict_path, "rb"):
    pw = line.strip()
    key = hashlib.sha256(pw).digest()
    try:
        dec = AES.new(key, AES.MODE_ECB).decrypt(enc)
        pad = dec[-1]
        if 1 <= pad <= 16 and dec.endswith(bytes([pad]) * pad):
            cand = dec[:-pad]
            if cand.startswith(b"GCDxGLORY{"):
                print(f"[+] Mot de passe : {pw.decode(errors='replace')}")
                print(f"[+] Flag        : {cand.decode(errors='replace')}")
                sys.exit(0)
    except Exception:
        pass

print("[-] Non trouve.")
sys.exit(1)
