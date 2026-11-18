# safe32 — challenge pwn 32 bits

Challenge pwn original inspiré de la box **Safe** (HackTheBox, par byterussian).
On reprend la primitive — un buffer overflow menant à un ret2`system` — mais
**porté en x86 32 bits**, et la partie « crack du coffre KeePass » devient un
flag chiffré à casser en user normal (pas de privesc, pas de root).

---

## Scénario joueur

1. Un service réseau accepte un message et le renvoie. Il utilise `gets()` :
   buffer overflow.
2. NX est activé → pas de shellcode. Mais le binaire contient déjà `system`
   (dans la PLT) et la chaîne `"/bin/sh"` → **ret2system**, sans fuite libc.
3. Une fois le shell obtenu, un coffre chiffré (`vault.enc`) traîne dans le
   dossier. Sa clé dérive d'un mot de passe faible → bruteforce avec `rockyou`
   (`crack.py`) pour obtenir le flag.

Flag : `GCDxGLORY{r3t2system_0n_Th3_5t4ck}`

---

## Le point pédagogique : 64 bits → 32 bits

C'est tout l'intérêt par rapport à Safe. La convention d'appel change.

| | Safe (x64, System V) | safe32 (x86, cdecl) |
|---|---|---|
| Passage du 1er argument | registre **RDI** | **la pile** |
| Gadget nécessaire | `pop rdi ; ret` (+ `mov rdi,rsp`) | **aucun** |
| Layout sur la pile | adresses de gadgets | `[system][retour][&/bin/sh]` |

En x86, appeler `system("/bin/sh")` revient simplement à poser sur la pile :

```
[ adresse de system   ]  <- écrase EIP
[ adresse de retour    ]  <- où system "revient" (ici : main, ou exit)
[ adresse de "/bin/sh" ]  <- l'argument, lu depuis la pile par system
```

Pas de magie de registre : l'ordre `[fonction][retour][argument]` **est** la
convention d'appel 32 bits.

---

## Arborescence

```
safe32/
├── README.md
├── src/
│   ├── chall.c          # code source du binaire vulnérable
│   └── Makefile         # build 32 bits + vérif protections
├── vault/
│   └── make_flag.py     # génère vault.enc (flag chiffré façon coffre)
├── solve/
│   ├── exploit.py       # exploit de référence (pwntools)
│   └── crack.py         # bruteforce du coffre (fourni aussi au joueur)
└── deploy/
    ├── Dockerfile         # redpwn/jail + base i386
    ├── docker-compose.yml
    └── challenge.yml      # définition CTFd (ctfcli)
```

---

## Mise en place (côté auteur)

### 1. Compiler le binaire

```bash
sudo apt install gcc-multilib      # si besoin (support 32 bits)
cd src && make
```

Le Makefile vérifie les protections (`checksec`) et la présence de
`system@plt`. Attendu : **NX enabled, No canary, No PIE**, et `system@plt`
présent (garanti par `never_called()`).

### 2. Générer le coffre

```bash
pip install pycryptodome
cd ../vault && python3 make_flag.py   # -> vault.enc
```

### 3. Tester l'exploit en local

```bash
pip install pwntools
cp src/chall solve/ && cp vault/vault.enc solve/
cd solve && python3 exploit.py
# puis dans le shell : python3 crack.py vault.enc rockyou.txt
```

### 4. Déployer

```bash
# Rassembler les fichiers attendus par le Dockerfile
cp src/chall vault/vault.enc solve/crack.py deploy/
cd deploy && docker compose up --build -d
# Service exposé sur le port 1337
```

> `rockyou.txt` n'est **pas** embarqué dans l'image (volumineux). Le joueur
> l'uploade sur la box, ou tu l'ajoutes à `/srv/app/` dans le Dockerfile si tu
> préfères le fournir.

---

## Fichiers à distribuer aux joueurs

- `chall` (le binaire)
- `vault.enc` (le coffre)

Ne **pas** distribuer : `chall.c`, `make_flag.py`, `exploit.py`.
`crack.py` est à fournir (ou laisser le joueur l'écrire — c'est plus formateur).

---

## Deux vérifications avant publication

1. **L'offset (76 dans `exploit.py`)** dépend de l'alignement de ton gcc.
   Reconfirme avec `cyclic` / corefile après compilation (procédure en
   commentaire dans `exploit.py`).
2. **`system@plt`** n'existe que parce que `never_called()` référence `system`.
   Confirme avec `objdump -d -j .plt chall | grep -i system` (le Makefile le
   fait automatiquement).

---

## Sources & crédits

- Box d'origine : **Safe** (HackTheBox), writeup de byterussian —
  https://medium.com/@byterussian/hackthebox-write-up-safe-1a3cd35183c3
- Infra de jail : **redpwn/jail** — https://github.com/redpwn/jail
- Pour aller plus loin côté ROP : **ROP Emporium**, **Nightmare** (guyinatuxedo),
  **CTF Wiki**.

Le binaire est entièrement réécrit : aucun fichier HTB n'est redistribué.
