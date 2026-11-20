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
3. Le handout contient un `vault.enc` **leurre** : il se casse avec `rockyou`
   (mot de passe `password`) mais révèle un **faux flag**
   (`GCDxGLORY{f4k3_vault___...}`) qui renvoie le joueur vers le service. Casser
   le coffre fourni ne donne donc **pas** les points : il faut pwn le serveur.
4. Une fois le shell obtenu, le **vrai** coffre chiffré (`vault.enc`) traîne dans
   le dossier **sur le serveur**. Le conteneur n'a ni python ni rockyou (et la
   session est bornée à 120 s), donc on l'exfiltre (`base64 vault.enc`), on le
   décode chez soi, puis on le bruteforce avec `rockyou` (`crack.py`, posé à
   côté du coffre, mot de passe `bullshit`) pour obtenir le vrai flag.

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
│   ├── make_flag.py     # génère le VRAI coffre (vrai flag, mdp bullshit)
│   └── make_dummy.py    # génère le coffre LEURRE (faux flag, mdp password)
├── solve/
│   ├── exploit.py       # exploit de référence (pwntools)
│   └── crack.py         # bruteforce du coffre (fourni aussi au joueur)
└── deploy/
    ├── Dockerfile         # socat (fork) + base i386
    ├── docker-compose.yml
    ├── vault_real.enc     # VRAI coffre -> copié dans le jail (NON distribué)
    ├── vault.enc          # coffre LEURRE -> distribué au joueur (handout)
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

### 2. Générer les coffres (vrai + leurre)

```bash
pip install pycryptodome
cd ../vault
python3 make_flag.py    # -> vault.enc        (VRAI coffre, vrai flag)
python3 make_dummy.py   # -> vault_dummy.enc  (LEURRE, faux flag)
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
# Rassembler les fichiers attendus par le Dockerfile :
#   - vault_real.enc : VRAI coffre, copié dans le jail (jamais distribué)
#   - vault.enc      : coffre LEURRE, distribué au joueur
cp src/chall solve/crack.py deploy/
cp vault/vault.enc       deploy/vault_real.enc
cp vault/vault_dummy.enc deploy/vault.enc
cd deploy && docker compose up --build -d
# Service exposé sur le port 1337
```

> `rockyou.txt` n'est **pas** embarqué dans l'image (volumineux), et le jail
> n'a pas python : le crack se fait en local, après exfiltration du **vrai**
> `vault.enc` via le shell (`base64 vault.enc`).

---

## Fichiers à distribuer aux joueurs

- `chall` (le binaire)
- `vault.enc` (le coffre **LEURRE** — faux flag)

Ne **pas** distribuer : `vault_real.enc` (le vrai coffre — ça donnerait le vrai
flag sans exploiter le binaire), `chall.c`, `make_flag.py`, `make_dummy.py`,
`exploit.py`, ni une archive du dossier complet (comme l'ancien `safe32.zip`,
qui contient le vrai `vault.enc`).
`crack.py` est déposé à côté du vrai coffre sur le serveur : le joueur le
récupère avec son shell (ou l'écrit lui-même — c'est plus formateur).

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
- Service réseau : **socat** (fork par connexion) sur base i386. (Note :
  pwn.red/jail — https://github.com/redpwn/jail — a été écarté car son seccomp
  arch-native SIGKILL les binaires 32 bits.)
- Pour aller plus loin côté ROP : **ROP Emporium**, **Nightmare** (guyinatuxedo),
  **CTF Wiki**.

Le binaire est entièrement réécrit : aucun fichier HTB n'est redistribué.
