# Challenges-CTFs

Challenges pour le 21 novembre.

| Challenge | Catégorie | Difficulté | Points | Thèmes |
|---|---|---|---|---|
| [safe32](safe32/) | pwn | medium | 150 | ret2system · x86 · ret2libc · vault crack |
| [ret2kart](ret2kart/) | pwn | easy | 300 | format-string · canary · ret2win |
| [heif-heist](heif-heist/) | pwn | medium | 500 | heap overflow · libheif · parsing d'image |

---

## safe32 — pwn 32 bits

**pwn · 150 pts · `nc <host> <port>`**

Service de messagerie en **x86 32 bits** qui utilise `gets()` → buffer overflow.
NX actif, donc pas de shellcode : le binaire contient déjà `system` et la chaîne
`"/bin/sh"` → **ret2system** sans fuite libc (en cdecl, l'argument passe par la
pile, aucun gadget `pop` nécessaire). Une fois le shell obtenu, on exfiltre un coffre
chiffré (`vault.enc`, présent uniquement sur le serveur) et on le casse au
dictionnaire (`crack.py` + rockyou). Inspiré de la box
*Safe* (HackTheBox). Détails : [`safe32/README.md`](safe32/README.md).

## ret2kart — Super Jumpio Kart (ret2win)

**pwn · easy · 300 pts · `nc <host> 1337`**

Le petit jeu de course de Jumpio contient une faille de **format string** (le nom
du power-up est passé à `printf`) et un **débordement de pile avec canary**
(`read` de `0x88` octets dans un buffer de `0x20`). Le binaire est **non-PIE** et
expose `win()` qui lit le flag : fuiter le canary, jouer les sept virages (⚠️ la
réponse attendue est **l'inverse** du mot affiché), puis transformer le débordement
en **ret2win**. Le binaire porte aussi, volontairement, des **leurres de
prompt-injection** (anti-analyse automatisée par agent IA), inertes vis-à-vis du
jeu. Flag `GCDxGLORY{...}`. Détails : [`ret2kart/README.md`](ret2kart/README.md).

## heif-heist — Alpha Overlay

**pwn · medium · 500 pts · `nc <host> 1337`**

Un service de conversion d'images décode un conteneur HEIF-like (**MHIF**). Le
chemin de composition **alpha** du type dérivé **IOVL** contient un **heap buffer
overflow** (bug `libheif` corrigé upstream sans CVE). Écraser le callback du
contexte de décodage pour faire exécuter `win_postprocess()` et récupérer le flag.
Flag `GCDxGLORY{...}`. Détails : [`heif-heist/README.md`](heif-heist/README.md).

---

> Chaque sous-dossier contient le binaire, l'exploit de référence, les tests et le
> write-up complet. Les `flag.txt` fournis sont des exemples ; le vrai flag est
> injecté par la plateforme. Format de flag : `GCDxGLORY{...}` pour les trois challenges (ret2kart,
> heif-heist, safe32).
