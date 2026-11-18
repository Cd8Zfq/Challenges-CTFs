# ret2kart — Super Jumpio Kart, édition ret2win

Un challenge pwn complet inspiré de **Super Jumpio Kart** (HTB Stack Smash
2025, difficulté Easy), dont l'exploit original enchaîne une fuite de
`libc` et un `ret2libc`. Ici, la même surface d'attaque — un **format
string** puis un **buffer overflow avec canary** — mène à un simple
**ret2win** : le binaire est non-PIE et expose `win()`.

```
$ make && ./solve.sh
[*] win      = 0x401df0
[*] kart_ret = 0x401463
[*] scanning %6$p .. %80$p
[+] flag (canary slot %13$p): GCDxGLORY{c4n4ry_l34k_t0_r3t2w1n}
```

Référence : <https://github.com/hackthebox/stack-smash-2025/tree/master/Super%20Jumpio%20Kart>

---

## Pourquoi ce challenge

Le challenge d'origine demande de fuiter trois adresses (`canary`, `libc`,
PIE) puis de construire une chaîne ROP. C'est une excellente introduction,
mais la partie « trouver la bonne version de libc » masque souvent les
mécanismes qui nous intéressent ici.

`ret2kart` conserve la structure et le code vulnérable :

* un menu de power-up ;
* `custom()` qui lit un nom et appelle `printf(nom)` ;
* `race()` avec sept virages à valider dynamiquement ;
* un `read(0, buf, 0x88)` dans un buffer de `0x20` octets, protégé par un
  canary.

Il change uniquement la cible : au lieu de `system("/bin/sh")`, on saute
dans `win()`, qui lit `flag.txt`. Conséquences :

| Protection | Référence | `ret2kart` | Pourquoi |
| --- | --- | --- | --- |
| Canary | oui | **oui** | la fuite par format string reste le cœur du challenge |
| NX | oui | **oui** | pas de shellcode |
| PIE | oui | **non** | l'adresse de `win()` est fixe, donc pas de fuite PIE |
| Full RELRO | oui | **oui** | identique à la référence |
| SHSTK / IBT (CET) | oui | **non** | un `ret` vers `win()` serait sinon bloqué |

Le canary et le débordement restent réels : `src/vuln.S` fixe la frame et
`-fstack-protector-strong` place un canary glibc dans `custom()` et dans
`race()`.

---

## Démarrage rapide

Pré-requis : un compilateur C (`cc`), `make`, `python3` (stdlib seule).
Docker est optionnel.

```sh
make                 # build/ret2kart (non-PIE) + build/offsets.json
make test            # logique d'exploit (mock) + jeu + e2e sous Linux
make solve           # construit puis lance l'exploit de référence
make e2e             # trois exécutions locales de l'exploit
make dist            # dist/ret2kart + dist/README.md (handout joueur)

docker compose up --build          # service sur tcp/1337
python3 exploit/exploit.py --remote 127.0.0.1:1337
```

Jeu manuel :

```sh
./build/ret2kart
# > 4
# [!] Enter name for your Power-Up: %13$p
# [!] You start the race with: 0x....
```

---

## Structure du dépôt

```
include/kart.h        prototypes + commentaire sur la frame
src/main.c            menu, custom() (format string), race(), win()
src/vuln.S            read(0, buf, 0x88) + gadget kart_ret, frame figée
tools/gen_offsets.py  nm/readelf -> build/offsets.json
exploit/exploit.py    exploit de référence (stdlib, local ou distant)
tests/
  mock_target.py      imitation TCP du binaire, portable
  test_exploit_logic.py  tests de l'exploit contre le mock
  test_game.py        tests du vrai binaire (Linux)
  run.sh, e2e.sh      suites complètes
docs/                 fond, vulnérabilités, frame, exploitation, indices
solutions/WRITEUP.md  solution complète
packaging/README.md   handout joueur (FR)
```

---

## Le binaire en une page

```c
/* custom() : la faille format string */
char name[0x14];
read_line(name, sizeof name);
printf("\n[!] You start the race with: ");
printf(name);                    /* <-- BUG */

/* race() : le débordement */
for (int i = 0; i < 7; i++) { /* LEFT / RIGHT */ }
printf("[!] You are second! Take the shortcut? (y/n) ");
vulnerable_read();               /* read(0, buf, 0x88), buf[0x20] */
```

`src/vuln.S` est volontairement écrit en assembleur : la frame ne dépend
ni du compilateur ni du niveau d'optimisation.

```
buf        rbp-0x28   +0x00
canary     rbp-0x08   +0x20
saved rbp  rbp+0x00   +0x28
return     rbp+0x08   +0x30
```

Payload final (64 octets) :

```
"A" * 32 | canary | saved rbp | kart_ret | win
```

`kart_ret` est un `ret` nu, nécessaire pour que `win()` entre avec
`rsp % 16 == 8` (ABI x86-64 System V).

Les détails sont dans [`docs/03-stack-layout.md`](docs/03-stack-layout.md)
et [`docs/04-exploitation.md`](docs/04-exploitation.md).

---

## L'exploit en bref

1. Choisir le power-up `4` et envoyer `%N$p` comme nom.
2. Scanner `N` de 6 à 80 : le canary est le seul slot dont les octets
   ressemblent à un canary glibc (octet de poids faible nul, deux octets de
   poids fort non nuls, pas un pointeur canonique).
3. Sur **la même connexion**, jouer les sept virages, répondre à la
   question du raccourci, puis envoyer le payload.
4. `win()` lit `flag.txt` et l'écrit sur stdout.

La fuite et le débordement doivent avoir lieu dans la même connexion :
`socat` lance un nouveau processus par connexion, donc chaque processus a
son propre canary.

Le slot exact dépend du compilateur. Sur la build de référence (clang/zig),
c'est `%13$p` ; l'exploit le découvre à l'exécution.

---

## Notes et limites

* Le binaire est Linux x86-64/glibc. Les tests `test_game.py` et `e2e.sh`
  ne sont significatifs que sous Linux ; `test_exploit_logic.py` tourne
  partout grâce au mock TCP.
* Le binaire est non-PIE **volontairement** : c'est une simplification
  pédagogique pour isoler le ret2win, pas une affirmation sur les
  déploiements réels.
* CET est désactivé à la compilation (`-fcf-protection=none`), sans quoi
  un `ret` vers `win()` déclencherait un `#CP` sur une machine équipée.
* `flag.txt` est un exemple ; le vrai flag est injecté par la plateforme.

## Licence

MIT — voir [`LICENSE`](LICENSE).
