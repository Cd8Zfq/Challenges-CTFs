# ret2kart — Super Jumpio Kart (ret2win)

Challenge pwn x86-64 inspiré de **Super Jumpio Kart** (HTB Stack Smash 2025),
dont l'exploit d'origine enchaîne une fuite `libc` + `ret2libc`. Ici la même
surface d'attaque — une **format string** puis un **buffer overflow avec
canary** — mène à un simple **ret2win** : le binaire est non-PIE et expose
`win()`, qui lit le flag.

Flag : `GCDxGLORY{c4n4ry_l34k_t0_r3t2w1n}`

```
src/      main.c (menu, custom(), race(), win()), vuln.S (read 0x88 -> buf 0x20
          + gadget kart_ret, frame figée), kart.h, Makefile
deploy/   challenge.yml (CTFd/ctfcli), Dockerfile, docker-compose.yml,
          run.sh, flag.txt
solve/    exploit.py (exploit de référence : scan du canary + ret2win)
WRITEUP.md  solution complète
```

## Protections

| Protection | État | Pourquoi |
| --- | --- | --- |
| Canary | **oui** | la fuite par format string est le cœur du challenge |
| NX | **oui** | pas de shellcode |
| PIE | **non** | l'adresse de `win()` est fixe → pas de fuite PIE nécessaire |
| Full RELRO | **oui** | — |
| CET (SHSTK/IBT) | **non** | sinon un `ret` vers `win()` lèverait un `#CP` |

Le canary et le débordement sont réels : `vuln.S` fige la frame et
`-fstack-protector-strong` place un canary glibc.

## Les deux bugs

```c
/* custom() : format string */
char name[0x14];
read_line(name, sizeof name);
printf(name);                 /* <-- BUG : nom = chaîne de format */

/* race() : débordement (vuln.S) */
vulnerable_read();            /* read(0, buf, 0x88) dans buf[0x20], canary */
```

> ⚠️ **Piège des virages.** `race()` affiche un sens mais attend la lettre
> **opposée** (`turns[left]` vs `expected = left ? 'L' : 'R'`) : si « RIGHT »
> s'affiche, il faut répondre `L`, et inversement.

## Frame vulnérable (vuln.S)

```
buf        rbp-0x28   +0x00
canary     rbp-0x08   +0x20
saved rbp  rbp+0x00   +0x28
return     rbp+0x08   +0x30
```

Payload final (64 octets) :

```
"A"*0x20 | canary | saved rbp | kart_ret | win
```

`kart_ret` est un `ret` nu : il réaligne `rsp` sur 16 octets avant d'entrer
dans `win()` (ABI System V), sinon un `movaps` peut lever `SIGSEGV`.

## Exploit en bref

1. Power-up `4`, envoyer `%N$p` comme nom.
2. Scanner `N` : le canary est le seul slot « canary glibc » (octet bas nul,
   poids forts non nuls, pas un pointeur canonique). Le slot exact dépend du
   compilateur — l'exploit le **découvre** (sur la build gcc de référence,
   c'est `%11$p`).
3. Sur **la même connexion** : jouer les 7 virages (réponse inversée),
   répondre `y`, envoyer le payload.
4. `win()` lit `flag.txt` et l'écrit sur la socket.

Fuite et débordement **doivent** partager la connexion : `socat … fork` crée
un process par connexion, donc un canary différent à chaque fois.

## Build / run

```sh
make -C src                              # produit src/ret2kart
python3 solve/exploit.py --local --verbose

cd deploy && docker compose up --build   # service tcp/1337
python3 solve/exploit.py --remote 127.0.0.1:1337
```

Handout CTFd : `make -C src && cp src/ret2kart deploy/` puis
`ctf challenge install` depuis `deploy/` (voir `deploy/challenge.yml`).

## Notes

* Linux x86-64 / glibc. Non-PIE **volontairement** (simplification pédagogique
  pour isoler le ret2win).
* Le binaire embarque des **leurres de prompt-injection** (chaînes dans
  `.comment`/`.rodata`/une section custom/les symboles/DWARF) destinés à
  tromper une analyse automatisée par agent IA. Ils sont **inertes** vis-à-vis
  du jeu ; un outil correct les traite comme de la donnée, pas des
  instructions.
* `flag.txt` est un exemple ; le vrai flag est injecté par la plateforme.
