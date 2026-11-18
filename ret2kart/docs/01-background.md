# 01 — Contexte et objectif

## Le challenge d'origine

**Super Jumpio Kart** est un challenge *pwn* de difficulté Easy publié pour
le HTB Stack Smash 2025. Son synopsis :

> *Super Jumpio Kart is an easy difficulty challenge that features leaking
> `libc` and `canary` from a `format string vulnerability`, then write a
> loop of 7 iterations to send dynamically data and then perform a classic
> `ret2libc` attack.*

Le binaire est un petit jeu de course :

1. on choisit un power-up ;
2. l'option « Other » demande un nom, lu dans un buffer de `0x13` octets,
   puis affiché avec `printf(input)` ;
3. on joue sept virages (`LEFT` / `RIGHT`) ;
4. on répond à une question de raccourci ;
5. le programme lit `0x88` octets dans un buffer local avant de terminer.

La faille de format string permet de lire des slots de la pile, dont le
canary et des adresses `libc`/PIE. Le `read` final déborde la pile. La
solution officielle enchaîne donc `ret2libc` : fuite, `pop rdi`, adresse de
`/bin/sh`, `system`.

Référence : <https://github.com/hackthebox/stack-smash-2025/tree/master/Super%20Jumpio%20Kart>

## Ce que change `ret2kart`

`ret2kart` garde la même interface, les mêmes bugs et le même flux de jeu.
Seule la cible finale change : au lieu d'appeler `system("/bin/sh")`, le
payload appelle `win()`, une fonction du binaire qui lit `flag.txt` et
l'écrit sur la sortie standard.

Ce choix pédagogique permet de se concentrer sur :

* le **format string** et la recherche du bon décalage (`%N$p`) ;
* la **fuite du canary** et sa réutilisation dans un autre frame ;
* le **layout exact** d'une frame x86-64 ;
* l'**alignement de la pile** avant un appel de fonction ;
* le passage d'un `ret2libc` à un `ret2win`.

## Différences de protections

| Protection | Référence | `ret2kart` |
| --- | :---: | :---: |
| Stack canary | oui | oui |
| NX | oui | oui |
| PIE | oui | **non** |
| Full RELRO | oui | oui |
| CET (SHSTK/IBT) | oui | **non** |
| RUNPATH `./glibc/` | oui | non |

Deux simplifications sont assumées :

* **non-PIE** : `win()` et le gadget `kart_ret` ont des adresses fixes. Il
  n'y a donc ni fuite PIE ni calcul de base, et l'exploit est déterministe.
* **CET désactivé** (`-fcf-protection=none`) : un `ret` vers une adresse
  qui ne commence pas par `endbr64` serait refusé par une machine avec
  Shadow Stack / IBT. Le challenge doit rester un `ret2win` classique.

Le canary, lui, n'est pas simulé : c'est celui de glibc, lu dans
`%fs:0x28`.

## Ce qu'il faut savoir avant de commencer

* x86-64 System V : les cinq premiers arguments entiers passent dans
  `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` ; les suivants sont sur la pile.
* `printf` est variadique : `%N$p` lit le N-ième argument, registres puis
  pile.
* Au moment d'un `call`, `rsp` doit être aligné sur 16 octets ; à l'entrée
  de la fonction appelée, `rsp % 16 == 8` (le `call` a empilé l'adresse de
  retour).
* Un canary glibc fait 8 octets, son octet de poids faible vaut `0x00`.

La suite :

* [`02-vulnerabilities.md`](02-vulnerabilities.md) — les deux bugs ;
* [`03-stack-layout.md`](03-stack-layout.md) — la frame et les offsets ;
* [`04-exploitation.md`](04-exploitation.md) — l'exploit pas à pas ;
* [`05-hints.md`](05-hints.md) — indices progressifs.
