# 05 — Indices progressifs

À lire un paragraphe à la fois. La solution complète est dans
[`../solutions/WRITEUP.md`](../solutions/WRITEUP.md).

## Indice 1 — Commencer par le menu

Le power-up `4` (« Other ») demande un nom. Essayez des choses simples :

```
> 4
[!] Enter name for your Power-Up: hello
[!] You start the race with: hello
```

Le nom est réaffiché tel quel. Que se passe-t-il avec `%p` ?

## Indice 2 — Format string

`printf` interprète les conversions. `%p` affiche un pointeur, `%N$p` le
N-ième argument. Essayez :

```
%6$p
%7$p
...
```

Certaines valeurs ressemblent à des adresses de pile ou de code. L'une
d'elles a une forme particulière : elle finit par `00` et ne commence pas
par `0x0000`.

## Indice 3 — Le canary

Le canary glibc est lu dans `%fs:0x28` et vaut 8 octets aléatoires dont
l'octet de poids faible est `0x00`. C'est la valeur qui est comparée avant
chaque `ret` des fonctions protégées.

Il est identique dans **tous les frames du même processus**, donc celui
que `custom()` affiche est aussi celui de `vulnerable_read()`.

## Indice 4 — Le débordement

Après les sept virages et la question du raccourci, le programme lit
`0x88` octets dans un buffer de `0x20`. Regardez `src/vuln.S` : la frame
est documentée.

```
buf -> canary : 0x20
buf -> rbp    : 0x28
buf -> ret    : 0x30
```

## Indice 5 — La cible

Le binaire est non-PIE. Cherchez une fonction qui n'est jamais appelée et
qui lit le flag :

```console
$ nm -n build/ret2kart | grep -i win
```

## Indice 6 — L'alignement

Si vous sautez directement sur `win`, il peut planter. L'ABI exige
`rsp % 16 == 8` à l'entrée d'une fonction. `vulnerable_read` rend la main
avec `rsp % 16 == 0` ; insérez un gadget `ret` avant `win`.

```console
$ nm -n build/ret2kart | grep kart_ret
```

## Indice 7 — Même connexion

Si vous fuyez le canary sur une connexion puis envoyez le payload sur une
autre, le canary sera différent (`socat ... fork` = un processus par
connexion). Tout doit se faire dans la même session.

## Indice 8 — Automatiser le slot

Le slot `%N$p` dépend du compilateur. Ne le codez pas en dur : scannez
`N` de 6 à 80, filtrez les valeurs qui ressemblent à un canary, puis
essayez chaque candidat.
