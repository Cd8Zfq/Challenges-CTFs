# 03 — Layout de la pile et offsets

## Pourquoi une frame en assembleur ?

Si `vulnerable_read()` était écrite en C, le compilateur pourrait :

* changer l'ordre de `buf` et du canary ;
* ajouter ou retirer du rembourrage ;
* réutiliser un registre ou aligner la frame différemment selon `-O0`,
  `-O1`, `-O2` ou la version de GCC.

Or le challenge repose précisément sur une distance fixe entre le buffer
et l'adresse de retour. `src/vuln.S` fige donc la frame :

```asm
vulnerable_read:
    pushq   %rbp
    movq    %rsp, %rbp
    subq    $0x30, %rsp
    movq    %fs:0x28, %rax
    movq    %rax, -0x8(%rbp)
    xorl    %edi, %edi
    leaq    -0x28(%rbp), %rsi
    movl    $0x88, %edx
    call    read@PLT
    movq    -0x8(%rbp), %rax
    subq    %fs:0x28, %rax
    je      .Lcanary_ok
    call    __stack_chk_fail@PLT
.Lcanary_ok:
    leave
    ret
```

## La frame

```
adresse              contenu                   offset depuis buf
────────────────────────────────────────────────────────────────
rbp - 0x28   ┌──── buf (32 octets utiles) ────┐   +0x00
             │                                 │
rbp - 0x08   ├──── canary (8 octets) ──────────┤   +0x20
rbp + 0x00   ├──── saved rbp (8 octets) ───────┤   +0x28
rbp + 0x08   ├──── adresse de retour (8) ──────┤   +0x30
rbp + 0x10   └──── arguments / pile de race() ─┘   +0x38
```

Le buffer fait `0x20` octets et le canary commence immédiatement après
(`+0x20`). La frame réserve `0x30` octets : `sub rsp, 0x30` place le bas
de pile en `rbp-0x30`, alors que `read` écrit à `rbp-0x28`. Les 8 octets
`rbp-0x30 .. rbp-0x29` sont donc du rembourrage d'alignement, situé
**avant** le buffer ; il n'y a rien entre `buf` et le canary.

### Le payload minimal

```
offset  taille  contenu
0x00    32      "A" * 32          (remplissage)
0x20    8       canary            (valeur exacte, sinon __stack_chk_fail)
0x28    8       saved rbp         (0, inutilisé par win)
0x30    8       kart_ret          (gadget d'alignement)
0x38    8       win               (adresse fixe, non-PIE)
```

Soit 64 octets, bien moins que les `0x88` lus par `read`.

## L'alignement : pourquoi `kart_ret` ?

L'ABI x86-64 System V impose :

* avant un `call`, `rsp % 16 == 0` ;
* à l'entrée de la fonction appelée, `rsp % 16 == 8`.

Déroulons `vulnerable_read()` :

1. `race()` appelle `vulnerable_read` : à l'entrée, `rsp % 16 == 8`.
2. `push rbp` : `rsp % 16 == 0`.
3. `sub rsp, 0x30` : toujours `0`, donc l'appel à `read` est correct.
4. `leave` : `rsp` revient à la valeur d'entrée (`% 16 == 8`).
5. `ret` dépile l'adresse de retour : `rsp % 16 == 0`.

Si l'adresse dépilée est directement `win`, `win` entre avec
`rsp % 16 == 0`, alors qu'elle attend `8`. Ses instructions `movaps` ou ses
appels suivants peuvent alors provoquer un `SIGSEGV` (souvent dans
`printf`/`open`).

En insérant `kart_ret` — un simple `ret` :

```
ret -> kart_ret        rsp % 16 == 0
kart_ret: ret -> win   rsp % 16 == 8   (correct)
```

C'est le gadget `ret` classique utilisé pour réaligner une chaîne ROP.

## Où est le canary dans `printf` ?

La valeur du canary est la même dans tous les frames du thread : elle est
lue dans le TLS (`%fs:0x28`). `custom()` possède son propre canary, et
c'est lui que `printf(name)` peut afficher.

Sur la build de référence (clang/zig, `-O2`, `custom` en `noinline`), la
frame de `custom()` est :

```
rbp - 0x58   <- rsp au moment du call printf
...
rbp - 0x40   name[0x14]
...
rbp - 0x20   canary
```

`printf` consomme cinq arguments dans les registres, puis lit la pile à
partir de `rbp - 0x58`. Le canary est à `rbp - 0x20`, soit
`0x38 / 8 = 7` mots plus haut :

```
%6$p  -> rbp - 0x58
%7$p  -> rbp - 0x50
...
%13$p -> rbp - 0x20   <- canary
```

C'est pour cela que l'exploit de référence trouve `%13$p`. **Ce n'est pas
une constante du challenge** : avec GCC, la frame peut être plus petite
(par exemple `%11$p`). L'exploit scanne donc `%6$p` à `%80$p`.

## Vérifier soi-même

```console
$ make
$ nm -n build/ret2kart | grep -E ' win$| kart_ret$| vulnerable_read$'
0000000000401df0 T win
0000000000402463 T kart_ret
0000000000402528 T vulnerable_read

$ objdump -d --no-show-raw-insn build/ret2kart | sed -n '/<vulnerable_read>:/,/^$/p'
```

Le `lea -0x28(%rbp),%rsi` et le `mov %rax,-0x8(%rbp)` confirment les
offsets `+0x20` (canary) et `+0x30` (retour).

Le chapitre suivant transforme ces offsets en exploit.
