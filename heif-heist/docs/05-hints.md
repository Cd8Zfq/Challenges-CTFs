# 05 — Indices progressifs

À lire dans l'ordre, un seul à la fois. Chaque bloc est replié : cliquez
seulement si vous êtes bloqué.

---

<details>
<summary><b>Indice 1 — Comprendre le service</b></summary>

Commencez par le format et le protocole :
[`03-format-mhif.md`](03-format-mhif.md).

```sh
make
python3 tools/mhifgen.py sample /tmp/s.mhif
python3 tools/mhifgen.py inspect /tmp/s.mhif
./build/heifd --file /tmp/s.mhif /tmp/s.pam
```

Le fichier d'exemple se décode sans erreur. Le fichier du challenge est le
même schéma, avec `dx = -11` et un overlay plus large que le canvas.

Question à se poser : que fait le décodeur quand l'overlay dépasse à
gauche (`dx < 0`) ?

</details>

---

<details>
<summary><b>Indice 2 — Lire <code>overlay_images()</code></b></summary>

Ouvrez `src/overlay.c`, branche non `PATCHED`. Deux choses à repérer :

1. `in_w -= in_x0` puis `in_w = out_w - (uint32_t)dx` : pour `dx = -11`,
   `in_w` vaut `128 + 11 = 139` au lieu de `128` ;
2. la boucle alpha écrit à `dst_row + (out_x0 + x) * bpp` alors que `x`
   commence à `in_x0 = 11`.

Quelles colonnes sont écrites sur la dernière ligne ? Où s'arrête le buffer ?

`tests/model.py` répond à ces questions sans compiler :

```sh
PYTHONPATH=tests python3 -c "
import model
print(model.compute(128, 8, 160, 8, -11, 0))
print(model.overflow_bytes(128, 8, 160, 8, -11, 0, 3))
"
```

</details>

---

<details>
<summary><b>Indice 3 — Le chemin opaque ne suffit pas</b></summary>

Avec `blend = 0`, la branche `memcpy` copie `(in_w - in_x0) * bpp` octets :
la longueur retombe exactement sur la largeur du canvas. Aucun débordement.

Il faut `blend = 1` **et** un plan alpha. Dans ce cas seulement, la boucle
pixel par pixel écrit `|dx|` pixels trop loin.

Avec `dx = -11` et 3 canaux : `11 * 3 = 33` octets.

```sh
make test    # la cible "overlay guard" affiche 9 octets pour dx=-3
```

</details>

---

<details>
<summary><b>Indice 4 — Où vont les 33 octets ?</b></summary>

Le canvas fait `128*8*3 = 3072` octets. Le débordement commence donc à
`base+3072`. Sur la dernière ligne (`y = 7`), la colonne destination
`x = 128 + i/3` écrit l'octet `i` à `3072 + i`, et lit le pixel source
`11 + 128 + i/3 = 139 + i/3`, canal `i % 3`.

Autrement dit : dans le fichier, les octets utiles sont aux offsets
`6985 + i` (`i = 0..32`) du fichier MHIF, et ils correspondent aux pixels
**139 à 149** de la dernière ligne de l'overlay.

Un plan alpha à 255 partout garantit une copie exacte.

</details>

---

<details>
<summary><b>Indice 5 — L'objet voisin</b></summary>

Regardez l'ordre des `malloc` dans `decode_mhif()` (`src/decoder.c`) : le
canvas d'abord, puis un `overlay_ctx`. Sur glibc, un `malloc(3072)` occupe
un chunk de 3088 octets, donc les données de `ctx` sont à `base + 3088`.

```sh
./build/heifd --selftest
```

Tant que `ctx - base` vaut 3088, le débordement atteint `ctx`. Les 33 octets
couvrent l'en-tête du chunk (16), `magic` (4), `flags` (4), `postprocess`
(8) et `label[0]` (1).

</details>

---

<details>
<summary><b>Indice 6 — Ce que le décodeur fait après</b></summary>

Juste après `overlay_images()`, `ctx_run()` teste `magic == "OVLY"` puis
appelle `ctx->postprocess(canvas, size)`. Par défaut c'est
`noop_postprocess` ; il existe une fonction `win_postprocess` qui lit le
flag.

Il faut donc écrire `"OVLY"` (conserver le magic) et l'adresse de
`win_postprocess` dans les 8 octets de `postprocess`. `volatile` dans
`ctx_run()` garantit que la valeur corrompue est bien relue.

```sh
./build/heifd --version
nm -n build/heifd | grep win_postprocess
```

</details>

---

<details>
<summary><b>Indice 7 — Ne cassez pas <code>free()</code></b></summary>

Les 16 premiers octets débordés sont l'en-tête du chunk de `ctx`. En mode
service ils ne servent pas, mais en mode `--file` le contexte est libéré
juste après :

* `prev_size` doit valoir `0` ;
* `size` doit valoir `0x41` (`malloc(48)` → chunk de 64, `PREV_INUSE`).

Sinon : `free(): invalid size`, et pas de flag.

</details>

---

<details>
<summary><b>Indice 8 — Assembler le fichier</b></summary>

`tools/mhifgen.py` fait tout :

```sh
python3 tools/mhifgen.py poc poc.mhif --win 0x4053a0
python3 tools/mhifgen.py inspect poc.mhif
python3 exploit/exploit.py --local --verbose
```

Si vous préférez le faire à la main : partez du fichier du challenge
(`dx = -11`, canvas 128×8×3, overlay 160×8×3, alpha 1280 octets à 255) et
remplacez les octets `6985 + i` selon le tableau de
[`04-exploitation.md`](04-exploitation.md#4-construire-les-33-octets).

</details>

---

<details>
<summary><b>Indice 9 — Si ça ne marche pas</b></summary>

Checklist :

* le fichier fait-il bien 8328 octets ?
* `dx` vaut-il −11, `blend` 1, l'alpha est-il présent ?
* `magic` vaut-il toujours `4F 56 4C 59` ?
* l'adresse dans `postprocess` est-elle celle **du binaire serveur** ?
* `--selftest` dit-il `ctx - base = 3088` (glibc) ?
* en local, le serveur est-il lancé depuis la racine du dépôt (pour trouver
  `flag.txt`) ?

Solution complète : [`../solutions/WRITEUP.md`](../solutions/WRITEUP.md).
</details>
