# HEIF Heist — heap overflow dans le chemin alpha d'IOVL

Challenge pwn x86-64 autour d'un vrai bug de `libheif`
(`HeifPixelImage::overlay()`), celui de la chaîne « hacking OpenAI via
Discourse ». Le service est un convertisseur d'images : il accepte un
conteneur **MHIF** (une version pédagogique et simplifiée de HEIF/ISOBMFF),
composite un overlay sur un canvas et renvoie une image PAM. Un seul fichier
bien forgé déplace le callback de post-traitement du contexte de décodage
vers `win_postprocess()` et imprime le flag.

Flag : `GCDxGLORY{h34p_0v3rfl0w_1n_h31f_10v1_0v3rly}`

```
src/      mhif.c overlay.c decoder.c postprocess.c server.c main.c + headers,
          mhifgen.py (constructeur/inspecteur MHIF), Makefile
deploy/   challenge.yml (CTFd/ctfcli), Dockerfile, docker-compose.yml,
          run.sh, flag.txt, mhif.h + sample.mhif (handout joueur)
solve/    exploit.py (exploit de référence)
WRITEUP.md  solution complète
```

## Le bug

`libheif` clippe un overlay dérivé « dessiner B sur A en (dx, dy), avec un
plan alpha 8 bits ». Le code mélange un offset **signé** et des largeurs
**non signées** :

```c
if (dx < 0) { in_x0 = -dx; out_x0 = 0; in_w -= in_x0; }   /* in_x0 = 11, in_w = 149 */
if ((uint32_t)dx + in_w > out_w)       /* -11 + 149 == 138 > 128 */
  in_w = out_w - (uint32_t)dx;         /* 128 - (-11) == 139, pas 128 */
```

La boucle alpha écrit ensuite les colonnes `out_x0 + x` pour `x ∈ [11, 139)`,
soit **11 colonnes au-delà** du canvas. Sur l'instance (`dx = -11`,
`bpp = 3`) → **33 octets de heap overflow** sur la dernière ligne. Le chemin
**opaque** (`blend = 0`) copie exactement une ligne via `memcpy` borné : il
est sain. Seul un fichier avec **plan alpha** (`blend = 1`) déclenche le bug.

Correctif upstream : commit `85e21ad44eba931314337300a2376b8d28f085ae`
(2025-05-05, **sans CVE**) ; Debian `DSA-6417-1` le 2026-08-08.

Sources d'inspiration :
- LiveOverflow, *How an Image Causes a Heap Buffer Overflow // libheif* — <https://www.youtube.com/watch?v=IsQ-OuoxlUk>
- Hacktron, *Hacking OpenAI* — <https://www.hacktron.ai/blog/hacking-openai>

## La victime (tas)

```c
base.data = malloc(3072);   /* canvas      -> chunk 3088 o */
ctx       = malloc(48);     /* overlay_ctx -> chunk 64 o   */
```

Sous glibc, `ctx` démarre à `base + 3088`. Les 33 octets débordés couvrent
`base+3072 … base+3104`, c.-à-d. l'en-tête de chunk de `ctx` puis :

```c
typedef struct { uint32_t magic; uint32_t flags;
                 void (*postprocess)(uint8_t*, size_t); char label[32]; } overlay_ctx;
```

En gardant `magic` et en écrasant `postprocess` par `win_postprocess`, le
décodeur appelle la cible : `ctx->postprocess(canvas, len)`.

## Format MHIF (résumé)

Little endian, en-tête 16 o, puis des records de 40 o, puis les payloads.
En-tête : `"MHIF"`, `version=1`, `flags`, `item_count`, `reserved`. Chaque
record : `id, kind(1=image/2=IOVL), channels, width, height, data_offset,
data_size, alpha_offset, alpha_size, base_id, overlay_id, dx, dy, blend,
reserved[7]`. Instance : IOVL 128×8 (`dx=-11`, alpha), canvas 128×8×3,
overlay 160×8×3 + plan alpha. Fichier total : **8328 octets**.
Détails et outil : `src/mhifgen.py` (sous-commandes `sample`, `poc`, `inspect`).

## Protocole

```
client -> serveur   u32 longueur (LE) | MHIF
serveur -> client   u32 statut | u32 longueur | payload (PAM si statut 0)
```

## Build / run

```sh
make -C src                                   # produit src/heifd
./src/heifd --version                         # affiche win_postprocess
python3 solve/exploit.py --local --verbose

cd deploy && docker compose up --build        # service tcp/1337
python3 solve/exploit.py --remote 127.0.0.1:1337
```

Handout CTFd (dans `deploy/`) : `make -C ../src && cp ../src/heifd .`
(`mhif.h` et `sample.mhif` y sont déjà), puis `ctf challenge install`.

## Notes

* Layout de tas = glibc (`malloc(3072)`→3088, `malloc(48)`→64). `./heifd
  --selftest` le vérifie. Significatif sous Linux/glibc.
* MHIF n'est pas de l'ISO BMFF : il ne garde que la sémantique nécessaire à
  la logique d'overlay. Les vrais `.heic` sont hors scope.
* Binaire non-PIE **volontairement** : `win_postprocess` a une adresse
  absolue stable (simplification pédagogique).
* `flag.txt` est un exemple ; le vrai flag est injecté par la plateforme
  (via `FLAG_PATH`).
