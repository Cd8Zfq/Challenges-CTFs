# 03 — Le format MHIF et le protocole

`MHIF` (*Mini HEIF*) est un conteneur jouet qui ne conserve que la
sémantique nécessaire pour reproduire le bug d'overlay : un item primaire
`iovl`, deux images, un offset signé et un plan alpha optionnel. Ce n'est
**pas** de l'ISO BMFF et aucun fichier `.heic` réel n'est accepté.

Tout est en petit-boutiste (`little endian`).

## 1. En-tête (16 octets)

| Offset | Taille | Champ | Valeur |
| --- | --- | --- | --- |
| 0 | 4 | `magic` | `"MHIF"` (`4D 48 49 46`) |
| 4 | 2 | `version` | `1` |
| 6 | 2 | `flags` | `0` (réservé) |
| 8 | 4 | `item_count` | `1 … 64` |
| 12 | 4 | `reserved` | `0` |

## 2. Records d'items (40 octets chacun)

Les records suivent immédiatement l'en-tête, dans l'ordre du fichier.

| Offset | Taille | Champ | Signification |
| --- | --- | --- | --- |
| 0 | 2 | `id` | identifiant unique |
| 2 | 1 | `kind` | `1` = image, `2` = IOVL |
| 3 | 1 | `channels` | `1`, `3` ou `4` (image seulement) |
| 4 | 2 | `width` | largeur |
| 6 | 2 | `height` | hauteur |
| 8 | 4 | `data_offset` | offset absolu du plan principal |
| 12 | 4 | `data_size` | `width * height * channels` |
| 16 | 4 | `alpha_offset` | offset absolu du plan alpha (0 si absent) |
| 20 | 4 | `alpha_size` | `width * height`, ou 0 |
| 24 | 2 | `base_id` | IOVL : image de fond |
| 26 | 2 | `overlay_id` | IOVL : image incrustée |
| 28 | 2 | `dx` | IOVL : décalage horizontal **signé** (i16) |
| 30 | 2 | `dy` | IOVL : décalage vertical **signé** (i16) |
| 32 | 1 | `blend` | `0` = opaque, `1` = alpha |
| 33 | 7 | `reserved` | zéro |

Les payloads (pixels, plans alpha) sont placés après la table, à des offsets
absolus choisis par l'encodeur. Ils peuvent être dans n'importe quel ordre ;
le parseur ne vérifie pas les chevauchements.

## 3. Règles de validation

`mhif_parse()` (`src/mhif.c`) rejette un fichier si :

* la taille est inférieure à 16 octets, le magic ou la version sont faux ;
* `item_count` vaut 0 ou dépasse 64, ou la table dépasse la taille du
  fichier ;
* un `kind` n'est pas 1 ou 2, un `blend` inconnu (≠ 0/1) ;
* deux items partagent le même `id` ;
* `channels` n'est pas 1, 3 ou 4 ;
* une dimension vaut 0 ou dépasse 4096, ou `width*height > 16 M` ;
* `data_size != width * height * channels` ;
* un payload sort du fichier ;
* `alpha_size != 0` et `alpha_size != width * height` ;
* l'item primaire (id **1**) est absent ou n'est pas un IOVL ;
* `base_id`/`overlay_id` ne référencent pas des items image existants ;
* le canvas et l'overlay n'ont pas le même nombre de canaux ;
* `blend == 1` mais aucun plan alpha n'est fourni.

Toute erreur renvoie un message lisible (affiché par `--file` sur stderr, ou
renvoyé par le service avec le statut `2`).

## 4. Fichier d'exemple

`tools/mhifgen.py sample out.mhif` produit un fichier bénin :

| Élément | Offset | Taille |
| --- | --- | --- |
| en-tête | 0 | 16 |
| 3 records | 16 | 120 |
| canvas 24×16×3 | 136 | 1152 |
| overlay 8×8×3 | 1288 | 192 |
| alpha 8×8 | 1480 | 64 |
| **total** | | **1544** |

```
$ python3 tools/mhifgen.py inspect sample.mhif
magic=b'MHIF' version=1 flags=0 items=3 reserved=0
[0] id=1 kind=2 24x16x0 data=(0,0) alpha=(0,0) base=2 overlay=3 dx=6 dy=4 blend=1
[1] id=2 kind=1 24x16x3 data=(136,1152) alpha=(0,0) base=0 overlay=0 dx=0 dy=0 blend=0
[2] id=3 kind=1 8x8x3 data=(1288,192) alpha=(1480,64) base=0 overlay=0 dx=0 dy=0 blend=0
```

L'item `iovl` (id 1) dessine l'overlay 8×8 à `(6, 4)` avec un alpha de 160,
sur un canvas dégradé. Le résultat est écrit en PAM (`P7`, RGB).

## 5. Fichier du challenge

L'instance du challenge fixe la géométrie suivante (constantes de
`tools/mhifgen.py`, `include/decoder.h` et `src/main.c`) :

| Item | Géométrie | Rôle |
| --- | --- | --- |
| id 1, IOVL | 128×8 | `dx = -11`, `dy = 0`, `blend = 1` |
| id 2, image | 128×8×3 | canvas, 3072 octets |
| id 3, image | 160×8×3 | overlay, 3840 octets + alpha 1280 octets |

```
$ python3 tools/mhifgen.py poc poc.mhif --win 0x401234
[0] id=1 kind=2 128x8x0 ... dx=-11 dy=0 blend=1
[1] id=2 kind=1 128x8x3 data=(136,3072)   alpha=(0,0)
[2] id=3 kind=1 160x8x3 data=(3208,3840)  alpha=(7048,1280)
```

Taille totale : `16 + 120 + 3072 + 3840 + 1280 = 8328` octets.

## 6. Protocole du service

```
client -> serveur   u32 longueur | longueur octets de MHIF
serveur -> client   u32 statut   | u32 longueur | payload
```

* `longueur` doit être dans `1 … 64 Mio` ;
* `statut 0` : succès, le payload est une image PAM complète
  (`P7\n…ENDHDR\n` suivi des pixels) ;
* `statut 1` : erreur de framing (le serveur ferme ensuite) ;
* `statut 2` : erreur de parsing/décodage, le payload est un message texte ;
* le serveur traite au plus `512` requêtes puis s'arrête.

Le serveur ne libère volontairement **pas** les buffers décodés : chaque
requête se comporte comme un allocateur bump et le heap reste déterministe.
Cela ne change rien à la sémantique du bug, mais rend l'exploit fiable.

Côté pratique, `exploit/exploit.py` encapsule ce protocole :

```python
io.sendall(struct.pack("<I", len(payload)))
io.sendall(payload)
status, length = struct.unpack("<II", io.recvn(8))
data = io.recvn(length)
```

## 7. Outils

```sh
python3 tools/mhifgen.py sample  out.mhif       # fichier bénin
python3 tools/mhifgen.py inspect in.mhif        # dump des records
python3 tools/mhifgen.py poc     poc.mhif --win 0x401234 [--dx -11]
```

`poc` construit l'overlay de façon à ce que les 33 octets débordés forment
exactement le payload voulu (voir [`04-exploitation.md`](04-exploitation.md)).

## 8. Décodage en PAM

```
P7
WIDTH 128
HEIGHT 8
DEPTH 3
MAXVAL 255
TUPLTYPE RGB
ENDHDR
<128*8*3 octets RGB>
```

`DEPTH 1` donne `TUPLTYPE GRAYSCALE`, `DEPTH 4` donne `RGB_ALPHA`. Le flag,
une fois le détournement réussi, est copié au début du corps de l'image :
un simple `strings`/regex sur la réponse suffit à le récupérer.
