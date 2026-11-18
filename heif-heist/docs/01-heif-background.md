# 01 — Contexte : HEIF, les items dérivés et le compositeur d'overlay

## 1. HEIF n'est pas un format d'image, c'est un conteneur

Un fichier `.heic` produit par un iPhone est un fichier ISO BMFF (`ftyp`,
`meta`, `mdat`, …) qui contient **plusieurs images**. La vidéo le compare à
une archive : il y a l'image principale, une vignette, parfois une image de
gain map HDR, une depth map, etc. Un `.heic` de démonstration peut contenir
une dizaine d'images.

Chaque image est un **item**. Un item a :

* un identifiant (`item_ID`) ;
* un type (`hvc1`, `grid`, `iovl`, `iden`, …) ;
* éventuellement des données dans `mdat` ;
* éventuellement des propriétés (`ispe` pour la taille, `pixi` pour les
  canaux, `auxC`/`auxl` pour une image auxiliaire comme l'alpha, `irot`…).

Certains types sont **dérivés** : ils ne stockent pas de pixels, ils
décrivent comment en fabriquer à partir d'autres items.

| Type | Rôle |
| --- | --- |
| `grid` | assemble une grille de tuiles (le classique des photos HEIC) |
| `iden` | identité (recopie un item) |
| `iovl` | **image overlay** : dessine un item sur un autre à un offset |

C'est `iovl` qui nous intéresse.

## 2. L'item `iovl`

La spécification HEIF décrit `iovl` avec :

* `canvas_width`, `canvas_height`, `output_channels` ;
* une liste d'items « de fond » et une liste d'items « overlay » ;
* pour chaque overlay, un décalage horizontal et vertical (`dx`, `dy`) en
  pixels, signés ;
* un mode de composition : `0` = remplacer (opaque), `1` = alpha-blend.

Dans `libheif`, l'item est décodé en un `HeifPixelImage`, puis composité par
`HeifPixelImage::overlay()` — c'est cette méthode que la vidéo analyse et
que ce challenge reproduit dans `src/overlay.c`.

Le cas alpha est celui des images avec transparence : l'overlay possède un
plan auxiliaire 8 bits (`alpha`), une valeur par pixel. La composition se
fait pixel par pixel :

```
dst = (src * a + dst * (255 - a)) / 255
```

Avec `a = 255`, le pixel source est recopié exactement ; avec `a = 0`, le
fond est conservé.

## 3. Où le bug se situe

`overlay()` doit d'abord calculer le **rectangle de recouvrement** entre le
canvas et l'overlay décalé. Pour un décalage négatif, une partie de
l'overlay est hors canvas à gauche (ou en haut) ; pour un décalage positif
trop grand, elle est hors canvas à droite (ou en bas).

Le code vulnérable mélange :

1. une normalisation de l'origine (`in_x0 = -dx`, `out_x0 = 0`) ;
2. un clipping de la largeur utilisant `dx` **après** la normalisation,
   avec une comparaison effectuée en `uint32_t`.

Résultat : au lieu de réduire `in_w`, le clip l'**agrandit**
(`in_w = out_w - dx` avec `dx < 0`). La boucle alpha écrit ensuite à
`out_x0 + x` alors que `x` commence déjà à `in_x0` : les `|dx|` dernières
colonnes débordent de la ligne, et sur la dernière ligne elles débordent du
**buffer**.

Détail complet et arithmétique exacte : [`02-vulnerability.md`](02-vulnerability.md).

## 4. La chaîne réelle (pourquoi c'est intéressant)

L'article Hacktron et la vidéo racontent la même histoire :

1. un forum Discourse permet d'**uploader une image sans être authentifié**
   (avatar, bannière, image de profil…) ;
2. Discourse passe les images à ImageMagick (`magick`), qui délègue les
   HEIC à `libheif` (via libheif/heic delegate) ;
3. un fichier HEIC malveillant déclenche le heap overflow dans le décodeur ;
4. l'overflow mène à une lecture/écriture hors bornes, puis à une exécution
   de code dans le conteneur Discourse ;
5. les chercheurs ont ensuite enchaîné avec une faiblesse du SSO OpenAI pour
   atteindre des comptes internes.

Le bug `libheif` a été corrigé upstream le **5 mai 2025** par le commit
`85e21ad44eba931314337300a2376b8d28f085ae`
(« simplify overlay overlap area computation »). Le message de commit est
anodin, **aucune CVE n'a été attribuée**, et Debian n'a publié
`DSA-6417-1` que le **8 août 2026** (`libheif` 1.19.7/1.19.8). C'est
exactement le genre de fenêtre que la chaîne d'exploitation a utilisée.

## 5. Ce que le challenge conserve — et ce qu'il simplifie

Conservé :

* la sémantique `iovl` (canvas, overlay, `dx`, `dy`, alpha 8 bits) ;
* **la logique du bug**, à l'identique : même ordre de clipping, même
  comparaison `uint32_t`, même boucle alpha non normalisée ;
* les deux chemins de composition (opaque `memcpy` vs alpha par pixel),
  parce que seul le chemin alpha est vulnérable ;
* un objet victime adjacent dans le heap, alloué juste après le canvas.

Simplifié :

* le conteneur est `MHIF` (16 octets d'en-tête + records de 40 octets), pas
  de l'ISO BMFF ;
* pas de HEVC : les pixels sont stockés bruts ;
* pas de gestion de plusieurs overlays ni de `grid` ;
* le binaire est non-PIE pour que la cible du détournement soit à une
  adresse fixe.

Ces simplifications ne changent pas le raisonnement d'exploitation : il faut
comprendre la géométrie du recouvrement, la taille exacte du débordement, et
l'ordre des allocations.

## 6. Pour aller plus loin

* Transcription complète : [`sources/video-transcript.md`](sources/video-transcript.md)
* Résumé de l'article : [`sources/article-hacking-openai.md`](sources/article-hacking-openai.md)
* Le bug ligne par ligne : [`02-vulnerability.md`](02-vulnerability.md)
