# Hacking OpenAI — notes de lecture

- **Source :** <https://www.hacktron.ai/blog/hacking-openai>
- **Auteurs :** Harsh Jaiswal (`rootxharsh`), Mohan Pedhapati (`s1r1us`), Rahul Maini (`iamnoooob`) — Hacktron
- **Publication :** 13 septembre 2026
- **Sujet :** chaîne d'exploitation `libheif` → Discourse → SSO OpenAI → comptes ChatGPT/Codex

> Ce document est un **résumé technique structuré** de l'article, avec les chiffres et les
> enchaînements qui ont servi à concevoir le challenge. Il ne remplace pas la lecture de
> l'article original.

---

## 1. La chaîne en un coup d'œil

```
libheif (décodeur HEIC/HEIF)
        │  heap buffer overflow → OOB R/W → RCE
        ▼
ImageMagick (`magick`) appelé par Discourse pour convertir les HEIC
        │  upload d'image non authentifié
        ▼
Forum Discourse de OpenAI (community.openai.com)  ── compromis ──┐
                                                                  │
        SSO « Sign in with OpenAI » (auth.openai.com) ◄────────────┘
        │  mauvaise configuration d'identité
        ▼
Comptes ChatGPT / Codex des employés
        │  connecteurs (GitHub, Slack, e-mail…)
        ▼
Dépôts internes OpenAI (monorepo `openai/openai`)
```

Deux vulnérabilités distinctes sont chaînées :

1. **RCE pré-authentification** dans le traitement d'images du forum, via un
   **heap buffer overflow dans `libheif`** (décodage HEIC).
2. **Défaut d'identité SSO** côté OpenAI : la compromission d'un service tiers utilisant
   « Sign in with OpenAI » permet de récupérer l'identité OpenAI de la victime, donc ses
   comptes ChatGPT et Codex.

## 2. Chronologie

| Date (2026) | Événement |
|---|---|
| 23 juillet | Revue du pipeline d'upload de Discourse ; chemin HEIC → ImageMagick → `libheif` identifié. |
| 24 juillet | Exploit de code exécution fonctionnel avec ASLR **désactivée** (Opus 4.8). |
| 25 juillet, 06:00 UTC | Exploit local fiable avec ASLR **activée** (Opus 5), portage x86-64 + `jemalloc`. |
| 25 juillet, 10:00 UTC | RCE sur l'instance Discourse Cloud, puis sur `community.openai.com`. |
| 25 juillet, 13:30–15:30 UTC | Prise de contrôle d'un compte employé, PR anodine dans le monorepo interne, arrêt des tests. |
| 25 juillet, 22:49 UTC | OpenAI confirme le correctif (~14 h après le rapport). |
| 27 juillet | Discourse publie un correctif + sandbox d'ImageMagick. |
| 28 juillet | Avis de sécurité `GHSA-vhm9-85gw-x335`. |
| 1er septembre | Prime OpenAI de **6 500 $**, rapport clos. |

## 3. Le bug `libheif`

### Contexte : HEIF n'est pas une image

Un fichier HEIF/HEIC est un **conteneur** (ISO BMFF) :

- une **image primaire** peut être une **image dérivée** (`derived image`) ;
- types dérivés : `grid` (mosaïque de tuiles) et **`iovl`** (image overlay) ;
- `iovl` place une ou plusieurs images à des offsets arbitraires, avec possibilité de
  **fusion alpha**.

C'est ce chemin `iovl` qui mène à `HeifPixelImage::overlay()`.

### Le correctif upstream

Commit `85e21ad44eba931314337300a2376b8d28f085ae`
(« simplify overlay overlap area computation », 5 mai 2025) :

- **avant** : le découpage gauche/haut (`dx < 0`, `dy < 0`) était appliqué **avant** le
  découpage droite/bas ;
- le découpage droite/bas réécrivait `in_w = out_w - dx` (resp. `in_h = out_h - dy`) avec
  un `dx`/`dy` **négatif**, ce qui **agrandissait** la largeur au lieu de la réduire ;
- **après** : calcul de la zone de recouvrement d'abord (`in_w = out_w - dx` avec
  `dx >= 0`), puis normalisation des origines.

Le commit n'a **pas** de CVE et son message ne mentionne pas la sécurité. C'est ce qui a
permis au bug de rester présent dans Debian 12/13 (`libheif` 1.19.7 / 1.19.8) alors que le
correctif upstream existait depuis un an.

### Les deux bugs exploités

Dans la boucle de copie, `x` démarre à `in_x0` (le décalage source dû à `dx < 0`) :

```cpp
// libheif/pixelimage.cc (avant 85e21ad)
for (uint32_t y = in_y0; y < in_h; y++) {
  if (!has_alpha) {
    memcpy(out_p + out_x0 + (out_y0 + y - in_y0) * out_stride,
           in_p + in_x0 + y * in_stride,
           in_w - in_x0);
  } else {
    for (uint32_t x = in_x0; x < in_w; x++) {
      // BUG : x n'est pas normalisé par in_x0 côté destination
      uint8_t* outptr = &out_p[out_x0 + (out_y0 + y - in_y0) * out_stride + x];
      uint8_t in_val    = in_p[in_x0 + y * in_stride + x];
      uint8_t alpha_val = alpha_p[in_x0 + y * in_stride + x];
      *outptr = (uint8_t)((in_val * alpha_val + *outptr * (255 - alpha_val)) / 255);
    }
  }
}
```

- `in_w` a été gonflé par le premier bug (`in_w = out_w - dx = out_w + |dx|`) ;
- la destination écrit à `out_x0 + x` au lieu de `out_x0 + (x - in_x0)` ;
- résultat : **`|dx|` pixels écrits au-delà de la fin du buffer canvas**, à chaque ligne,
  et donc **`|dx| * bpp` octets de heap overflow** au niveau de la dernière ligne.

Le chemin **sans alpha** (`memcpy`) ne permet pas cette écriture hors bornes : la longueur
`in_w - in_x0` retombe exactement sur la largeur du canvas. C'est le chemin **alpha** qui
transforme le bug en write primitif — exactement ce que reproduit ce challenge.

### Pourquoi Debian est resté vulnérable

- `libheif` est une dépendance **transitive** (ImageMagick, lui-même appelé par Discourse).
- Le correctif n'était pas étiqueté « sécurité » → pas de CVE, pas de backport.
- Discourse 12 (Debian 12) embarquait `libheif` 1.19.7 ; Debian 13 encore 1.19.8.
- Debian publie finalement `DSA-6417-1` le 8 août 2026.

## 4. Le chemin Discourse

- Discourse vérifie normalement les images avec **FastImage**.
- FastImage ne gère pas HEIF → Discourse délègue à **ImageMagick** (`magick`).
- `magick` utilise `libheif` pour décoder le HEIC → parseur exposé à un fichier
  utilisateur, **sans authentification**.
- Le Docker de Discourse (Debian 12) embarque `libheif` vulnérable.
- Un simple **upload d'image** suffit : pas de compte, pas d'interaction.

## 5. L'escalade SSO

- Le forum permet « Sign in with OpenAI » via `auth.openai.com`.
- La compromission du forum (donc du flux d'identité) permet de récupérer la session
  OpenAI de n'importe quel utilisateur qui se connecte, employés compris.
- Les comptes ChatGPT/Codex sont connectés à GitHub, Slack, e-mail → rayon d'action
  considérable.
- Preuve d'impact sans lire de code interne : demander au Codex de l'employé d'ouvrir une
  **pull request anodine** dans le monorepo interne.

## 6. Économie de l'exploitation (thèse de l'article)

- Trouver et exploiter le bug : quelques jours d'agent, quelques heures humaines.
- Campagne « HEIF Heist » (Slack, Meta, GitHub Enterprise, Rails, Next.js, Astro, Gatsby…) :
  deux mois, trois chercheurs, **< 3 000 $ de tokens**.
- Les modèles (Opus 4.8 → Opus 5 → GPT-5.6 Sol) ont franchi le cap de l'exploit fiable
  avec ASLR, puis de l'adaptation à un environnement inconnu en 1–2 jours.
- Conclusion : la « sécurité par la complexité » ne protège plus les entreprises
  ordinaires ; il faut considérer l'économie de l'exploitation dans le threat model.

## 7. Recommandations de l'article

1. Mettre à jour `libheif` / `libde265` via le canal sécurité de la distribution.
2. Désactiver le décodage HEIF/AVIF non fiable quand il n'est pas nécessaire.
3. Isoler les pipelines de traitement d'image dans des sandboxes éphémères et durcies
   (Discourse a ajouté un sandbox ImageMagick après l'incident).
4. Restreindre les formats acceptés et les ressources via la politique de sécurité
   d'ImageMagick.

---

## 8. Ce que ce challenge reprend (et ce qu'il simplifie)

| Article / vidéo | Challenge `heif-heist` |
|---|---|
| Conteneur HEIF/ISO BMFF + `iovl` | Conteneur pédagogique `MHIF` (même sémantique : image de base, overlay, `dx`, `dy`, alpha) |
| `HeifPixelImage::overlay()` | `overlay_images()` dans `src/overlay.c`, bug reproduit à l'identique |
| ImageMagick + Discourse + SSO | Service `heifd` qui décode et renvoie une image PAM |
| Exploit complet (ASLR, `jemalloc`, ROP) | Étape 1 : heap overflow → écrasement d'un pointeur de fonction ; pas de PIE pour rester déterministe |
| Prime 6 500 $ | Un flag local |

L'objectif est de comprendre **le bug**, pas de reproduire la chaîne d'exploitation
complète contre OpenAI.
