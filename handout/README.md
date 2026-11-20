# Handout — fichiers à distribuer aux joueurs

Ce dossier ne contient **que** ce qui doit être donné aux participants (un
sous-dossier par challenge). Aucun **vrai** flag, aucune solution, aucun code
source sensible ici (les `flag.txt` présents sont des leurres, cf. plus bas).
Zippez le sous-dossier voulu et distribuez-le tel quel.

| Challenge  | Fichiers fournis                        | Connexion          |
|------------|-----------------------------------------|--------------------|
| safe32     | `chall`, `vault.enc`                    | `nc <host> <port>` |
| ret2kart   | `ret2kart`, `flag.txt`                  | `nc <host> <port>` |
| heif-heist | `heifd`, `mhif.h`, `sample.mhif`, `flag.txt` | `nc <host> <port>` |

## Points d'attention

- **safe32 / `vault.enc` est un LEURRE.** Il se casse avec rockyou (mdp
  `password`) mais révèle un **faux** flag. Le vrai coffre n'existe que sur le
  serveur et doit être exfiltré après avoir obtenu un shell. Ne **jamais**
  distribuer `safe32/deploy/vault_real.enc`.
- Les binaires `ret2kart` et `heifd` ici sont strictement identiques (même
  md5) à ceux qui tournent dans les conteneurs déployés, et ne contiennent
  **aucun** flag en dur.
- **`flag.txt` leurre (ret2kart, heif-heist).** Chaque binaire lit son flag
  depuis `flag.txt` à l'exécution. Le `flag.txt` fourni dans le handout est un
  **LEURRE** : si le joueur résout en local (ou fait un simple `cat flag.txt`),
  il obtient un faux flag qui l'invite à exploiter le serveur. Le **vrai**
  `flag.txt` n'existe que côté serveur (lu par `win()` / `win_postprocess()`).
  - `ret2kart/flag.txt`   → `GCDxGLORY{f4k3_fl4g_r2k_pwn_th3_r3m0t3}`
  - `heif-heist/flag.txt` → `GCDxGLORY{f4k3_fl4g_h31f_pwn_th3_r3m0t3}`
- Ne pas joindre les dossiers `src/`, `solve/`, `WRITEUP.md`, les `flag.txt` de
  `deploy/` (vrais flags), ni `make_flag.py`.

## À NE PAS distribuer (rappel)

- `safe32/deploy/vault_real.enc` (vrai coffre → vrai flag sans exploiter)
- tout `src/`, `solve/`, `exploit.py`, `WRITEUP.md`, `*/deploy/flag.txt`
- `safe32/vault/make_flag.py` (contient le vrai flag)
