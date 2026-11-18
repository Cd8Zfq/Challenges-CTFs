# HEIF Heist

Un service de conversion d'images accepte des fichiers `MHIF`, un conteneur
minimal inspiré de HEIF : une image de fond, une image « overlay » et un
plan alpha. Il renvoie une image PAM (`P7`) composée.

Le décodeur contient une faille de corruption mémoire. À vous de fabriquer
un fichier qui la transforme en quelque chose d'exploitable, puis de faire
en sorte que le service vous révèle le flag.

## Ce que vous avez

| Fichier | Description |
| --- | --- |
| `heifd` | le binaire du service (ELF x86-64, non strippé) |
| `mhif.h` | la description complète du format MHIF |
| `sample.mhif` | un fichier valide, à décoder pour comprendre le pipeline |

## Le service

Protocole binaire sur TCP, en petit-boutiste :

```
client -> serveur : u32 longueur | longueur octets de fichier MHIF
serveur -> client : u32 statut   | u32 longueur | payload
```

* `statut 0` : succès, le payload est une image PAM complète ;
* `statut 1` : erreur de framing ;
* `statut 2` : fichier invalide, le payload est un message d'erreur.

Exemple de client minimal :

```python
import socket, struct
data = open("sample.mhif", "rb").read()
s = socket.create_connection(("HOST", 1337))
s.sendall(struct.pack("<I", len(data)) + data)
status, length = struct.unpack("<II", s.recv(8))
pam = b""
while len(pam) < length:
    pam += s.recv(length - len(pam))
open("out.pam", "wb").write(pam)
```

## En local

Le binaire sait aussi travailler sur des fichiers, ce qui évite de passer
par le réseau pendant le développement :

```sh
./heifd --file sample.mhif out.pam    # décode un fichier
./heifd --version                     # version + adresses utiles
./heifd --serve                       # protocole sur stdin/stdout
```

## Objectif

Faire exécuter au décodeur la fonction qui lit le flag et l'écrit dans
l'image renvoyée. Le flag a la forme `GCDxGLORY{...}` et apparaît alors en clair
dans la réponse.

Indices :

* le binaire est non-PIE, ses adresses sont stables ;
* `nm`, `objdump` et `gdb` sont vos amis ;
* un fichier valide se décode ; un fichier malveillant, non.

Bonne chance.
