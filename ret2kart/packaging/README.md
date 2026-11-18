# ret2kart

Jumpio est de retour sur la piste. Aidez-le à terminer premier, puis à
ouvrir le coffre du château.

Le service lance un petit jeu de course :

* choisissez un power-up ;
* donnez-lui un nom ;
* suivez les sept virages ;
* prenez (ou non) le raccourci.

Le jeu contient deux failles. À vous de les enchaîner pour faire exécuter
la fonction qui lit le flag. Le flag a la forme `GCDxGLORY{...}` et apparaît
directement sur la sortie du service.

## Ce que vous avez

| Fichier | Description |
| --- | --- |
| `ret2kart` | le binaire du service (ELF x86-64, non strippé) |

## Connexion

```sh
nc HOST 1337
```

Exemple :

```console
$ nc HOST 1337
==================================================
        S U P E R   J U M P I O   K A R T
              ret2win edition
==================================================

[!] Choose power up:

1. Banana peel
2. Rocket
3. Mushroom
4. Other

> 4
[!] Enter name for your Power-Up: banana
[!] You start the race with: banana
...
```

## En local

```sh
chmod +x ret2kart
./ret2kart
```

Le binaire est non-PIE : les adresses des fonctions sont stables. Il est
compilé avec un canary, NX et Full RELRO.

## Pistes

* Le nom du power-up est affiché par `printf`. Que se passe-t-il avec
  `%p` ?
* Les sept virages doivent être suivis dans l'ordre.
* La dernière question est suivie d'une lecture un peu trop généreuse.
* `nm`, `objdump`, `readelf` et `gdb` sont disponibles.
* Une fonction jamais appelée lit le flag.

Bonne course.
