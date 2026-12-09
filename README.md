# CRYPTON decoder

Déchiffrement et rétro-ingénierie des conteneurs d'images **CRYPTON** utilisés
sur les CD-ROM de magazines « charme » français des années 1990, protégés par
la société **ISICOM/ISHICOM** et déverrouillés à l'époque par un code payant
obtenu sur le Minitel **3617 PCDISK**.

Le décodeur récupère les images **sans aucun code Minitel**, par attaque à
clair connu sur l'en-tête BMP. Il gère en auto-détection les trois familles de
protection rencontrées, plus les fichiers laissés en clair.

> ⚠️ Projet d'archéologie logicielle / rétro-ingénierie. Ce dépôt ne contient
> **aucun** contenu de CD, aucune image, ni le binaire `Decod4.exe` d'ISICOM
> (sous copyright). Uniquement l'outil et la documentation du format.

---

## Utilisation

```bash
python3 crypton_decode.py <fichier.cp3|.cpt> [dossier_sortie] [--force]
python3 crypton_decode.py --info <fichier> [...]
```

- `--info` / `-i` : affiche la version détectée, le challenge, le code reconstruit
  et le nombre d'images, sans rien écrire.
- `--force` / `-f` : écrase les fichiers existants (par défaut, suffixe ` (n)`).

Le script est autonome (aucune dépendance ; la table T31 de la 3.1 est embarquée).

---

## Les quatre cas gérés (auto-détection)

| Schéma | Éditeur / année | Offset données | Clé | Contenu |
|---|---|---|---|---|
| **CRYPTON 3.0** | ISHICOM 1996 | 552 | 14 octets | 1–6 BMP |
| **CRYPTON 3.1** | ISICOM 1997 | 554 | L variable (10–13) | 1–6 BMP |
| **CLAIR** | — | 552 / 554 | aucune | images en clair |
| **XOR mono-octet** | ancien schéma | — | 1 octet | JPEG/BMP isolés |

---

## Algorithmes

### CRYPTON 3.0 (ISHICOM 1996)

Déchiffrement par octet `i` (indexé à partir de 1), avec `r = i mod 14` :

```
clair[i-1] = NOT( ROL( chiffré[i-1] XOR clé[r], 1 ) )
clé[r] = (clé[r] + 1) & 0xFF          # la clé mute à chaque usage
```

- `clé[0]` = longueur du code ; `clé[1..13]` = les 13 caractères du code Minitel.
- Clé réinitialisée **au début de chaque image** et **tous les 16384 octets**.

### CRYPTON 3.1 (ISICOM 1997)

Chiffrement entièrement différent (rétro-ingénierie de `Decod4.exe`, Delphi 1
natif 16 bits). Par octet `i`, avec `k = clé[i mod L]` :

```
b ^= k
b = NOT(b)
b ^= k
b = ROL(b, 1)
b = NOT(b)
b ^= k
b ^= T31[i mod 31]
clé[i mod L] += 1
```

- `T31` : table de 31 octets extraite du binaire (`DGROUP:0x34A`, données itérées
  décompressées). Embarquée dans le script.
- `L` : **longueur du code Minitel, variable selon le fichier** (10 à 13),
  auto-détectée en essayant `L = 8..16`.
- Les **10 premiers caractères du code sont permutés** à la mise en clé, selon
  `PERM31 = [10,2,7,5,1,3,9,8,6,4]` (1-indexé : `clé[pos] = code[PERM31[pos-1]]`).
- Clé réinitialisée par image et tous les 16384 octets, comme en 3.0.

> 3.1 n'est pas « plus solide » que 3.0 : plus de couches (`NOT`/`ROL`/XOR + table),
> mais chaque opération reste inversible et déterministe en position. L'attaque à
> clair connu fonctionne à l'identique.

---

## L'attaque à clair connu (pas de code requis)

Toutes les images sont des **BMP 8 bits** (palette 256). L'en-tête BMP contient
une vingtaine d'octets **constants ou prévisibles** (`BM`, `biSize = 40`,
`biPlanes = 1`, `biCompression = 0`, réservés = 0, `bfOffBits = 1078`,
`biBitCount = 8`…). Comme chaque octet de sortie est une fonction **inversible**
de (octet chiffré, octet de clé, position) à constantes connues, on remonte la
clé effective de chaque résidu directement depuis l'en-tête — **sans connaître
le code Minitel**. Le code ne servait qu'à *dériver* la clé ; il ne masque jamais
la structure du clair.

---

## « Faux clair » : en-tête clair, pixels chiffrés

Certains conteneurs (séries `m1009*`, `M1049*`, `g1009*`…) ont leur **en-tête BMP
et leur palette en clair, mais leur corps de pixels chiffré**. Ils ressortent en
BMP syntaxiquement valides mais **illisibles** (pixels à entropie ≈ 8 bits/octet,
aucune corrélation entre lignes). Indices :

- les pixels sont du bruit ; souvent les champs `W`/`H` de l'en-tête sont brouillés
  (`biSizeImage` ne correspond pas à `W×H`) ;
- **ces fichiers résistent à l'attaque à clair connu** : comme l'en-tête n'est pas
  chiffré, il n'existe aucun couple (chiffré, clair) pour remonter la clé, et le
  corps chiffré n'offre aucun octet connu localisable (pas de bourrage exploitable
  quand la largeur rend le *rowstride* multiple de 4). Ils nécessitent le vrai
  **code Minitel**.

Ironie du format : la configuration qui chiffre *le moins* (en-tête laissé en clair)
est la seule qui tienne face à l'attaque — elle supprime justement le clair connu.
Le décodeur détecte ce cas et le signale (`⚠ FAUX CLAIR`) au lieu de produire du
bruit silencieusement.

### Comment le décodeur d'origine reconnaît un en-tête clair

`DECOD3` (3.0) **et** `Decod4` (3.1) utilisent la **même routine** (segment 11,
offset `0x6037`) : ils lisent le début de l'image et testent

```asm
cmp word [bp-0xe], 0x4D42   ; 0x4D42 = "BM"
je  skip_header_decrypt      ; déjà "BM" -> en-tête clair -> ne pas déchiffrer l'en-tête
call decrypt_header          ; sinon -> en-tête chiffré
```

Un BMP valide commence toujours par `BM` ; des données chiffrées quasiment jamais.
Ce test de 2 octets suffit à décider. **Comme les deux versions partagent ce code,
un faux-clair peut être 3.0 ou 3.1** — le décodeur ici lit la signature du conteneur
(`_crypton_version`) pour étiqueter la bonne version, et signale le faux-clair quelle
que soit la version.

## Format du conteneur `.cp3` / `.cpt`

Tout l'en-tête est **en clair** jusqu'aux données chiffrées.

| Offset | Champ | Détail |
|---|---|---|
| `0x00` | Signature | chaîne Pascal `…CRYPTON 3.x (C)ISICOM/ISHICOM …` + `0x1A` |
| `0x64` | Challenge | chaîne Pascal `"PC"` + nom DOS du fichier (ex. `PCHS228000`) |
| `0x74` | **Noms d'images** | **6 emplacements de 13 octets** : 12 o. de nom + 1 o. de longueur |
| `0xFF` | **Table des tailles** | 6 × `uint32` LE = taille de chaque image (= `bfSize` BMP) |
| `~0x135` | Bloc de référence (gate) | ~239 o. **chiffrés**, contrôle du code |
| `0x228`/`0x22A` | **Données** | les N BMP concaténés (chiffrés ou non) |

### Limitations du format

- **Nombre d'images : 1 à 6.** Six emplacements de noms + table de 6 tailles =
  plafond structurel ; le nombre réel est un champ de l'en-tête (peut valoir 4, 5, 6…).
- **Noms de fichiers : 12 caractères max**, en clair, `.bmp` (ou `.avi`).
- **Nom du `.cp3` : 8 caractères** (DOS 8.3), car il alimente le challenge `"PC"+nom`.
- **Format imposé : BMP 8 bits** non compressé (`BI_RGB`, palette 256).
- **Taille par image : jusqu'à 4 Go** (champ 32 bits) — en pratique, taille du support.
- **Granularité du chiffrement : blocs de 16384 octets**, clé réinitialisée par bloc
  et par image.

---

## Le « gate » (bloc de référence)

Bloc d'environ 239 octets chiffrés, situé juste avant les données. Il sert au
décodeur d'origine à **valider le code** saisi (checksum). Observations :

- Il est **toujours présent et toujours chiffré/aléatoire**, même dans les
  conteneurs **clairs** — « en clair » ne concerne que les images, jamais le gate.
- Il est **indépendant de la charge utile** (deux fichiers clairs aux mêmes images
  ont des gates différents) : c'est un blob de référence autonome.
- **Sur un fichier clair, le code n'est pas appliqué** : le décodeur d'origine
  affiche quand même sa boîte « 3617 PCDISK », mais n'importe quelle saisie laisse
  passer les images déjà en clair (vérifié en exécutant `DECOD3 v3.02` sous Win98).

---

## Notes de rétro-ingénierie

- `Decod4.exe` (le décodeur 3.1) est une application **Delphi 1 / Borland** native
  16 bits (NE). L'algorithme a été extrait par désassemblage statique : localisation
  de la routine de déchiffrement via les chaînes du segment de code, puis lecture de
  la boucle et de la mise en clé ; la table `T31` a été lue après décompression des
  **données itérées** du segment `DGROUP`.
- La sécurité d'ISICOM reposait sur le **secret** (code vendu au 3617) et
  l'**obscurité** (algo caché dans un `.exe`), pas sur de la cryptographie sérieuse.
  Une seule image laissée en clair, et le clair connu suffit à tout ouvrir.

---

## Avertissement

Outil fourni à des fins d'**archivage, d'étude et d'interopérabilité** avec des
supports obsolètes. Il ne reproduit ni le logiciel protégé ni aucune œuvre : il ne
fait que lire des fichiers que l'utilisateur possède déjà. Respectez le droit
applicable à vos propres supports.
