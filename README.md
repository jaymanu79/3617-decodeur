# 3617-decodeur

Déchiffrement et rétro-ingénierie des conteneurs d'images **CRYPTON** utilisés
sur les CD-ROM de magazines « charme » français des années 1990, protégés par
la société **ISICOM/ISHICOM** et déverrouillés à l'époque par un code payant
obtenu sur le Minitel **3617 PCDISK**.

Le décodeur récupère les images **sans aucun code Minitel**. Il gère en
auto-détection les familles de protection rencontrées, y compris le cas réputé
le plus coriace — les conteneurs « faux-clair » — désormais entièrement cassés.

> ⚠️ Projet d'archéologie logicielle / rétro-ingénierie. Ce dépôt ne contient
> **aucun** contenu de CD, aucune image, ni les binaires `DECOD3.EXE` / `Decod4.exe`
> d'ISICOM (sous copyright). Uniquement l'outil et la documentation du format.

---

## Utilisation

```bash
python3 3617-decodeur.py <fichiers...|répertoire> [-o SORTIE] [-r] [--force]
python3 3617-decodeur.py --info <fichiers...|répertoire> [-r]
python3 3617-decodeur.py --xor <octet> <fichiers...|répertoire> [-o SORTIE]
```

- Entrées en **batch** : un ou plusieurs fichiers, un glob shell (`*.cp3`), et/ou
  des répertoires. `-r` / `--recursive` descend dans les sous-dossiers.
- `-o SORTIE` : dossier de sortie (défaut `decode_out`). L'ancienne forme
  `<fichier> <dossier_sortie>` reste acceptée.
- `--info` / `-i` : affiche le type/challenge/clé de chaque fichier, sans écrire.
- `--xor <octet>` : XOR mono-octet **forcé** (clé hexa), pour les fichiers sans
  magique reconnaissable (`code.sys` est de toute façon auto-détecté).
- `--force` / `-f` : écrase les fichiers existants (par défaut, suffixe ` (n)`).

Le cœur du script est autonome (la table T31 de la 3.1 est embarquée). La
récupération des conteneurs **faux-clair** nécessite **NumPy** (`pip install numpy`) ;
tout le reste fonctionne sans dépendance.

---

## Les cas gérés (auto-détection)

| Schéma | Éditeur / année | Clé | État |
|---|---|---|---|
| **CRYPTON 3.0** | ISHICOM 1996 | 14 octets | ✅ cassé (clair connu) |
| **CRYPTON 3.1** | ISICOM 1997 | L variable (10–13) | ✅ cassé (clair connu) |
| **Faux-clair 3.0** | ISHICOM 1996 | 14 octets | ✅ cassé (voir plus bas) |
| **CLAIR** | — | aucune | images déjà en clair |
| **XOR mono-octet** | ancien schéma | 1 octet | ✅ cassé |

---

## Primitive de déchiffrement

### CRYPTON 3.0 (ISHICOM 1996)

Déchiffrement par octet `i` (indexé à partir de 1), avec `r = i mod 14` :

```
clair[i-1] = NOT( ROL( chiffré[i-1] XOR clé[r], 1 ) )
clé[r] = (clé[r] + 1) & 0xFF          # la clé mute à chaque usage
```

- `clé[0]` = longueur du code (14) ; `clé[1..13]` = les 13 caractères du code Minitel.
- Clé réinitialisée **au début de chaque image** et **tous les 16384 octets**.

### CRYPTON 3.1 (ISICOM 1997)

Chiffrement entièrement différent (rétro-ingénierie de `Decod4.exe`, Delphi 1
natif 16 bits). Par octet `i`, avec `k = clé[i mod L]` :

```
b ^= k ;  b = NOT(b) ;  b ^= k ;  b = ROL(b, 1) ;  b = NOT(b) ;  b ^= k
b ^= T31[i mod 31]
clé[i mod L] += 1
```

- `T31` : table de 31 octets extraite du binaire (`DGROUP:0x34A`), embarquée.
- `L` : **longueur du code, variable selon le fichier** (10 à 13), auto-détectée.
- Les **10 premiers caractères du code sont permutés** à la mise en clé selon
  `PERM31 = [10,2,7,5,1,3,9,8,6,4]` (1-indexé).
- Clé réinitialisée par image et tous les 16384 octets, comme en 3.0.

> 3.1 n'est pas « plus solide » que 3.0 : plus de couches, mais chaque opération
> reste inversible et déterministe en position. L'attaque à clair connu marche pareil.

---

## L'attaque à clair connu (conteneurs normaux, pas de code requis)

Toutes les images sont des **BMP 8 bits** (palette 256). L'en-tête BMP contient
une vingtaine d'octets **constants ou prévisibles** (`BM`, `biSize = 40`,
`biPlanes = 1`, `biCompression = 0`, réservés = 0, `bfOffBits = 1078`,
`biBitCount = 8`…). Chaque octet de sortie étant une fonction **inversible** de
(octet chiffré, octet de clé, position) à constantes connues, on remonte la clé
effective de chaque résidu directement depuis l'en-tête — **sans connaître le code
Minitel**. Le code ne servait qu'à *dériver* la clé ; il ne masque jamais la
structure du clair.

---

## « Faux-clair » : en-tête clair, pixels chiffrés — **résolu**

Certains conteneurs (séries `m1009*`, `M1049*`, `g1009*`…) ont leur **en-tête BMP
et leur palette en clair, mais leur corps de pixels chiffré** (CRYPTON 3.0, clé
réinitialisée au premier pixel et tous les 16384 octets). Comme l'en-tête n'est
pas chiffré, il n'offre aucun couple (chiffré, clair) : l'attaque classique ne
s'applique pas, et de plus les **dimensions sont falsifiées** dans l'en-tête.
On croyait donc ces fichiers irrécupérables sans le vrai code.

Ils le sont désormais, en deux temps : **retrouver les dimensions**, puis
**retrouver le code** pour déchiffrer les pixels.

### 1. Dimensions — ce sont des XOR, pas un calcul

Les dimensions ne sont pas falsifiées au hasard : l'**octet de poids faible** de
`biWidth` et `biHeight` est simplement XORé avec un octet du code Minitel. L'octet
de poids fort et `biSizeImage` restent **corrects** (ce dernier sert de garde-fou :
`pad4(W) × H` doit l'égaler).

```
biWidth_lo  ^= code[2]        # code indexé à partir de 0
biHeight_lo ^= code[6]
```

L'exe d'origine refait exactement ce XOR pour restaurer (`_fc_dims_xor`). Vérifié
**bit-à-bit contre la sortie réelle de `DECOD3.EXE`** (ex. M1049001 → 537×455,
634×447, 943×1400) et cohérent avec `biSizeImage` sur 36+ images.

Conséquence très utile : comme l'octet de poids fort est intact, les 4 images d'un
conteneur **épinglent `code[2]` et `code[6]` sans rien déchiffrer** — chaque image
borne les clés imprimables possibles (`code[2]=biWidth_lo^W_lo`), et l'intersection
des 4 images (qui partagent le code) est en général unique (`_fc_pin_c2c6`).

### 2. Code — lissage ancré, puis repli « cas dur »

Le corps chiffré n'a aucun clair connu. On exploite à la place le fait que l'image
**correcte est lisse** (pixels voisins ≈ semblables via la palette). Pipeline
(`recover_fauxclair_key`) :

1. **Ancrage** : `code[2]`/`code[6]` épinglés par les dimensions (étape 1),
   `cand[0]=14` (octet de longueur). Ces octets sont **fixés**, ce qui impose aussi
   les dimensions exactes.
2. **Lissage** (descente de coordonnées) : pour chaque résidu, on choisit l'octet
   qui rend l'image décodée la plus lisse. Validé par un **checksum** présent dans
   l'en-tête du conteneur (le « gate ») + contrainte ASCII.
3. **Repli « cas dur »** (`_fc_recover_hard`), si le lissage simple se fige dans un
   mauvais optimum (images dont l'objectif de lissage est peu discriminant) :
   - lissage **conjoint sur les 4 images** (code commun → 4× plus de signal) pour
     classer les candidats de chaque octet (jeu de caractères `[0-9A-Z]`) ;
   - **meet-in-the-middle sur le checksum**, qui est **séparable par résidu**
     (`checksum = Σ_r contrib_r(code[r])`), pour le satisfaire *exactement* ;
   - le checksum seul admettant des millions de collisions, on **départage par la
     cohérence de l'image** (la bonne clé décode les 4 images proprement, les
     collisions donnent du bruit).

> Le « gate » (checksum) était la *validation* du code côté éditeur. Ici il devient
> un **oracle** : il confirme une clé candidate et sert de contrainte exacte au
> meet-in-the-middle. Même rôle que le clair connu dans les conteneurs normaux.

Résultat : **26/26** conteneurs faux-clair testés récupérés, code et images, sans
aucun code Minitel.

### Comment l'exe reconnaît un en-tête clair

`DECOD3` (3.0) **et** `Decod4` (3.1) utilisent la **même routine** (segment 11,
offset `0x6037`) : ils lisent le début de l'image et testent `"BM"` (`0x4D42`). Si
c'est déjà `BM`, l'en-tête est clair → ils ne déchiffrent que le corps. Comme les
deux versions partagent ce code, un faux-clair peut être 3.0 ou 3.1 ; le décodeur
lit la signature du conteneur (`_crypton_version`) pour étiqueter la bonne version.

---

## Format du conteneur `.cp3` / `.cpt`

Tout l'en-tête est **en clair** jusqu'aux données chiffrées.

| Offset | Champ | Détail |
|---|---|---|
| `0x00` | Signature | chaîne Pascal `…CRYPTON 3.x (C)ISICOM/ISHICOM …` + `0x1A` |
| `0x64` | Challenge | chaîne Pascal `"PC"` + nom DOS du fichier (ex. `PCHS228000`) |
| `0x74` | **Noms d'images** | 6 emplacements de 13 octets : 12 o. de nom + 1 o. de longueur |
| `0xF6` (246) | **Checksum** (gate) | `uint32` LE : contrôle du code |
| `0xFF` | **Table des tailles** | 6 × `uint32` LE = taille de chaque image (= `bfSize` BMP) |
| `0x139` (313) | Bloc de référence (gate) | 239 o. **chiffrés**, décodés et sommés = checksum |
| `0x228` (552) | **Données** | les N BMP concaténés (chiffrés, faux-clair, ou en clair) |

### Limitations du format

- **Nombre d'images : 1 à 6** (6 emplacements de noms + table de 6 tailles).
- **Noms de fichiers : 12 caractères max**, en clair, `.bmp` (ou `.avi`).
- **Nom du `.cp3` : 8 caractères** (DOS 8.3), car il alimente le challenge `"PC"+nom`.
- **Format imposé : BMP 8 bits** non compressé (`BI_RGB`, palette 256).
- **Granularité du chiffrement : blocs de 16384 octets**, clé réinitialisée par bloc
  et par image.

---

## Le « gate » (bloc de référence / checksum)

Bloc de 239 octets chiffrés (offset 313) + un `uint32` de checksum (offset 246). Le
décodeur d'origine décode le bloc avec le code saisi, en somme les octets, et compare
au checksum pour **valider le code**. Observations :

- **Toujours présent et chiffré**, même dans les conteneurs **clairs** (« en clair »
  ne concerne que les images, jamais le gate).
- **Indépendant de la charge utile** (deux fichiers clairs aux mêmes images ont des
  gates différents).
- **Sur un fichier clair, le code n'est pas appliqué** : l'exe affiche sa boîte
  « 3617 PCDISK », mais n'importe quelle saisie laisse passer les images déjà en
  clair (vérifié en exécutant `DECOD3 v3.02` sous Win98 / DOSBox-X).
- Le checksum seul est **faible** (des millions de collisions) : utile comme oracle,
  insuffisant à lui seul pour fixer une clé — d'où le départage par cohérence d'image.

---

## Notes de rétro-ingénierie

- `Decod4.exe` (3.1) et `DECOD3.EXE` (3.0) sont des applications **Borland** natives
  16 bits (NE). Les algorithmes ont été extraits par désassemblage statique
  (localisation des routines via les chaînes du segment de code, lecture des boucles
  et des mises en clé ; table `T31` lue après décompression des données itérées du
  `DGROUP`) et confirmés par **analyse dynamique sous DOSBox-X / Win98** (exécution
  pas à pas, extraction des BMP réellement produits pour valider dimensions et
  déchiffrement bit-à-bit).
- La routine de dimensions faux-clair (XOR `code[2]`/`code[6]`) a été établie en
  comparant les en-têtes falsifiés aux sorties réelles de l'exe, puis vérifiée sur
  plusieurs conteneurs.
- La sécurité d'ISICOM reposait sur le **secret** (code vendu au 3617) et
  l'**obscurité** (algo caché dans un `.exe`), pas sur de la cryptographie sérieuse.
  Une image en clair suffit (conteneurs normaux) ; et même l'en-tête clair seul, qui
  retire le clair connu, cède à la combinaison lissage + checksum + cohérence.

---

## Outils et sources d'origine (ce qui a permis la rétro-ingénierie)

Cet outil a été reconstruit à partir des **binaires et fichiers d'époque** fournis
par l'utilisateur. Ils ne sont **pas** redistribués ici (copyright de leurs ayants
droit) ; crédits aux auteurs connus :

| Élément | Rôle | Auteur / éditeur |
|---|---|---|
| **`DECOD3.EXE`** | Décodeur CRYPTON **3.0** d'origine, titre « Décodeur d'images et de Vidéos v3.02 © ISICOM 1996 ». Application Windows 16 bits (NE). Référence pour la primitive 3.0 et la routine de dimensions faux-clair. | **ISICOM / ISHICOM** (1996) — programmeur individuel inconnu |
| **`Decod4.exe`** | Décodeur CRYPTON **3.1** d'origine. Application **Borland Delphi 1** (16 bits). Référence pour l'algorithme 3.1 (couches `NOT`/`ROL`/XOR + table T31). | **ISICOM** (1997) — programmeur individuel inconnu |
| **`BOLE16D.DLL`** | DLL de support (OLE 16 bits) livrée avec le décodeur. | **Borland International** (runtime) |
| **Conteneurs `.CP3` d'exemple** | Fichiers de test, tirés de CD-ROM de magazines (« Hacker CD », « PC Pirate », « L'Encyclopédie des utilitaires PC »…). | éditeurs des CD-ROM respectifs ; chiffrement par **ISICOM/ISHICOM** |

Les noms « CRYPTON », « ISICOM » et « ISHICOM » apparaissent dans la signature en
clair de chaque conteneur ; les années (1996 pour la 3.0, 1997 pour la 3.1) et le
titre de `DECOD3.EXE` ont été lus dans les binaires / à l'exécution sous DOSBox-X.
Les auteurs individuels (programmeurs) ne sont pas identifiés.

---

## Travaux antérieurs de la communauté

Ces protections avaient déjà été explorées. Fil de référence :
**« 3617 pr0n dcoder »**, forum.abandonware.org / abandonware-magazines.org —
<https://forum.abandonware.org/viewtopic.php?t=12136>. Ce que chaque outil faisait
**réellement** (d'après la lecture de leurs sources) :

| Outil (auteur) | Méthode réelle | Portée |
|---|---|---|
| **3617 pr0n Dcoder** — Xylitol, asm | XOR **mono-octet fixe `0xA5`** sur les `*.jpg` d'un dossier | JPEG en XOR 0xA5 (le cas le plus simple) |
| **DCODE** — QBasic | XOR mono-octet, **clé déduite du 1er octet** (`octet ^ 0xFF`, SOI JPEG) | JPEG en XOR mono-octet |
| **Codes CPT+CP3** — XavSnap, VB5 | XOR **répétitif ~10 octets**, clé par **clair connu de l'en-tête BMP** + extraction du code | variante à **XOR répétitif simple** (`.cpt` / vieux `.cp3`) |
| **MISC H.-S. n°6 (2012)** — article, code C **bogué** | **clair connu `"IMAGES"`** dans le *gate* → bruteforce du code | CRYPTON **3.1** (récupération du code) |

L'article MISC vaut surtout comme **corroboration indépendante de CRYPTON 3.1** : son
code C utilise exactement la même permutation de clé `{10,2,7,5,1,3,9,8,6,4}`
(= `PERM31`), une table « dure » de **31 octets** (= `T31`), et montre que le *gate*
décode vers `"IMAGES…"` en 3.1 (un clair connu que ce dépôt n'utilise pas — en 3.0
le *gate* est aléatoire, d'où l'attaque par cohérence pour les faux-clair).

> Autrement dit, **aucun** de ces outils ne traitait la vraie primitive CRYPTON
> **3.0** (`NOT(ROL(x^clé,1))` + clé mutante sur 14 octets ; les outils communautaires
> font du XOR simple), ni la **3.1** de façon fonctionnelle (code MISC bogué), ni le
> cas **faux-clair**. L'apport propre de ce dépôt : un décodeur **unifié** à clair
> connu sur l'en-tête BMP (sans code Minitel, 3.0 **et** 3.1), et la **résolution
> complète des faux-clair** (routine XOR des dimensions, épinglage `code[2]`/`code[6]`,
> récupération du code par lissage conjoint + meet-in-the-middle sur le checksum).

---

## Avertissement

Outil fourni à des fins d'**archivage, d'étude et d'interopérabilité** avec des
supports obsolètes. Il ne reproduit ni le logiciel protégé ni aucune œuvre : il ne
fait que lire des fichiers que l'utilisateur possède déjà. Respectez le droit
applicable à vos propres supports.
