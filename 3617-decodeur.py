#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Décodeur des zones "charme" chiffrées des vieux CD-ROM de magazines (3617 / Minitel).
Rétro-ingénierie complète de DECOD3.EXE (ISICOM/ISHICOM 1996).

Trois familles de protection sont gérées, en auto-détection :

  1. CONTENEUR CRYPTON 3.0 (.cp3 / .cpt — ISHICOM 1996), données à l'offset 552
     - en-tête conteneur, puis N images BMP concaténées
     - chaque image est déchiffrée INDÉPENDAMMENT, par octet i (1-indexé) :
           r = i mod 14
           clair[i-1] = NOT( ROL( chiffré[i-1] XOR clé[r], 1 ) )
           clé[r] = (clé[r] + 1) & 0xFF          # la clé mute à chaque usage
       clé réinitialisée au début de chaque image ET tous les 16384 octets.
       clé[0] = longueur du code ; clé[1..13] = les 13 caractères du code Minitel.
     - le code Minitel n'est PAS nécessaire : la clé se récupère depuis les
       octets constants connus de l'en-tête BMP (toutes les images sont des BMP).

  1bis. CONTENEUR CRYPTON 3.1 (.cp3 — ISICOM 1997), données à l'offset 554
     - même conteneur, chiffrement DIFFÉRENT (rétro-ingénierie de Decod4.exe).
       Par octet i (1-indexé), avec k = clé[i mod L] :
           b ^= k ; b = NOT(b) ; b ^= k ; b = ROL(b,1) ; b = NOT(b) ; b ^= k
           b ^= T31[i mod 31] ; clé[i mod L] += 1
       T31 = table de 31 octets (extraite de Decod4.exe). clé réinit. par image
       et tous les 16384 octets. L = longueur du code Minitel, VARIABLE selon le
       fichier (10 à 13) — auto-détectée. Les 10 premiers caractères du code sont
       permutés (table PERM31) à la mise en clé.
     - code non nécessaire non plus : clé récupérée depuis l'en-tête BMP 8 bits.

  2. XOR MONO-OCTET (ancien schéma : images .jpg/.bmp chiffrées une par une)
     - toute l'image est XORée avec UN seul octet (0xA5 à l'origine).
     - la clé se retrouve par clair connu (FF D8 FF d'un JPEG, 'BM' d'un BMP, ...).
       (équivalent de "3617 pr0n Dcoder" et de DCODE.BAS)

Usage :
    3617-decodeur.py <fichiers...|répertoire> [-o SORTIE] [-r] [--force]
    3617-decodeur.py --info <fichiers...|répertoire> [-r]
    3617-decodeur.py --xor <octet> <fichiers...|répertoire> [-o SORTIE]

    Entrées : un ou plusieurs fichiers, un glob shell (ex. *.cp3), et/ou des
    répertoires (traités en BATCH). Un répertoire est parcouru RÉCURSIVEMENT par
    défaut (--flat pour se limiter à son 1er niveau).
    -o SORTIE  : dossier de sortie (défaut: decode_out). La forme
                 "<entrée> <dossier_sortie>" est aussi acceptée (2 arguments).
    --info     : affiche le type/challenge/clé de chaque fichier, sans décoder.
    --xor <oct>: XOR mono-octet FORCÉ (clé imposée, hexa), pour les fichiers sans
                 magique reconnaissable — ex. code.sys des CD visiocharme (--xor A5).
    --force/-f : écrase les fichiers de sortie déjà présents (sinon suffixe " (1)"…).
"""
import struct, sys, os, time

def rol(x): x&=0xff; return ((x<<1)|(x>>7))&0xff
def ror(x): x&=0xff; return ((x>>1)|(x<<7))&0xff

# ---------------------------------------------------------------------------
# 1) CONTENEUR CRYPTON (.cp3 / .cpt)
# ---------------------------------------------------------------------------
BLOCK=16384
DATA_OFFSET=552          # début des données chiffrées (en-tête conteneur CRYPTON)
REF_LEN=239              # bloc de référence de gate 1, juste avant les données

def crypton_decode_image(cipher, key0):
    out=bytearray(len(cipher))
    for base in range(0,len(cipher),BLOCK):
        key=list(key0)
        for j in range(min(BLOCK,len(cipher)-base)):
            i=j+1; r=i%14; c=key[r]
            out[base+j]=(~rol(cipher[base+j]^c))&0xff
            key[r]=(c+1)&0xff
    return bytes(out)

# Octets constants connus des en-têtes de clair, par type.
# Chaque dict couvre les 14 résidus (position absolue -> valeur claire certaine).
BMP_KNOWN={
    0:0x42,1:0x4D,                     # "BM"
    6:0,7:0,8:0,9:0,                   # bfReserved1/2 = 0
    14:0x28,15:0,16:0,17:0,            # biSize = 40
    20:0,21:0,                         # biWidth octets hauts (< 65536)
    24:0,25:0,                         # biHeight octets hauts (< 65536)
    26:0x01,27:0,                      # biPlanes = 1
    30:0,31:0,32:0,33:0,               # biCompression = 0 (BI_RGB)
}
# AVI/RIFF standard — GABARIT DEVINÉ (en-tête AVI canonique), à valider sur un vrai fichier.
AVI_KNOWN={
    0:0x52,1:0x49,2:0x46,3:0x46,       # "RIFF"
    8:0x41,9:0x56,10:0x49,11:0x20,     # "AVI "
    12:0x4C,13:0x49,14:0x53,15:0x54,   # "LIST"
    20:0x68,21:0x64,22:0x72,23:0x6C,   # "hdrl"
    24:0x61,25:0x76,26:0x69,27:0x68,   # "avih"
    28:0x38,29:0,30:0,31:0,            # taille avih = 56 (0x38)
    88:0x4C,89:0x49,90:0x53,91:0x54,   # "LIST" (strl) -> couvre les résidus 5 et 6
}

# type -> (octets connus, fonction de validation de l'en-tête décodé, taille totale, extension)
FORMATS=[
    ("bmp", BMP_KNOWN,
     lambda h: h[0:2]==b'BM',
     lambda h: struct.unpack_from('<I',h,2)[0],        # bfSize = taille totale
     ".bmp"),
    ("avi", AVI_KNOWN,
     lambda h: h[0:4]==b'RIFF' and h[8:12]==b'AVI ',
     lambda h: struct.unpack_from('<I',h,4)[0]+8,       # RIFF size + 8
     ".avi"),
]

def crypton_recover_key(cipher, known):
    """Récupère les 14 octets de clé initiale depuis les octets constants connus."""
    key=[None]*14
    for p,clear in known.items():
        if p>=len(cipher): return None
        i=p+1; r=i%14; period=(i-1)//14
        key[r]=((cipher[p]^ror((~clear)&0xff))-period)&0xff
    return None if None in key else key

def crypton_split(data):
    """Découpe le flux en éléments successifs (BMP ou AVI).
    Chaque élément est soit EN CLAIR (non chiffré), soit chiffré (clé 14 o. récupérée)."""
    imgs=[]; pos=0
    while pos+54<=len(data):
        matched=False
        for typ,known,is_hdr,total_sz,ext in FORMATS:
            head=data[pos:pos+BLOCK]
            # 1) déjà en clair ?
            if is_hdr(head):
                size=total_sz(head)
                if 54<=size<=len(data)-pos:
                    imgs.append((pos,size,None,typ,ext)); pos+=size; matched=True; break
                continue
            # 2) chiffré : récupérer la clé puis valider l'en-tête décodé
            key=crypton_recover_key(data[pos:pos+96], known)
            if key is None: continue
            dh=crypton_decode_image(head, key)
            if not is_hdr(dh): continue
            size=total_sz(dh)
            if not (54<=size<=len(data)-pos): continue
            imgs.append((pos,size,key,typ,ext)); pos+=size; matched=True; break
        if not matched: break
    return imgs

def crypton_code(key):
    """Les 13 caractères du code Minitel (indices 1..13 de la clé), ou mention si clair."""
    if key is None: return "(images en clair, non chiffrées)"
    return ''.join(chr(key[r]) for r in range(1,14))

def read_header_strings(raw):
    """Extrait les chaînes Pascal de l'en-tête (challenge + noms de fichiers)."""
    o=raw.find(b'\x1a'); o=o+1 if 0<=o<DATA_OFFSET else 58
    strings=[]
    while o < DATA_OFFSET:
        L=raw[o]
        if 3<=L<=32 and all(32<=b<127 for b in raw[o+1:o+1+L]):
            strings.append(raw[o+1:o+1+L].decode('latin1')); o+=1+L
        else: o+=1
    def is_media(s): return s.lower().endswith(('.bmp','.avi'))
    challenge=next((s for s in strings if not is_media(s)), None)
    names=[s for s in strings if is_media(s)]
    return challenge, names

def try_crypton30(raw):
    """Renvoie (liste d'éléments, challenge, noms) si c'est un conteneur CRYPTON 3.0, sinon None."""
    if len(raw) < DATA_OFFSET+54: return None
    data=raw[DATA_OFFSET:]
    imgs=crypton_split(data)
    if not imgs: return None
    challenge,names=read_header_strings(raw)
    out=[]
    for pos,size,key,typ,ext in imgs:
        dec = data[pos:pos+size] if key is None else crypton_decode_image(data[pos:pos+size], key)
        out.append((dec, key, typ, ext))
    return out, challenge, names

def crypton_checksum(raw, key):
    ref=raw[DATA_OFFSET-REF_LEN:DATA_OFFSET]
    return sum(crypton_decode_image(ref,key)) & 0xffff

# ---------------------------------------------------------------------------
# 1bis) CONTENEUR CRYPTON 3.1 (ISICOM 1997) — Decod4.exe
# ---------------------------------------------------------------------------
DATA_OFFSET_31=554
# Table de 31 octets extraite de Decod4.exe (DGROUP:0x34a, données itérées décompressées)
T31=[230,161,47,7,157,21,196,55,10,32,32,32,84,79,32,89,81,68,45,56,48,32,48,55,84,79,32,89,79,85,82]
# Permutation des 10 premiers caractères du code à la mise en clé (1-indexée) :
#   clé[pos] = code[PERM31[pos-1]]   pour pos = 1..10
PERM31=[10,2,7,5,1,3,9,8,6,4]
# En-tête BMP 8 bits (palette 256) : clair connu complet, suffisant pour fixer tous les résidus.
BMP8_KNOWN={0:0x42,1:0x4D,6:0,7:0,8:0,9:0,10:0x36,11:0x04,12:0,13:0,14:0x28,15:0,16:0,17:0,
            20:0,21:0,24:0,25:0,26:0x01,27:0,28:0x08,29:0,30:0,31:0,32:0,33:0}

def crypton31_decode_image(cipher, key0, L):
    out=bytearray(len(cipher))
    for base in range(0,len(cipher),BLOCK):
        key=list(key0)
        for j in range(min(BLOCK,len(cipher)-base)):
            i=j+1; r=i%L; k=key[r]
            b=cipher[base+j]
            b^=k; b=(~b)&0xff; b^=k; b=rol(b); b=(~b)&0xff; b^=k; b^=T31[i%31]
            out[base+j]=b&0xff; key[r]=(k+1)&0xff
    return bytes(out)

def _c31_nuses(i,r,L): return (i//L-1) if r==0 else (i-r)//L

def crypton31_recover_key(cipher, L, known=BMP8_KNOWN):
    """Récupère les L octets de clé initiale (code, 1er car. à l'index 1) depuis l'en-tête connu.
    Renvoie None si incohérent (ce n'est pas un BMP 8 bits chiffré en 3.1 à cet offset/L)."""
    cand={}
    for p,clear in known.items():
        if p>=len(cipher): return None
        i=p+1; r=i%L; n=_c31_nuses(i,r,L)
        s=set()
        for k in range(256):
            b=cipher[p]; b^=k; b=(~b)&0xff; b^=k; b=rol(b); b=(~b)&0xff; b^=k; b^=T31[i%31]
            if (b&0xff)==clear: s.add((k-n)&0xff)
        cand[r]=(cand[r]&s) if r in cand else s
        if not cand[r]: return None
    if any(len(v)!=1 for v in cand.values()) or len(cand)!=L: return None
    return [min(cand[r]) for r in range(L)]

def crypton31_detectL(cipher):
    """Détecte la longueur de code L (10..13, bornes élargies 8..16) sur un en-tête d'image."""
    for L in range(8,17):
        k0=crypton31_recover_key(cipher,L)
        if k0:
            h=crypton31_decode_image(cipher[:54],k0,L)
            W=struct.unpack_from('<i',h,18)[0]; H=struct.unpack_from('<i',h,22)[0]
            off=struct.unpack_from('<I',h,10)[0]
            if h[0:2]==b'BM' and 0<W<=4096 and 0<H<=4096 and off==1078:
                return L,k0
    return None,None

def crypton31_code(key0,L):
    """Reconstruit le code Minitel (permutation inverse). '?' = dernier caractère non utilisé comme clé."""
    code=['?']*L
    for pos in range(1,L):
        v=key0[pos]; ch=chr(v) if 32<=v<127 else '.'
        dst=PERM31[pos-1] if pos<=10 else pos
        if 1<=dst<L: code[dst]=ch
    return ''.join(code[1:])

def try_crypton31(raw):
    """Renvoie (liste d'éléments, challenge, noms) si c'est un conteneur CRYPTON 3.1, sinon None."""
    if len(raw) < DATA_OFFSET_31+54: return None
    data=raw[DATA_OFFSET_31:]
    L,_=crypton31_detectL(data)
    if L is None: return None
    out=[]; pos=0
    while pos+54<=len(data):
        k0=crypton31_recover_key(data[pos:pos+2048],L)
        if k0 is None:                       # dérive éventuelle : retente une détection
            L2,k2=crypton31_detectL(data[pos:])
            if L2 is None: break
            L,k0=L2,k2
        head=crypton31_decode_image(data[pos:pos+64],k0,L)
        if head[0:2]!=b'BM': break
        size=struct.unpack_from('<I',head,2)[0]
        if not (54<=size<=len(data)-pos): break
        dec=crypton31_decode_image(data[pos:pos+size],k0,L)
        out.append((dec, crypton31_code(k0,L), "bmp", ".bmp")); pos+=size
    if not out: return None
    challenge,names=read_header_strings(raw)
    return out, challenge, names

def _crypton_version(raw):
    """Lit la version dans la signature du conteneur (en clair à l'offset 0).
    Les deux décodeurs (DECOD3/Decod4) reconnaissent un en-tête clair par le même
    test « commence par BM » (seg11:0x6037), donc un faux-clair peut être 3.0 OU 3.1.
    La signature tranche : « CRYPTON 3.1 » vs « CRYPTON 3.0 »."""
    sig=raw[1:1+raw[0]] if raw and raw[0]<64 else raw[:64]
    if b"3.1" in sig: return "CRYPTON 3.1"
    if b"3.0" in sig: return "CRYPTON 3.0"
    return None

def try_crypton(raw):
    """Dispatcher : essaie 3.0 puis 3.1. Renvoie (version, éléments, challenge, noms) ou None.
    Chaque élément = (octets_déchiffrés, code_str, type, extension)."""
    r=try_crypton30(raw)
    if r:
        imgs,challenge,names=r
        out=[(dec,crypton_code(key),typ,ext) for dec,key,typ,ext in imgs]
        # Cas clair / faux-clair : le primitive 3.0 n'a pas servi (en-tête déjà clair),
        # donc la version réelle vient de la signature (un faux-clair peut être 3.1).
        version="CRYPTON 3.0"
        if out and all("clair" in e[1].lower() for e in out):
            version=_crypton_version(raw) or version
        return version, out, challenge, names
    r=try_crypton31(raw)
    if r:
        imgs,challenge,names=r
        return "CRYPTON 3.1", imgs, challenge, names
    return None

# ---------------------------------------------------------------------------
# 2) XOR MONO-OCTET (ancien schéma, une image par fichier)
# ---------------------------------------------------------------------------
MAGICS={
    "jpg": bytes([0xFF,0xD8,0xFF]),
    "png": bytes([0x89,0x50,0x4E,0x47,0x0D,0x0A,0x1A,0x0A]),
    "gif": b"GIF8",
    "bmp": b"BM",
    "tif": bytes([0x49,0x49,0x2A,0x00]),
}

def try_monobyte(raw):
    """Renvoie (type, clé, octets déchiffrés) si un XOR mono-octet donne un en-tête connu, sinon None."""
    if not raw: return None
    best=None
    for name,magic in MAGICS.items():
        if len(raw)<len(magic): continue
        k=raw[0]^magic[0]
        if all((raw[i]^k)==magic[i] for i in range(len(magic))):
            if best is None or len(magic)>best[2]:
                best=(name,k,len(magic))
    if not best: return None
    name,k,_=best
    dec=bytes(b^k for b in raw)
    return name,k,dec

# Signature d'un code.sys déchiffré (base des codes d'accès des CD visiocharme) :
# un champ Pascal '06' + longueur '0b' + "CRYPTER2001".
CODESYS_SIG=b"\x06\x0bCRYPTER2001"

def try_codesys(raw):
    """code.sys des CD visiocharme : déduit la clé XOR mono-octet via la signature connue
    CRYPTER2001 en tête (y compris clé 0 = déjà en clair). Renvoie (clé, déchiffré) ou None."""
    if len(raw)<len(CODESYS_SIG): return None
    k=raw[0]^CODESYS_SIG[0]
    if all((raw[i]^k)==CODESYS_SIG[i] for i in range(len(CODESYS_SIG))):
        return k, bytes(b^k for b in raw)
    return None

def parse_codesys(dec):
    """Extrait d'un code.sys DÉCHIFFRÉ la table (dossier, code, nom affiché) et les codes
    isolés (candidats « code maître »). Format : champs Pascal '06'+longueur+chaîne ; la
    table est la 2e occurrence des identifiants de dossier, en triplets id/code/nom.
    Renvoie (entries, solo)."""
    import re
    recs=[]; i=0
    while i < len(dec):
        if dec[i]==0x06 and i+1<len(dec):
            ln=dec[i+1]; s=dec[i+2:i+2+ln]
            if ln>0 and all(32<=c<127 for c in s):
                recs.append((i, s.decode('latin1'))); i+=2+ln; continue
        i+=1
    seen={}; start=None
    for idx,(off,s) in enumerate(recs):
        if re.fullmatch(r'[A-Za-z]{4,6}\d\d', s):
            if s in seen: start=idx; break
            seen[s]=idx
    if start is None: return [], []
    entries=[]; j=start
    while j+1 < len(recs):
        fid=recs[j][1]
        if not re.fullmatch(r'[A-Za-z]{4,6}\d\d', fid): break
        code=recs[j+1][1]
        if not re.fullmatch(r'\d{6,8}', code): break
        nxt=recs[j+2][1] if j+2<len(recs) else fid
        disp=nxt if not re.fullmatch(r'\d{6,8}', nxt) else fid
        entries.append((fid, code, disp)); j += 3 if disp!=fid else 2
    solo=[s for off,s in recs if re.fullmatch(r'\d{6,8}', s) and off < recs[start][0]]
    return entries, solo

# ---------------------------------------------------------------------------
# Front-end
# ---------------------------------------------------------------------------
def _write(outdir, name, data, force):
    """Écrit sans écraser : si le nom existe déjà (et force=False), ajoute ' (1)', ' (2)'…"""
    path=os.path.join(outdir,name)
    if not force and os.path.exists(path):
        stem,ext=os.path.splitext(name); i=1
        while os.path.exists(os.path.join(outdir,f"{stem} ({i}){ext}")): i+=1
        path=os.path.join(outdir,f"{stem} ({i}){ext}")
    with open(path,'wb') as f: f.write(data)
    return os.path.basename(path)

def _pixels_encrypted(bmp):
    """Vrai si les pixels d'un BMP paraissent chiffrés (en-tête clair mais corps
    à haute entropie et sans corrélation entre lignes voisines). Sert à repérer
    les conteneurs « faux clair » : en-tête + palette en clair, pixels chiffrés
    (non récupérables sans le code Minitel, faute de clair connu dans le chiffré)."""
    import math, collections
    try:
        if bmp[:2]!=b'BM': return False
        off=struct.unpack_from('<I',bmp,10)[0]
        W=struct.unpack_from('<i',bmp,18)[0]; bpp=struct.unpack_from('<H',bmp,28)[0]
        px=bmp[off:off+200000]
        if len(px)<4096: return False
        c=collections.Counter(px); n=len(px)
        e=-sum(v/n*math.log2(v/n) for v in c.values())
        row=((W*bpp//8+3)//4)*4
        corr=sum(1 for a,b in zip(bmp[off:off+row],bmp[off+row:off+2*row]) if a==b)/row if row and len(bmp)>off+2*row else 1
        return e>7.85 and corr<0.03
    except Exception:
        return False

# ---------------------------------------------------------------------------
# 1ter) FAUX-CLAIR 3.0 : en-tête BMP clair, mais PIXELS chiffrés.
#   Pas de clair connu dans le chiffré => la clé (= le code Minitel) ne se récupère
#   pas par crib. On la retrouve par LISSAGE de l'image (descente de coordonnées,
#   vectorisée NumPy) puis on la valide/fixe avec l'ORACLE du bloc de validation
#   du conteneur : 239 octets chiffrés dont la somme déchiffrée doit égaler un
#   checksum stocké en clair. Décalage universel +77 (= en-tête 1078 / 14).
# ---------------------------------------------------------------------------
HDR_LEN=1078             # en-tête BMP 8 bits = 54 + 1024 (palette) ; 1078 = 77*14
CKSUM_OFF=246            # checksum 32 bits (offsets fixes, cf. DECOD3.EXE seg1:0x3618)
REF_OFF=313             # bloc de validation (REF_LEN octets) dans l'en-tête conteneur

def _fc_find_images(raw):
    """Repère les images faux-clair (en-têtes BMP 8 bits clairs) et leur taille de corps."""
    imgs=[]; p=DATA_OFFSET
    while p+HDR_LEN<=len(raw):
        if raw[p:p+2]==b'BM':
            bi=struct.unpack_from('<I',raw,p+14)[0]; bpp=struct.unpack_from('<H',raw,p+28)[0]
            bsi=struct.unpack_from('<I',raw,p+34)[0]
            if bi==40 and bpp==8 and 0<bsi<4_000_000 and p+HDR_LEN+bsi<=len(raw):
                imgs.append((p,bsi)); p=p+HDR_LEN+bsi; continue
        p+=1
    return imgs

def _fc_valsum(testblk, key):
    kk=(key.copy()&0xFF); s=0
    for i in range(1,testblk.size+1):
        r=i%14; c=int(testblk[i-1]); v=c^kk[r]; v=((v<<1)|(v>>7))&0xFF; s+=(~v)&0xFF; kk[r]=(kk[r]+1)&0xFF
    return int(s)

def _fc_codes(key):
    """Renvoie (code_récupéré, code_à_saisir_dans_l_exe).
    key[0] = octet de longueur de la chaîne Pascal utilisé par l'ENCODEUR d'origine
    (= nombre de caractères du code, soit 14 ici) ; key[1..13] = les 13 caractères
    récupérables. Le décodeur ISICOM d'époque exige un code de key[0] caractères : avec
    un caractère de moins il déchiffre le résidu 0 (1 pixel sur 14) avec la mauvaise
    longueur -> parasites en diagonale. Le dernier caractère n'intervient PAS dans le
    déchiffrement (il déborde du buffer de clé de 14 octets, jamais relu) : il est donc
    irrécupérable mais quelconque -> on complète par 'X'."""
    chars="".join(chr(c) for c in key[1:14] if 32<=c<127)
    L=int(key[0])
    return chars, chars+"X"*max(0,L-len(chars))

def _fc_dims(bsi):
    """Dimensions candidates : R multiple de 4, hauteur plausible, les plus proches de 480 d'abord
    (les vraies dimensions ne sont nulle part en clair — l'en-tête BMP est falsifié)."""
    ds=[(R,bsi//R) for R in range(200,2001,4) if bsi%R==0 and 120<=bsi//R<=1200]
    ds.sort(key=lambda rh: abs(rh[1]-480))
    return ds

def _fc_counts(n):
    """Précalcule (résidu, compteur de mutation) image-relatif avec pré-mutation d'en-tête."""
    import numpy as np
    rsa=np.empty(n,int); cna=np.empty(n,int); c=np.zeros(14,int); O=0; st=0
    while st<n:
        if O%BLOCK==0: c[:]=0
        r=((O%BLOCK)+1)%14
        if O>=HDR_LEN: rsa[st]=r; cna[st]=c[r]; st+=1
        c[r]+=1; O+=1
    return rsa,cna

def _fc_counts_body(n):
    """(résidu, compteur) corps-relatif (reset au 1er pixel) : le vrai modèle de décodage."""
    import numpy as np
    rsa=((np.arange(n)%BLOCK)+1)%14; cna=np.empty(n,int); c=np.zeros(14,int)
    for p in range(n):
        if p%BLOCK==0: c[:]=0
        cna[p]=c[rsa[p]]; c[rsa[p]]+=1
    return rsa,cna

# Jeu de caractères des codes Minitel : chiffres + majuscules uniquement (vérifié sur
# tous les codes récupérés). Restreindre le pin à ce jeu écarte des candidats parasites
# (ponctuation '(', ')', '+'…) et réduit le nombre de combinaisons à tester → plus rapide.
_FC_CHARS = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")

def _fc_pin_c2c6(raw):
    """Restreint code[2] et code[6] SANS rien déchiffrer, via la contrainte de dimensions
    croisée sur les 4 images : l'octet de poids fort de biWidth/biHeight est intact et
    pad4(W)*H==biSizeImage, donc chaque image borne les clés possibles (jeu [0-9A-Z])
    (code[2]=biWidth_lo^W_lo, code[6]=biHeight_lo^H_lo) ; l'intersection des 4 images,
    qui partagent le code, est en général unique (parfois 2-3 candidats). Renvoie
    (set_k2, set_k6) — ensembles d'octets, éventuellement vides."""
    inter2=inter6=None
    for off,bsi in _fc_find_images(raw):
        fw=struct.unpack_from('<i',raw,off+18)[0]; fh=struct.unpack_from('<i',raw,off+22)[0]
        whi=fw & ~0xFF; hhi=fh & ~0xFF; c2=set(); c6=set()
        for lo in range(256):
            W=whi|lo
            if W<=0: continue
            st=_pad4(W)
            if bsi%st: continue
            H=bsi//st
            if (H & ~0xFF)!=hhi: continue
            k2=(fw & 0xFF)^(W & 0xFF); k6=(fh & 0xFF)^(H & 0xFF)
            if k2 in _FC_CHARS: c2.add(k2)
            if k6 in _FC_CHARS: c6.add(k6)
        inter2 = c2 if inter2 is None else (inter2 & c2)
        inter6 = c6 if inter6 is None else (inter6 & c6)
    return (inter2 or set()), (inter6 or set())

def recover_fauxclair_key(raw, sweeps=8, max_dims=8):
    """Retrouve la clé (= code Minitel) d'un conteneur faux-clair 3.0, ou None.
    Essaie chaque image comme source (elles partagent le code) : lissage par descente de
    coordonnées -> k0, puis k0+77, validé par checksum + contrainte ASCII. NumPy requis.

    Ancrage : code[2] et code[6] sont d'abord bornés via la contrainte de dimensions
    (_fc_pin_c2c6, sans déchiffrement). Pour chaque combinaison (k2,k6) candidate (souvent
    une seule) on FIXE ces 2 octets de la clé (résidus 3 et 7) et on impose les dimensions
    exactes qu'ils déterminent, avec quelques redémarrages aléatoires : sans cet ancrage le
    lissage seul tombe parfois dans un mauvais optimum (M1049000, M1049010, m1009012...).
    Le checksum tranche entre les combinaisons."""
    try:
        import numpy as np
    except ImportError:
        return None
    rng=np.random.default_rng(0)
    checksum=struct.unpack_from('<I',raw,CKSUM_OFF)[0]
    testblk=np.frombuffer(raw,np.uint8,REF_LEN,REF_OFF).astype(int)
    set2,set6=_fc_pin_c2c6(raw)
    combos=[(a,b) for a in sorted(set2) for b in sorted(set6)]
    anchored=bool(combos) and len(combos)<=16
    for off,bsi in _fc_find_images(raw):
        pal=np.frombuffer(raw,np.uint8,256*4,off+54).reshape(256,4)
        gray=(0.299*pal[:,2]+0.587*pal[:,1]+0.114*pal[:,0]).astype(np.float32)
        pix=np.frombuffer(raw,np.uint8,bsi,off+HDR_LEN).astype(int)
        rsa,cna=_fc_counts(pix.size)
        fw=struct.unpack_from('<i',raw,off+18)[0]; fh=struct.unpack_from('<i',raw,off+22)[0]
        def decode(key):
            kv=((key[rsa]+cna)&0xFF); v=np.bitwise_xor(pix,kv); v=((v<<1)|(v>>7))&0xFF; return (~v)&0xFF
        def descend(Rg,Hg,fix,init):
            RH=Rg*Hg
            if RH>pix.size: return None
            key=init.copy()
            for r,val in fix.items(): key[r]=val
            for _ in range(sweeps):
                img=gray[decode(key)[:RH].reshape(Hg,Rg)]
                nb=((np.roll(img,1,0)+np.roll(img,-1,0)+np.roll(img,1,1)+np.roll(img,-1,1))/4).ravel()
                for r in range(14):
                    if r in fix: continue
                    idx=np.where(rsa==r)[0]; idx=idx[idx<RH]
                    cc=cna[idx]; pp=pix[idx]; nn=nb[idx]; bv=key[r]; bc=1e18
                    for v in range(256):
                        dv=np.bitwise_xor(pp,((v+cc)&0xFF)); dv=((dv<<1)|(dv>>7))&0xFF; dv=(~dv)&0xFF
                        co=np.abs(gray[dv]-nn).sum()
                        if co<bc: bc=co; bv=v
                    key[r]=bv
            return key
        if anchored:
            trials=[]
            for k2,k6 in combos:
                fix={3:(k2-77)%256, 7:(k6-77)%256}
                W=(fw&~0xFF)|((fw&0xFF)^k2); H=(fh&~0xFF)|((fh&0xFF)^k6)
                dims=(_pad4(W),H)
                for init in [np.zeros(14,int), rng.integers(0,256,14), rng.integers(0,256,14)]:
                    trials.append((dims,fix,init))
        else:
            trials=[((Rg,Hg),{},np.zeros(14,int)) for (Rg,Hg) in _fc_dims(bsi)[:max_dims]]
        for (Rg,Hg),fix,init in trials:
            key=descend(Rg,Hg,fix,init)
            if key is None: continue
            cand=(key+77)%256
            if _fc_valsum(testblk,cand)==checksum and sum(1 for x in cand[1:] if 32<=x<127)>=12:
                return cand
    return _fc_recover_hard(raw, set2, set6)   # repli pour images trop bruitées

def _fc_recover_hard(raw, set2, set6, sweeps=6, K=8):
    """Repli quand le lissage simple échoue (images trop bruitées, ex. m1009027) : lissage
    CONJOINT sur les 4 images (code commun -> 4x plus de signal) pour classer chaque octet,
    puis meet-in-the-middle sur le checksum — séparable par résidu, checksum=Σ_r contrib_r —
    pour le corriger exactement, en gardant la solution de plus faible coût de lissage (le
    checksum seul admet des millions de collisions ; la cohérence image départage). On fixe
    cand[0]=14 (octet de longueur) et code[2]/code[6] épinglés. NumPy requis."""
    try:
        import numpy as np
    except ImportError:
        return None
    if not set2 or not set6:
        return None
    checksum=struct.unpack_from('<I',raw,CKSUM_OFF)[0]
    testblk=np.frombuffer(raw,np.uint8,REF_LEN,REF_OFF).astype(int)
    by_r=[[] for _ in range(14)]; cnt=[0]*14
    for i in range(1,testblk.size+1):
        r=i%14; by_r[r].append((int(testblk[i-1]),cnt[r])); cnt[r]+=1
    def contrib(r, vals):
        out=np.zeros(len(vals),int)
        for b,c in by_r[r]:
            v=(b ^ ((vals+c)&0xFF))&0xFF; out += (~(((v<<1)|(v>>7))&0xFF))&0xFF
        return out
    charset=np.array([ord(c) for c in "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"])
    key_vals=(charset-77)%256
    found=_fc_find_images(raw)
    for k2 in sorted(set2):
        for k6 in sorted(set6):
            imgs=[]; ok=True
            for off,bsi in found:
                pal=np.frombuffer(raw,np.uint8,256*4,off+54).reshape(256,4)
                gray=(0.299*pal[:,2]+0.587*pal[:,1]+0.114*pal[:,0]).astype(np.float32)
                pix=np.frombuffer(raw,np.uint8,bsi,off+HDR_LEN).astype(int)
                rsa,cna=_fc_counts(pix.size)
                fw=struct.unpack_from('<i',raw,off+18)[0]; fh=struct.unpack_from('<i',raw,off+22)[0]
                W=(fw&~0xFF)|((fw&0xFF)^k2); H=(fh&~0xFF)|((fh&0xFF)^k6); R=_pad4(W); RH=R*H
                if RH>pix.size: ok=False; break
                ridx={r:(lambda idx:(idx,pix[idx],cna[idx]))(np.where(rsa[:RH]==r)[0]) for r in range(14)}
                imgs.append((gray,pix,rsa,cna,R,H,RH,ridx))
            if not ok: continue
            fixcand={0:14,3:k2,7:k6}
            key=np.zeros(14,int)
            for r,cv in fixcand.items(): key[r]=(cv-77)%256
            for r in range(14):
                if r not in fixcand: key[r]=key_vals[0]
            def decode(pix,rsa,cna,key):
                kv=((key[rsa]+cna)&0xFF); v=np.bitwise_xor(pix,kv); v=((v<<1)|(v>>7))&0xFF; return (~v)&0xFF
            cost={}
            for _ in range(sweeps):
                nbs=[]
                for (gray,pix,rsa,cna,R,H,RH,ridx) in imgs:
                    g=gray[decode(pix,rsa,cna,key)[:RH].reshape(H,R)]
                    nbs.append(((np.roll(g,1,0)+np.roll(g,-1,0)+np.roll(g,1,1)+np.roll(g,-1,1))/4).ravel())
                for r in range(14):
                    if r in fixcand: continue
                    costs=np.zeros(len(key_vals))
                    for (gray,pix,rsa,cna,R,H,RH,ridx),nb in zip(imgs,nbs):
                        idx,pp,cc=ridx[r]
                        kv=((key_vals[:,None]+cc[None,:])&0xFF); dv=np.bitwise_xor(pp[None,:],kv)
                        dv=((dv<<1)|(dv>>7))&0xFF; dv=(~dv)&0xFF
                        costs+=np.abs(gray[dv]-nb[idx][None,:]).sum(axis=1)
                    cost[r]=costs; key[r]=key_vals[int(np.argmin(costs))]
            unk=[r for r in range(14) if r not in fixcand]
            cvals={}; ccon={}; csc={}
            for r in unk:
                order=np.argsort(cost[r])[:K]; cvals[r]=charset[order]
                ccon[r]=contrib(r,cvals[r]); csc[r]=cost[r][order]
            target=int(checksum)-sum(int(contrib(r,np.array([fixcand[r]]))[0]) for r in fixcand)
            A=unk[:5]; B=unk[5:]
            def cross(group,field):
                arr=None
                for r in group:
                    v=field[r]; arr=v.copy() if arr is None else (arr[:,None]+v[None,:]).ravel()
                return arr
            conA=cross(A,ccon); scA=cross(A,csc); conB=cross(B,ccon); scB=cross(B,csc)
            from collections import defaultdict
            dA=defaultdict(list)
            for i,c in enumerate(conA.tolist()): dA[c].append(i)
            best=None
            for j,c in enumerate(conB.tolist()):
                lst=dA.get(target-c)
                if not lst: continue
                sb=float(scB[j])
                for i in lst:
                    tot=float(scA[i])+sb
                    if best is None or tot<best[0]: best=(tot,i,j)
            if best is None: continue
            _,bi,bj=best; full=dict(fixcand)
            for r in reversed(A):
                n=len(cvals[r]); full[r]=int(cvals[r][bi%n]); bi//=n
            for r in reversed(B):
                n=len(cvals[r]); full[r]=int(cvals[r][bj%n]); bj//=n
            cand=np.array([full[r] for r in range(14)])
            if _fc_valsum(testblk,cand)==checksum and sum(1 for x in cand[1:] if 32<=x<127)>=12:
                return cand
    return None

def _pad4(w):
    """Rowstride BMP 8 bits : largeur arrondie au multiple de 4 supérieur."""
    return ((w*8+31)//32)*4

def _fc_dims_xor(raw, off, key):
    """Vraies dimensions par DÉCHIFFREMENT (routine exacte de DECOD3.EXE).
    Les dimensions NE sont PAS falsifiées au hasard : l'octet de poids faible de biWidth
    et de biHeight est simplement XORé avec un octet du code Minitel — biWidth_lo ^= code[2],
    biHeight_lo ^= code[6] (index 0) ; les octets de poids fort et biSizeImage restent intacts.
    L'exe refait le même XOR pour restaurer. Vérifié bit-à-bit sur la sortie réelle de l'exe
    (M1049001 : 537×455, 634×447, 943×1400) et cohérent avec biSizeImage (pad4(w)×h = si)
    sur 20+ images de plusieurs conteneurs (clés = code[2]/code[6], variables selon le code).
    Renvoie (W_visible, H) ou None si incohérent avec biSizeImage."""
    code,_=_fc_codes(key)
    if len(code)<7: return None
    kw=ord(code[2]); kh=ord(code[6])
    fw=struct.unpack_from('<i',raw,off+18)[0]
    fh=struct.unpack_from('<i',raw,off+22)[0]
    bsi=struct.unpack_from('<I',raw,off+34)[0]
    W=(fw & ~0xFF)|((fw & 0xFF)^kw)
    H=(fh & ~0xFF)|((fh & 0xFF)^kh)
    if W<=0 or H<=0 or _pad4(W)*H!=bsi:
        return None
    return W,H

def decode_fauxclair(raw, key):
    """Déchiffre chaque image faux-clair (corps-relatif) et reconstruit un BMP 8 bits
    valide aux vraies dimensions. Renvoie [(index, bmp_bytes, W, H), ...]."""
    import numpy as np
    out=[]
    for n,(off,bsi) in enumerate(_fc_find_images(raw),1):
        pix=np.frombuffer(raw,np.uint8,bsi,off+HDR_LEN).astype(int)
        rsa,cna=_fc_counts_body(pix.size)
        kv=((key[rsa]+cna)&0xFF); v=np.bitwise_xor(pix,kv); v=((v<<1)|(v>>7))&0xFF
        body=((~v)&0xFF).astype(np.uint8)
        pal=raw[off+54:off+54+1024]
        dims=_fc_dims_xor(raw,off,key)             # routine exacte de l'exe (XOR)
        if not dims:
            raise ValueError(f"dimensions faux-clair incohérentes (image {n}) : "
                             f"XOR(code[2],code[6]) incompatible avec biSizeImage={bsi}")
        W,H=dims; stride=_pad4(W)
        size=stride*H
        fh=b'BM'+struct.pack('<IHHI',14+40+1024+size,0,0,14+40+1024)
        ih=struct.pack('<IiiHHIIiiII',40,W,H,1,8,0,size,2835,2835,256,0)
        out.append((n, fh+ih+pal+body[:size].tobytes(), W, H))
    return out

def _is_fauxclair(version, imgs):
    # Faux-clair : toutes les images ont un en-tête BMP clair, et AU MOINS UNE a ses
    # pixels chiffrés. On n'exige pas que toutes le soient : un conteneur peut mêler des
    # images déjà en clair et des faux-clair, et la détection "pixels chiffrés" peut se
    # tromper sur une image (cas m1009021). Le code se récupère dès qu'une image est chiffrée.
    return (version=="CRYPTON 3.0" and bool(imgs)
            and all(typ=="bmp" and 'clair' in code.lower() for dec,code,typ,ext in imgs)
            and any(typ=="bmp" and _pixels_encrypted(dec) for dec,code,typ,ext in imgs))

def decode_file(path, outdir, force=False, verbose=True):
    raw=open(path,'rb').read()
    base=os.path.splitext(os.path.basename(path))[0]
    os.makedirs(outdir,exist_ok=True)
    res=[]
    cr=try_crypton(raw)
    if cr:
        version,imgs,challenge,names=cr
        fauxclair=_is_fauxclair(version,imgs)
        if verbose: print(f"[{os.path.basename(path)}]  type : {version}"
              f"{' (faux-clair)' if fauxclair else ''}  —  {len(imgs)} image(s)", flush=True)
        # --- Faux-clair 3.0 : récupérer le code par lissage + checksum, puis décoder les pixels
        if fauxclair:
            if verbose: print("  récupération du code (lissage + checksum), patientez…", flush=True)
            key=None
            try: key=recover_fauxclair_key(raw)
            except Exception: key=None
            if key is not None:
                code,exe_code=_fc_codes(key)
                for n,bmp,W,H in decode_fauxclair(raw,key):
                    name=names[n-1] if n-1<len(names) else f"{base}_{n:02d}.bmp"
                    written=_write(outdir,name,bmp,force)
                    res.append((written,f"BMP {W}x{H} 8bpp",
                                f"faux-clair déchiffré, code={exe_code}"))
                return version+" (faux-clair)", res
            # échec : on retombe sur l'écriture brute (en-tête clair, pixels chiffrés)
        for n,(dec,codestr,typ,ext) in enumerate(imgs):
            name=names[n] if n<len(names) else f"{base}_{n+1:02d}{ext}"
            written=_write(outdir,name,dec,force)
            if typ=="bmp":
                W=struct.unpack_from('<i',dec,18)[0]; H=struct.unpack_from('<i',dec,22)[0]; bpp=struct.unpack_from('<H',dec,28)[0]
                dim=f"BMP {W}x{H} {bpp}bpp"
            else:
                dim=f"AVI {len(dec)} o."
            note=f"code={codestr}"
            if typ=="bmp" and 'clair' in codestr.lower() and _pixels_encrypted(dec):
                note="⚠ en-tête clair mais PIXELS CHIFFRÉS (illisible — code Minitel requis)"
            res.append((written,dim,note))
        return version, res
    cs=try_codesys(raw)
    if cs:
        k,dec=cs
        if verbose: print(f"[{os.path.basename(path)}]  type : code.sys visiocharme (XOR 0x{k:02X})", flush=True)
        written=_write(outdir, os.path.basename(path), dec, force)   # garde le nom d'origine
        res.append((written,"code.sys",f"clé XOR=0x{k:02X}"))
        return "code.sys", res
    mb=try_monobyte(raw)
    if mb:
        name,k,dec=mb
        if verbose: print(f"[{os.path.basename(path)}]  type : XOR mono-octet ({name})", flush=True)
        written=_write(outdir,f"{base}.{name}",dec,force)
        res.append((written,name.upper(),f"clé XOR=0x{k:02X}"))
        return "XOR mono-octet", res
    return None, []

def info_file(path):
    raw=open(path,'rb').read()
    cr=try_crypton(raw)
    if cr:
        version,imgs,challenge,names=cr
        code0=imgs[0][1]
        warn=""
        if 'clair' in code0.lower() and any(t=="bmp" and _pixels_encrypted(d) for d,_,t,_ in imgs):
            warn="  ⚠ FAUX CLAIR : en-tête clair, pixels chiffrés (code requis)"
        return (f"{version}  challenge={challenge}  code={code0}  "
                f"({len(imgs)} images){warn}")
    cs=try_codesys(raw)
    if cs:
        k,dec=cs
        entries,solo=parse_codesys(dec)
        head=f"code.sys visiocharme  (XOR 0x{k:02X})  —  {len(entries)} codes d'accès"
        if solo: head+=f"  —  code maître probable : {', '.join(solo)}"
        if not entries: return head
        lines=[head]+[f"    {disp:18s} {code}" for _,code,disp in entries]
        return "\n".join(lines)
    mb=try_monobyte(raw)
    if mb:
        name,k,_=mb
        return f"XOR mono-octet  type={name}  clé=0x{k:02X}"
    return "format non reconnu"

def _expand_inputs(paths, recursive=True):
    """Développe une liste de chemins (fichiers et/ou répertoires) en liste de fichiers.
    Un répertoire est parcouru RÉCURSIVEMENT par défaut (les zones charme ont leurs images
    dans des sous-dossiers) ; recursive=False se limite au niveau du dossier. Les globs (*)
    sont normalement développés par le shell ; on gère ceux restés littéraux.
    Renvoie des couples (chemin_fichier, sous-dossier_relatif) — le sous-dossier relatif
    sert à recréer l'arborescence dans la sortie ; '' pour un fichier donné directement."""
    import glob as _glob
    out=[]
    for p in paths:
        if os.path.isdir(p):
            if recursive:
                for root,_,fns in os.walk(p):
                    rel=os.path.relpath(root,p); rel='' if rel=='.' else rel
                    out += [(os.path.join(root,fn), rel) for fn in sorted(fns)]
            else:
                out += [(os.path.join(p,fn), '') for fn in sorted(os.listdir(p))
                        if os.path.isfile(os.path.join(p,fn))]
        elif os.path.isfile(p):
            out.append((p, ''))
        else:
            g=_glob.glob(p)                          # glob non développé par le shell
            if g: out += _expand_inputs(sorted(g), recursive)
            else: print(f"introuvable: {p}", file=sys.stderr)
    return out

def _pop_opt(args, names, has_value=False):
    for i,a in enumerate(args):
        if a in names:
            if has_value:
                if i+1>=len(args): return args[:i]+args[i+1:], None, True
                return args[:i]+args[i+2:], args[i+1], True
            return args[:i]+args[i+1:], True, True
    return args, (None if has_value else False), False

def main(argv):
    args=argv[1:]
    info = bool(args) and args[0] in ('--info','-i')
    if info: args=args[1:]
    args, force, _ = _pop_opt(args, ('--force','-f'))
    args, _r, _ = _pop_opt(args, ('--recursive','-r'))    # récursif = défaut (flag accepté)
    args, flat, _ = _pop_opt(args, ('--flat','--no-recursive'))
    args, outdir, _ = _pop_opt(args, ('-o','--out'), has_value=True)
    args, xor_s, has_xor = _pop_opt(args, ('--xor','-x'), has_value=True)
    recursive = not flat
    xor_key=None
    if has_xor:
        if xor_s is None: print("usage: --xor <octet hexa>, ex. --xor A5"); return 1
        try: xor_key=int(xor_s,16)&0xFF
        except ValueError: print(f"clé XOR invalide: {xor_s!r} (hexa attendu, ex. A5)"); return 1
    if not args:
        print(__doc__); return 1
    # forme "<entrée> <dossier_sortie>" : 2 positionnels, le 1er existe (fichier OU dossier),
    # le 2e n'est pas un fichier existant -> c'est le dossier de sortie.
    if outdir is None and len(args)==2 and os.path.exists(args[0]) and not os.path.isfile(args[1]):
        outdir=args[1]; args=[args[0]]
    outdir=outdir or "decode_out"
    inputs=_expand_inputs(args, recursive)
    if not inputs:
        print("aucun fichier à traiter"); return 1

    # --- mode info : une ligne par fichier (n'écrit rien) ---
    if info:
        for p,_rel in inputs:
            try: print(f"{os.path.basename(p)} : {info_file(p)}")
            except Exception as e: print(f"{os.path.basename(p)} : ERREUR — {e}")
        return 0

    # dossier de sortie (modes qui écrivent) — message clair si non créable (CD en lecture seule…)
    try:
        os.makedirs(outdir, exist_ok=True)
    except OSError as e:
        print(f"impossible de créer le dossier de sortie {outdir!r} : {e}\n"
              f"-> précise une destination inscriptible avec -o, ex. -o /tmp/sortie",
              file=sys.stderr)
        return 1

    # --- mode XOR forcé ---
    if xor_key is not None:
        for src,rel in inputs:
            dst=os.path.join(outdir,rel); os.makedirs(dst,exist_ok=True)
            dec=bytes(b^xor_key for b in open(src,'rb').read())
            mb=try_monobyte(dec)
            base=os.path.basename(src)
            name=os.path.splitext(base)[0]+f".{mb[0]}" if mb else base
            with open(os.path.join(dst,name),'wb') as f: f.write(dec)
            print(f"[XOR 0x{xor_key:02X}] {os.path.join(rel,base)} -> {os.path.join(dst,name)}"
                  + (f"  ({mb[0]})" if mb else ""))
        print(f"{len(inputs)} fichier(s) traité(s).")
        return 0

    # --- décodage auto (CRYPTON / mono-octet / clair), en batch ---
    t0=time.perf_counter(); ok=0; skipped=0
    batch=len(inputs)>1
    total=len(inputs); imgs_out=0; ignored=[]
    use_progress = batch and sys.stdout.isatty()
    for n,(src,rel) in enumerate(inputs,1):
        if use_progress:                            # une ligne de progression qui se réécrit
            print(f"\r  {n}/{total}  décodés:{ok} ignorés:{skipped}  {os.path.basename(src)[:40]:<40}",
                  end="", flush=True)
        dst=os.path.join(outdir,rel) if rel else outdir      # recrée l'arborescence
        if rel: os.makedirs(dst,exist_ok=True)
        try:
            fmt,res=decode_file(src,dst,force,verbose=not batch)
        except Exception as e:
            skipped+=1; ignored.append((os.path.basename(src), str(e))); continue
        if not fmt:
            if not batch: print(f"{os.path.basename(src)} : format non reconnu")
            skipped+=1; ignored.append((os.path.basename(src), "format non reconnu")); continue
        ok+=1; imgs_out+=len(res)
        if not batch:                               # détail seulement pour un fichier seul
            print(f"[{fmt}] -> {outdir}/"+("  (écrasement forcé)" if force else ""))
            for name,dim,key in res:
                print(f"  {name}: {dim}  ({key})")
    dt=time.perf_counter()-t0
    if batch:
        if use_progress: print("\r"+" "*72+"\r", end="")
        print(f"{ok}/{total} fichier(s) décodé(s) ({imgs_out} image(s)), "
              f"{skipped} ignoré(s) -> {outdir}/")
        if ignored and skipped<=20:                 # liste les ignorés si peu nombreux
            for nm,why in ignored: print(f"  ignoré: {nm}  ({why})")
        elif ignored:
            print(f"  ({skipped} ignorés — surtout des non-images ; relancer sur un seul "
                  f"fichier pour le détail)")
    print(f"temps de déchiffrage : {dt:.2f} s")
    return 0 if ok or not inputs else 1

if __name__=="__main__":
    sys.exit(main(sys.argv))
