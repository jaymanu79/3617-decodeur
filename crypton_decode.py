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
    crypton_decode.py <fichier> [dossier_sortie] [--force]   décode les images
    crypton_decode.py --info <fichier> [...]                 affiche challenge + clé, sans décoder

    Par défaut, un fichier de sortie déjà présent n'est PAS écrasé : le nouveau
    reçoit un suffixe " (1)", " (2)"…  Utiliser --force (ou -f) pour écraser.
"""
import struct, sys, os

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

def decode_file(path, outdir, force=False):
    raw=open(path,'rb').read()
    base=os.path.splitext(os.path.basename(path))[0]
    os.makedirs(outdir,exist_ok=True)
    res=[]
    cr=try_crypton(raw)
    if cr:
        version,imgs,challenge,names=cr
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
    mb=try_monobyte(raw)
    if mb:
        name,k,dec=mb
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
    mb=try_monobyte(raw)
    if mb:
        name,k,_=mb
        return f"XOR mono-octet  type={name}  clé=0x{k:02X}"
    return "format non reconnu"

def main(argv):
    args=argv[1:]
    if args and args[0] in ('--info','-i'):
        if len(args)<2:
            print("usage: crypton_decode.py --info <fichier> [...]"); return 1
        for p in args[1:]:
            try: print(f"{os.path.basename(p)} : {info_file(p)}")
            except Exception as e: print(f"{os.path.basename(p)} : ERREUR — {e}")
        return 0
    force=any(a in ('--force','-f') for a in args)
    args=[a for a in args if a not in ('--force','-f')]
    if not args:
        print(__doc__); return 1
    src=args[0]; out=args[1] if len(args)>1 else "decode_out"
    fmt,res=decode_file(src,out,force)
    if not fmt:
        print(f"{os.path.basename(src)} : format non reconnu"); return 1
    print(f"[{fmt}] -> {out}/"+("  (écrasement forcé)" if force else ""))
    for name,dim,key in res:
        print(f"  {name}: {dim}  ({key})")
    return 0

if __name__=="__main__":
    sys.exit(main(sys.argv))
