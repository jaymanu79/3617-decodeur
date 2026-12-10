#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Lister et extraire des fichiers d'un ISO 9660 **à distance, par HTTP**, sans
télécharger tout l'ISO : on lit la table des répertoires avec quelques requêtes
HTTP Range, puis on ne télécharge que les secteurs des fichiers demandés.

Nécessite que le serveur accepte les requêtes Range (Accept-Ranges: bytes) —
c'est le cas d'archive.org et de la plupart des serveurs de fichiers statiques.

Usage :
  python3 iso_http.py list <url-de-l-iso> [--joliet] [--grep MOTIF]
  python3 iso_http.py get  <url-de-l-iso> <motif> [<motif>...] [-o DOSSIER] [--joliet]

  list  : affiche l'arborescence (chemin + taille), sans rien télécharger d'autre
          que les répertoires. --grep filtre l'affichage (insensible à la casse).
  get   : télécharge les fichiers dont le chemin contient un des MOTIFS
          (insensible à la casse ; ex. ".cp3" ".cpt" "charme/").

Aucune dépendance (stdlib). Les noms ISO9660 (8.3, MAJUSCULES, suffixe ";1") sont
utilisés par défaut ; --joliet lit plutôt les noms longs Unicode s'ils existent.
"""
import sys, os, struct, urllib.request, fnmatch

SECTOR = 2048
UA = "iso_http/1.0"

def _get(url, start, length):
    """Télécharge length octets à partir de start via une requête HTTP Range."""
    end = start + length - 1
    req = urllib.request.Request(url, headers={"Range": f"bytes={start}-{end}", "User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        if r.status not in (206, 200):
            raise RuntimeError(f"HTTP {r.status} (le serveur n'honore peut-être pas Range)")
        data = r.read()
    if r.status == 200 and len(data) > length:      # serveur ignorant Range : on recadre
        data = data[start:start+length]
    return data

def _check_ranges(url):
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=60) as r:
        ar = r.headers.get("Accept-Ranges", "")
        size = r.headers.get("Content-Length")
    return ("bytes" in ar.lower()), (int(size) if size else None)

def _vol_descriptor(url, joliet):
    """Renvoie (root_lba, root_len, decode_name) depuis le PVD (ou le SVD Joliet)."""
    # On scanne les descripteurs de volume à partir du secteur 16.
    primary = None; supplementary = None
    for i in range(16, 40):
        d = _get(url, i*SECTOR, SECTOR)
        if d[1:6] != b"CD001":
            break
        t = d[0]
        if t == 1 and primary is None: primary = d
        elif t == 2 and supplementary is None: supplementary = d
        elif t == 255: break                          # terminateur
    desc = supplementary if (joliet and supplementary) else primary
    if desc is None:
        raise RuntimeError("pas de descripteur de volume ISO9660 (CD001) trouvé")
    rootrec = desc[156:156+34]
    root_lba = struct.unpack("<I", rootrec[2:6])[0]
    root_len = struct.unpack("<I", rootrec[10:14])[0]
    use_joliet = (desc is supplementary)
    def decode(raw):
        if use_joliet:
            return raw.decode("utf-16-be", "replace")
        return raw.decode("latin-1", "replace")
    return root_lba, root_len, decode

def _walk(url, lba, length, decode, prefix=""):
    """Génère (chemin, lba, taille, is_dir) pour une arborescence de répertoires."""
    data = _get(url, lba*SECTOR, (length + SECTOR - 1)//SECTOR*SECTOR)
    pos = 0; entries = []
    while pos < length:
        rl = data[pos]
        if rl == 0:                                   # padding : saut au secteur suivant
            pos = (pos//SECTOR + 1)*SECTOR
            continue
        rec = data[pos:pos+rl]
        ext = struct.unpack("<I", rec[2:6])[0]
        sz  = struct.unpack("<I", rec[10:14])[0]
        flags = rec[25]
        nlen = rec[32]
        nid = rec[33:33+nlen]
        pos += rl
        if nid in (b"\x00", b"\x01"):                 # "." et ".."
            continue
        name = decode(nid)
        if not (flags & 2) and ";" in name:           # fichier : retire ";1"
            name = name.split(";", 1)[0]
        path = prefix + name
        isdir = bool(flags & 2)
        entries.append((path, ext, sz, isdir))
    # d'abord les fichiers de ce répertoire, puis on descend (pour un affichage lisible)
    for path, ext, sz, isdir in entries:
        if isdir:
            yield (path + "/", ext, sz, True)
            yield from _walk(url, ext, sz, decode, path + "/")
        else:
            yield (path, ext, sz, False)

def _listing(url, joliet):
    ok, size = _check_ranges(url)
    if not ok:
        print(f"⚠ le serveur n'annonce pas Accept-Ranges: bytes — ça peut échouer "
              f"(on tente quand même).", file=sys.stderr)
    root_lba, root_len, decode = _vol_descriptor(url, joliet)
    return list(_walk(url, root_lba, root_len, decode)), size

def cmd_list(url, joliet, grep):
    entries, size = _listing(url, joliet)
    files = [e for e in entries if not e[3]]
    g = grep.lower() if grep else None
    shown = 0
    for path, ext, sz, isdir in entries:
        if g and g not in path.lower():
            continue
        if isdir:
            print(f"  [DIR]  {path}")
        else:
            print(f"  {sz:>10}  {path}"); shown += 1
    total = sum(e[2] for e in files)
    print(f"\n{len(files)} fichier(s), {total} o au total"
          + (f" ; ISO {size} o" if size else "")
          + (f" ; {shown} affiché(s) (filtre {grep!r})" if g else ""))

def cmd_get(url, joliet, patterns, outdir):
    entries, _ = _listing(url, joliet)
    pats = [p.lower() for p in patterns]
    def match(path):
        pl = path.lower()
        return any(p in pl or fnmatch.fnmatch(pl, p) for p in pats)
    targets = [(p, ext, sz) for p, ext, sz, isdir in entries if not isdir and match(p)]
    if not targets:
        print("Aucun fichier ne correspond.", file=sys.stderr); return 1
    os.makedirs(outdir, exist_ok=True)
    total = sum(t[2] for t in targets)
    print(f"{len(targets)} fichier(s) à télécharger ({total} o) vers {outdir}/ :")
    for path, ext, sz in targets:
        data = _get(url, ext*SECTOR, sz) if sz else b""
        out = os.path.join(outdir, os.path.basename(path))
        with open(out, "wb") as f:
            f.write(data[:sz])
        print(f"  {sz:>10}  {path}  -> {out}")
    return 0

def main(argv):
    a = argv[1:]
    joliet = "--joliet" in a; a = [x for x in a if x != "--joliet"]
    grep = None
    if "--grep" in a:
        i = a.index("--grep"); grep = a[i+1]; del a[i:i+2]
    outdir = "iso_out"
    if "-o" in a:
        i = a.index("-o"); outdir = a[i+1]; del a[i:i+2]
    if len(a) >= 2 and a[0] == "list":
        return cmd_list(a[1], joliet, grep)
    if len(a) >= 3 and a[0] == "get":
        return cmd_get(a[1], joliet, a[2:], outdir)
    print(__doc__); return 1

if __name__ == "__main__":
    sys.exit(main(sys.argv) or 0)
