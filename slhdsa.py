"""SLH-DSA (FIPS 205) hash-based signatures in pure stdlib Python.

Implements the FIPS 205 construction -- WOTS+ one-time signatures, an
XMSS hypertree, and FORS few-time signatures -- with SHAKE256 as the
hash family, but with *reduced educational parameters* (see below):
total tree height 8 instead of 63+, n = 16-byte hashes. The structure,
address-based domain separation and signing flow follow the spec; the
parameter set does NOT, so output of this code is not SLH-DSA and has
no real security margin.

The address encoding is a simplified fixed-layout byte string carrying
the same fields FIPS 205 puts in ADRS: layer, tree address, type, and
three type-specific words.
"""

import hashlib
import os

# Reduced parameters. FIPS 205 SLH-DSA-SHAKE-128s uses
# n=16, h=63, d=7, a=12, k=14; 128f uses h=66, d=22, a=6, k=33.
N = 16          # hash length in bytes
H = 8           # total hypertree height
D = 2           # hypertree layers
HP = H // D     # height of one XMSS tree = 4
W = 16          # Winternitz parameter
A = 5           # FORS tree height
K = 10          # number of FORS trees
LEN1 = 32       # ceil(8n / lg w)
LEN2 = 3        # checksum digits
LEN = LEN1 + LEN2

T_WOTS_HASH, T_WOTS_PK, T_TREE, T_FORS_TREE, T_FORS_ROOTS, \
    T_WOTS_PRF, T_FORS_PRF = range(7)


def adrs(layer=0, tree=0, typ=0, a=0, b=0, c=0):
    return (layer.to_bytes(4, "big") + tree.to_bytes(8, "big")
            + typ.to_bytes(4, "big") + a.to_bytes(4, "big")
            + b.to_bytes(4, "big") + c.to_bytes(4, "big"))


def _shake(data, out):
    return hashlib.shake_256(data).digest(out)


def prf(pk_seed, sk_seed, a):
    return _shake(pk_seed + a + sk_seed, N)


def prf_msg(sk_prf, opt_rand, msg):
    return _shake(sk_prf + opt_rand + msg, 32)


def h_msg(r, pk_seed, pk_root, msg):
    return _shake(r + pk_seed + pk_root + msg, 32)


def f(pk_seed, a, m):
    return _shake(pk_seed + a + m, N)


def h(pk_seed, a, m):
    return _shake(pk_seed + a + m, N)


def t_len(pk_seed, a, m):
    return _shake(pk_seed + a + m, N)


# -------------------------------------------------------------- WOTS+ ----

def _wots_chain(x, start, steps, pk_seed, layer, tree, kp, chain):
    for step in range(start, start + steps):
        x = f(pk_seed, adrs(layer, tree, T_WOTS_HASH, kp, chain, step), x)
    return x


def _wots_sk(pk_seed, sk_seed, layer, tree, kp, i):
    return prf(pk_seed, sk_seed, adrs(layer, tree, T_WOTS_PRF, kp, i, 0))


def wots_pk(pk_seed, sk_seed, layer, tree, kp):
    ends = [_wots_chain(_wots_sk(pk_seed, sk_seed, layer, tree, kp, i),
                        0, W - 1, pk_seed, layer, tree, kp, i)
            for i in range(LEN)]
    return t_len(pk_seed, adrs(layer, tree, T_WOTS_PK, kp, 0, 0),
                 b"".join(ends))


def _wots_digits(msg):
    digits = []
    for byte in msg:
        digits.append(byte >> 4)
        digits.append(byte & 0xF)
    csum = sum(W - 1 - d for d in digits)
    digits += [(csum >> s) & 0xF for s in (8, 4, 0)]
    return digits


def wots_sign(pk_seed, sk_seed, layer, tree, kp, msg):
    return [_wots_chain(_wots_sk(pk_seed, sk_seed, layer, tree, kp, i),
                        0, d, pk_seed, layer, tree, kp, i)
            for i, d in enumerate(_wots_digits(msg))]


def wots_pk_from_sig(pk_seed, layer, tree, kp, msg, sig):
    ends = [_wots_chain(sig[i], d, W - 1 - d, pk_seed, layer, tree, kp, i)
            for i, d in enumerate(_wots_digits(msg))]
    return t_len(pk_seed, adrs(layer, tree, T_WOTS_PK, kp, 0, 0),
                 b"".join(ends))


# ---------------------------------------------------------------- XMSS ---

def _subtree_root(pk_seed, sk_seed, layer, tree, base, height):
    if height == 0:
        return wots_pk(pk_seed, sk_seed, layer, tree, base)
    left = _subtree_root(pk_seed, sk_seed, layer, tree, base, height - 1)
    right = _subtree_root(pk_seed, sk_seed, layer, tree,
                          base + (1 << (height - 1)), height - 1)
    return h(pk_seed, adrs(layer, tree, T_TREE, 0, height, base >> height),
             left + right)


def xmss_sign(pk_seed, sk_seed, layer, tree, idx, msg):
    sig = wots_sign(pk_seed, sk_seed, layer, tree, idx, msg)
    auth = [_subtree_root(pk_seed, sk_seed, layer, tree,
                          (idx >> j ^ 1) << j, j) for j in range(HP)]
    return sig, auth


def xmss_pk_from_sig(pk_seed, layer, tree, idx, msg, sig):
    wots_sig, auth = sig
    node = wots_pk_from_sig(pk_seed, layer, tree, idx, msg, wots_sig)
    for j in range(HP):
        if (idx >> j) & 1:
            m = auth[j] + node
        else:
            m = node + auth[j]
        node = h(pk_seed, adrs(layer, tree, T_TREE, 0, j + 1, idx >> (j + 1)),
                 m)
    return node


# ----------------------------------------------------------- hypertree ---

def ht_sign(pk_seed, sk_seed, idx_tree, idx_leaf, msg):
    sigs = []
    tree, leaf, m = idx_tree, idx_leaf, msg
    for layer in range(D):
        s = xmss_sign(pk_seed, sk_seed, layer, tree, leaf, m)
        sigs.append(s)
        if layer < D - 1:
            m = xmss_pk_from_sig(pk_seed, layer, tree, leaf, m, s)
            leaf = tree & ((1 << HP) - 1)
            tree >>= HP
    return sigs


def ht_pk_from_sig(pk_seed, idx_tree, idx_leaf, msg, sigs):
    tree, leaf, m = idx_tree, idx_leaf, msg
    root = None
    for layer in range(D):
        root = xmss_pk_from_sig(pk_seed, layer, tree, leaf, m, sigs[layer])
        m = root
        leaf = tree & ((1 << HP) - 1)
        tree >>= HP
    return root


# ---------------------------------------------------------------- FORS ---
# FORS address words: a = keypair address, b = tree number,
# c = height * 64 + node index (height 0 = leaves).

def _fors_node_id(height, idx):
    return height * 64 + idx


def _fors_leaf(pk_seed, sk_seed, tree, kp, t, leaf_idx):
    sk = prf(pk_seed, sk_seed, adrs(0, tree, T_FORS_PRF, kp, t, leaf_idx))
    return f(pk_seed, adrs(0, tree, T_FORS_TREE, kp, t,
                           _fors_node_id(0, leaf_idx)), sk)


def _fors_subtree(pk_seed, sk_seed, tree, kp, t, base, height):
    if height == 0:
        return _fors_leaf(pk_seed, sk_seed, tree, kp, t, base)
    left = _fors_subtree(pk_seed, sk_seed, tree, kp, t, base, height - 1)
    right = _fors_subtree(pk_seed, sk_seed, tree, kp, t,
                          base + (1 << (height - 1)), height - 1)
    return h(pk_seed, adrs(0, tree, T_FORS_TREE, kp, t,
                           _fors_node_id(height, base >> height)),
             left + right)


def _fors_roots(pk_seed, tree, kp, roots):
    return t_len(pk_seed, adrs(0, tree, T_FORS_ROOTS, kp, 0, 0),
                 b"".join(roots))


def fors_pk(pk_seed, sk_seed, tree, kp):
    roots = [_fors_subtree(pk_seed, sk_seed, tree, kp, t, 0, A)
             for t in range(K)]
    return _fors_roots(pk_seed, tree, kp, roots)


def _fors_indices(md):
    bits = int.from_bytes(md, "big") >> (len(md) * 8 - K * A)
    return [(bits >> (K * A - A * (t + 1))) & ((1 << A) - 1)
            for t in range(K)]


def fors_sign(pk_seed, sk_seed, tree, kp, md):
    sig = []
    for t, leaf_idx in enumerate(_fors_indices(md)):
        sk = prf(pk_seed, sk_seed,
                 adrs(0, tree, T_FORS_PRF, kp, t, leaf_idx))
        auth = [_fors_subtree(pk_seed, sk_seed, tree, kp, t,
                              (leaf_idx >> j ^ 1) << j, j)
                for j in range(A)]
        sig.append((sk, auth))
    return sig


def fors_pk_from_sig(pk_seed, tree, kp, md, sig):
    roots = []
    for t, (leaf_idx, (sk, auth)) in enumerate(zip(_fors_indices(md), sig)):
        node = f(pk_seed, adrs(0, tree, T_FORS_TREE, kp, t,
                               _fors_node_id(0, leaf_idx)), sk)
        for j in range(A):
            if (leaf_idx >> j) & 1:
                m = auth[j] + node
            else:
                m = node + auth[j]
            node = h(pk_seed, adrs(0, tree, T_FORS_TREE, kp, t,
                                   _fors_node_id(j + 1, leaf_idx >> (j + 1))),
                     m)
        roots.append(node)
    return _fors_roots(pk_seed, tree, kp, roots)


# ------------------------------------------------------------ top level --

def _split_digest(digest):
    total = len(digest) * 8
    bits = int.from_bytes(digest, "big")
    md = (bits >> (total - K * A)).to_bytes((K * A + 7) // 8, "big")
    idx_tree = (bits >> (total - K * A - (H - HP))) & ((1 << (H - HP)) - 1)
    idx_leaf = (bits >> (total - K * A - H)) & ((1 << HP) - 1)
    return md, idx_tree, idx_leaf


def keygen(seed=None):
    """Returns (pk, sk): pk = (PK.seed, PK.root); sk = (SK.seed, SK.prf, pk)."""
    if seed is None:
        seed = os.urandom(3 * N)
    sk_seed, sk_prf, pk_seed = seed[:N], seed[N:2 * N], seed[2 * N:]
    root = _subtree_root(pk_seed, sk_seed, D - 1, 0, 0, HP)
    pk = (pk_seed, root)
    return pk, (sk_seed, sk_prf, pk)


def sign(sk, msg):
    sk_seed, sk_prf, pk = sk
    pk_seed, pk_root = pk
    r = prf_msg(sk_prf, pk_seed, msg)
    md, idx_tree, idx_leaf = _split_digest(h_msg(r, pk_seed, pk_root, msg))
    kp = (idx_tree << HP) | idx_leaf
    fsig = fors_sign(pk_seed, sk_seed, idx_tree, kp, md)
    fpk = fors_pk_from_sig(pk_seed, idx_tree, kp, md, fsig)
    hsig = ht_sign(pk_seed, sk_seed, idx_tree, idx_leaf, fpk)
    return (r, fsig, hsig, idx_tree, idx_leaf)


def verify(pk, msg, sig):
    pk_seed, pk_root = pk
    r, fsig, hsig, idx_tree, idx_leaf = sig
    md, it, il = _split_digest(h_msg(r, pk_seed, pk_root, msg))
    if (it, il) != (idx_tree, idx_leaf):
        return False
    kp = (idx_tree << HP) | idx_leaf
    fpk = fors_pk_from_sig(pk_seed, idx_tree, kp, md, fsig)
    return ht_pk_from_sig(pk_seed, idx_tree, idx_leaf, fpk, hsig) == pk_root
