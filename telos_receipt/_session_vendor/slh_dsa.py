"""Verify pure SLH-DSA-SHA2-128s signatures with an empty context (FIPS 205)."""
from hashlib import sha256
from hmac import compare_digest
from struct import pack


# FIPS 205 Table 2. Each of the seven XMSS trees has height 63 / 7.
_N = 16
_LAYERS = 7
_XMSS_HEIGHT = 9
_FORS_HEIGHT = 12
_FORS_TREES = 14
_WOTS_LEN = 35  # 32 base-16 message digits and 3 checksum digits
_SIG_BYTES = _N * (1 + _FORS_TREES * (1 + _FORS_HEIGHT) + _LAYERS * (_WOTS_LEN + _XMSS_HEIGHT))

# Address types from FIPS 205 section 4.2.
_WOTS_HASH, _WOTS_PK, _TREE, _FORS_TREE, _FORS_ROOTS = range(5)


def _digits(data, width, count):
    """Extract the first count big-endian base-2**width digits (Algorithm 4)."""
    value = int.from_bytes(data, "big")
    mask = (1 << width) - 1
    return [(value >> (8 * len(data) - (i + 1) * width)) & mask for i in range(count)]


def _thash(seed_state, subtree, kind, keypair, height_or_chain, index_or_step, data):
    # SHA2 category 1 uses the 22-byte compressed address. subtree is layer || tree.
    state = seed_state.copy()
    state.update(subtree + pack(">BIII", kind, keypair, height_or_chain, index_or_step))
    state.update(data)
    return state.digest()[:_N]


def _auth_root(seed_state, subtree, kind, keypair, index, node, path):
    """Reconstruct an XMSS or FORS root, numbering parents starting at height one."""
    for offset in range(0, len(path), _N):
        sibling = path[offset:offset + _N]
        children = sibling + node if index & 1 else node + sibling
        index >>= 1
        node = _thash(seed_state, subtree, kind, keypair, offset // _N + 1, index, children)
    return node


def _fors_pk(seed_state, subtree, leaf, digest, signature):
    roots = bytearray()
    cursor = 0
    for tree, local_index in enumerate(_digits(digest, _FORS_HEIGHT, _FORS_TREES)):
        index = (tree << _FORS_HEIGHT) + local_index
        secret_value = signature[cursor:cursor + _N]
        node = _thash(seed_state, subtree, _FORS_TREE, leaf, 0, index, secret_value)
        cursor += _N
        end = cursor + _FORS_HEIGHT * _N
        roots.extend(_auth_root(seed_state, subtree, _FORS_TREE, leaf, index, node, signature[cursor:end]))
        cursor = end
    return _thash(seed_state, subtree, _FORS_ROOTS, leaf, 0, 0, roots)


def _wots_pk(seed_state, subtree, leaf, message, signature):
    digits = _digits(message, 4, 2 * _N)
    checksum = sum(15 - digit for digit in digits)
    digits.extend(((checksum >> 8) & 15, (checksum >> 4) & 15, checksum & 15))
    endpoints = bytearray()
    for chain, start in enumerate(digits):
        node = signature[chain * _N:(chain + 1) * _N]
        for step in range(start, 15):
            node = _thash(seed_state, subtree, _WOTS_HASH, leaf, chain, step, node)
        endpoints.extend(node)
    return _thash(seed_state, subtree, _WOTS_PK, leaf, 0, 0, endpoints)


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Return whether signature authenticates message under the 32-byte raw public key."""
    if not all(isinstance(value, bytes) for value in (public_key, message, signature)):
        return False
    if len(public_key) != 2 * _N or len(signature) != _SIG_BYTES:
        return False
    seed, public_root = public_key[:_N], public_key[_N:]
    randomizer = signature[:_N]

    # H_msg over the pure-mode domain byte, empty context length, and message.
    inner = sha256(randomizer + public_key)
    inner.update(b"\x00\x00")
    inner.update(message)
    # MGF1-SHA256 needs just its counter-zero block for this 30-byte output.
    digest = sha256(randomizer + seed + inner.digest() + bytes(4)).digest()[:30]
    fors_digest = digest[:21]
    tree = int.from_bytes(digest[21:28], "big") & ((1 << 54) - 1)
    leaf_mask = (1 << _XMSS_HEIGHT) - 1
    leaf = int.from_bytes(digest[28:], "big") & leaf_mask

    seed_state = sha256(seed.ljust(64, b"\0"))
    cursor = _N * (1 + _FORS_TREES * (1 + _FORS_HEIGHT))
    node = _fors_pk(seed_state, pack(">BQ", 0, tree), leaf, fors_digest, signature[_N:cursor])
    for layer in range(_LAYERS):
        subtree = pack(">BQ", layer, tree)
        wots_end = cursor + _WOTS_LEN * _N
        node = _wots_pk(seed_state, subtree, leaf, node, signature[cursor:wots_end])
        cursor = wots_end + _XMSS_HEIGHT * _N
        node = _auth_root(seed_state, subtree, _TREE, 0, leaf, node, signature[wots_end:cursor])
        leaf = tree & leaf_mask
        tree >>= _XMSS_HEIGHT
    return compare_digest(node, public_root)
