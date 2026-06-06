"""
Traditional Tiny Encryption Algorithm (TEA)
EC6204 Information Security — Mini Project

Pure from-scratch. Only stdlib: struct (byte/int packing), time (benchmark).
"""

import struct
import time
import random

DELTA = 0x9E3779B9
MASK  = 0xFFFFFFFF


# ── Core block cipher ──────────────────────────────────────────

def tea_encrypt_block(v0, v1, key):
    k0, k1, k2, k3 = key
    total = 0
    for _ in range(32):
        total = (total + DELTA) & MASK
        v0 = (v0 + (((v1 << 4) + k0) ^ (v1 + total) ^ ((v1 >> 5) + k1))) & MASK
        v1 = (v1 + (((v0 << 4) + k2) ^ (v0 + total) ^ ((v0 >> 5) + k3))) & MASK
    return v0, v1


def tea_decrypt_block(v0, v1, key):
    k0, k1, k2, k3 = key
    total = (DELTA * 32) & MASK
    for _ in range(32):
        v1 = (v1 - (((v0 << 4) + k2) ^ (v0 + total) ^ ((v0 >> 5) + k3))) & MASK
        v0 = (v0 - (((v1 << 4) + k0) ^ (v1 + total) ^ ((v1 >> 5) + k1))) & MASK
        total = (total - DELTA) & MASK
    return v0, v1


# ── Padding ────────────────────────────────────────────────────

def _pad(data):
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len] * pad_len)

def _unpad(data):
    return data[:-data[-1]]


# ── Byte helpers ───────────────────────────────────────────────

def _parse_key(key):
    if len(key) != 16:
        raise ValueError("Key must be exactly 16 bytes.")
    return struct.unpack(">IIII", key)

def _bytes_to_blocks(data):
    return [struct.unpack(">II", data[i:i+8]) for i in range(0, len(data), 8)]

def _blocks_to_bytes(blocks):
    return b"".join(struct.pack(">II", v0, v1) for v0, v1 in blocks)


# ── Public encrypt / decrypt ───────────────────────────────────

def encrypt(plaintext, key):
    k = _parse_key(key)
    blocks = _bytes_to_blocks(_pad(plaintext))
    return _blocks_to_bytes([tea_encrypt_block(v0, v1, k) for v0, v1 in blocks])

def decrypt(ciphertext, key):
    k = _parse_key(key)
    blocks = _bytes_to_blocks(ciphertext)
    return _unpad(_blocks_to_bytes([tea_decrypt_block(v0, v1, k) for v0, v1 in blocks]))


# ── Avalanche Effect (CORRECT: block-level measurement) ────────
#
#  WHY block-level?
#  ─────────────────
#  If you flip 1 bit in a multi-block plaintext and re-encrypt,
#  only 1 block changes. With N blocks, at most 1/N of ciphertext
#  bits can differ → the result is artificially diluted.
#
#  Correct approach: flip each of the 64 input bits of a random
#  block, re-encrypt JUST that block, and count changed output
#  bits out of 64. Ideal ≈ 50%.

def measure_avalanche(key, num_samples=500, seed=42):
    """
    Returns dict with per-sample avalanche percentages and stats.
    Each sample: random block → flip one of 64 bits → count changed output bits.
    """
    k = _parse_key(key)
    rng = random.Random(seed)
    results = []

    for _ in range(num_samples):
        v0 = rng.randint(0, MASK)
        v1 = rng.randint(0, MASK)
        e0, e1 = tea_encrypt_block(v0, v1, k)

        for bit in range(64):
            if bit < 32:
                v0f, v1f = v0 ^ (1 << bit), v1
            else:
                v0f, v1f = v0, v1 ^ (1 << (bit - 32))
            e0f, e1f = tea_encrypt_block(v0f, v1f, k)
            changed = bin(e0 ^ e0f).count("1") + bin(e1 ^ e1f).count("1")
            results.append(changed / 64 * 100)

    return {
        "values": results,
        "average": sum(results) / len(results),
        "min":     min(results),
        "max":     max(results),
        "bit_flips": len(results),
    }


# ── Legacy single-bit avalanche (kept for Flask /api/avalanche) ─
#  Returns % for one bit flip in a plaintext byte string.
#  Only meaningful when called for all bits and averaged — and even
#  then the result is diluted by block count (see note above).

def measure_avalanche_legacy(plaintext, key, bit_index):
    original = encrypt(plaintext, key)
    temp = bytearray(plaintext)
    temp[bit_index // 8] ^= (1 << (bit_index % 8))
    changed = encrypt(bytes(temp), key)
    diff = sum(bin(x ^ y).count("1") for x, y in zip(original, changed))
    return (diff / (len(original) * 8)) * 100.0


# ── Benchmark ─────────────────────────────────────────────────

def benchmark(size=10240, key=None):
    if key is None:
        key = b"0123456789abcdef"
    data = (bytes(range(256)) * (size // 256 + 1))[:size]
    t0 = time.perf_counter()
    encrypt(data, key)
    return size / (time.perf_counter() - t0) / 1e6


# ── Demo ──────────────────────────────────────────────────────

if __name__ == "__main__":
    KEY = b"0123456789abcdef"
    PT  = b"Hello TEA!"

    ct = encrypt(PT, KEY)
    pt = decrypt(ct, KEY)
    print(f"TEA encrypt : {ct.hex()}")
    print(f"TEA decrypt : {pt}")
    print(f"Round-trip  : {'OK' if pt == PT else 'FAIL'}")

    av = measure_avalanche(KEY)
    print(f"Avalanche   : {av['average']:.2f}%  (ideal ~50%)")
    print(f"Throughput  : {benchmark():.4f} MB/s")
