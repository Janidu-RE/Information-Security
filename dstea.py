import struct
import time

DELTA = 0x9E3779B9
MASK = 0xFFFFFFFF


def _get_shifts(v, total, k):
    mix = (v ^ total ^ k) & MASK

    ls = 2 + (mix & 0xF)
    rs = 2 + ((mix >> 8) & 0xF)

    return ls, rs


def dstea_encrypt_block(v0, v1, key):

    k0, k1, k2, k3 = key
    total = 0

    for _ in range(32):

        total = (total + DELTA) & MASK

        ls0, rs0 = _get_shifts(v1, total, k0)

        mix = (
            ((v1 << ls0) + k0)
            ^ (v1 + total)
            ^ ((v1 >> rs0) + k1)
            ^ ((v1 << 7) & MASK)
            ^ ((v1 >> 3) & MASK)
        )

        v0 = (v0 + mix) & MASK

        ls1, rs1 = _get_shifts(v0, total, k2)

        mix = (
            ((v0 << ls1) + k2)
            ^ (v0 + total)
            ^ ((v0 >> rs1) + k3)
            ^ ((v0 << 7) & MASK)
            ^ ((v0 >> 3) & MASK)
        )

        v1 = (v1 + mix) & MASK

    return v0, v1


def dstea_decrypt_block(v0, v1, key):

    k0, k1, k2, k3 = key
    total = (DELTA * 32) & MASK

    for _ in range(32):

        ls1, rs1 = _get_shifts(v0, total, k2)

        mix = (
            ((v0 << ls1) + k2)
            ^ (v0 + total)
            ^ ((v0 >> rs1) + k3)
            ^ ((v0 << 7) & MASK)
            ^ ((v0 >> 3) & MASK)
        )

        v1 = (v1 - mix) & MASK

        ls0, rs0 = _get_shifts(v1, total, k0)

        mix = (
            ((v1 << ls0) + k0)
            ^ (v1 + total)
            ^ ((v1 >> rs0) + k1)
            ^ ((v1 << 7) & MASK)
            ^ ((v1 >> 3) & MASK)
        )

        v0 = (v0 - mix) & MASK

        total = (total - DELTA) & MASK

    return v0, v1


def _pad(data):
    pad_len = 8 - (len(data) % 8)
    return data + bytes([pad_len] * pad_len)


def _unpad(data):
    return data[:-data[-1]]


def _parse_key(key):
    return struct.unpack(">IIII", key)


def encrypt(data, key):
    key = _parse_key(key)
    data = _pad(data)

    out = b""

    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack(">II", data[i:i+8])
        v0, v1 = dstea_encrypt_block(v0, v1, key)
        out += struct.pack(">II", v0, v1)

    return out


def decrypt(data, key):
    key = _parse_key(key)

    out = b""

    for i in range(0, len(data), 8):
        v0, v1 = struct.unpack(">II", data[i:i+8])
        v0, v1 = dstea_decrypt_block(v0, v1, key)
        out += struct.pack(">II", v0, v1)

    return _unpad(out)


def measure_avalanche(plaintext, key, bit_index):
    original = encrypt(plaintext, key)
    
    temp = bytearray(plaintext)
    byte_idx = bit_index // 8
    bit_idx = bit_index % 8
    temp[byte_idx] ^= (1 << bit_idx)
    
    changed = encrypt(bytes(temp), key)
    
    diff_bits = sum(bin(x ^ y).count("1") for x, y in zip(original, changed))
    return (diff_bits / (len(original) * 8)) * 100.0


def benchmark(size=10240, key=None):
    if key is None:
        key = b"0123456789abcdef"

    data = bytes(range(256)) * ((size // 256) + 1)
    data = data[:size]

    start = time.perf_counter()
    encrypt(data, key)
    elapsed = time.perf_counter() - start

    return size / elapsed / 1e6

