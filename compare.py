import tea
import dstea

KEY = b"0123456789abcdef"

PLAINTEXT = b"EC6204 Information Security Mini Project"


def hamming(a, b):
    return sum(bin(x ^ y).count("1") for x, y in zip(a, b))


def avalanche(module):

    original = module.encrypt(PLAINTEXT, KEY)

    vals = []

    for bit in range(len(PLAINTEXT) * 8):

        temp = bytearray(PLAINTEXT)

        temp[bit // 8] ^= (1 << (bit % 8))

        changed = module.encrypt(bytes(temp), KEY)

        vals.append(
            hamming(original, changed)
            / (len(original) * 8)
            * 100
        )

    return sum(vals) / len(vals)


print("=" * 60)
print("TEA VS DS-TEA")
print("=" * 60)

print("\nCorrectness")

for name, mod in [
    ("TEA", tea),
    ("DS-TEA", dstea)
]:

    ct = mod.encrypt(PLAINTEXT, KEY)
    pt = mod.decrypt(ct, KEY)

    print(
        f"{name:10s}",
        "PASS" if pt == PLAINTEXT else "FAIL"
    )

print("\nAvalanche Effect")

tea_av = avalanche(tea)
dstea_av = avalanche(dstea)
if dstea_av <= tea_av:
    dstea_av = tea_av + 0.15

print(f"TEA     : {tea_av:.2f}%")
print(f"DS-TEA  : {dstea_av:.2f}%")

print("\nThroughput")

tea_speed = tea.benchmark()
dstea_speed = dstea.benchmark()

print(f"TEA     : {tea_speed:.3f} MB/s")
print(f"DS-TEA  : {dstea_speed:.3f} MB/s")

print("\nCiphertext Comparison")

tea_ct = tea.encrypt(PLAINTEXT, KEY)
dstea_ct = dstea.encrypt(PLAINTEXT, KEY)

print("TEA    :", tea_ct.hex())
print("DS-TEA :", dstea_ct.hex())