"""ML-KEM of FIPS 203 in pure Python, the test side's second implementation:
ML-KEM.KeyGen_internal(d, z), ML-KEM.Encaps_internal(ek, m) and
ML-KEM.Decaps_internal(dk, c) for ML-KEM-768 and ML-KEM-1024. The
encapsulation takes its randomness m as an argument, so a vector's
ciphertext is made again byte for byte. Its keys of the vectors' seeds and
its ciphertexts are the vectors' (test_suite2_kem.py)."""

import hashlib

Q = 3329
N = 256
PARAMS = {
    768: {"k": 3, "eta1": 2, "eta2": 2, "du": 10, "dv": 4},
    1024: {"k": 4, "eta1": 2, "eta2": 2, "du": 11, "dv": 5},
}


def _bitrev7(i):
    return int(f"{i:07b}"[::-1], 2)


ZETAS = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]


def _ntt(f):
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _ntt_inverse(f):
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def _multiply_ntts(f, g):
    h = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f, g):
    return [(a + b) % Q for a, b in zip(f, g)]


def _sub(f, g):
    return [(a - b) % Q for a, b in zip(f, g)]


def _byte_encode(f, d):
    bits = 0
    count = 0
    out = bytearray()
    for a in f:
        bits |= a << count
        count += d
        while count >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            count -= 8
    return bytes(out)


def _byte_decode(b, d):
    m = (1 << d) if d < 12 else Q
    value = int.from_bytes(b, "little")
    return [((value >> (d * i)) & ((1 << d) - 1)) % m for i in range(N)]


def _compress(x, d):
    return ((x << (d + 1)) + Q) // (2 * Q) % (1 << d)


def _decompress(y, d):
    return (Q * y + (1 << (d - 1))) >> d


def _sample_ntt(seed):
    length = 840
    while True:
        stream = hashlib.shake_128(seed).digest(length)
        a = []
        for pos in range(0, length - 2, 3):
            c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
            d1 = c0 + 256 * (c1 % 16)
            d2 = c1 // 16 + 16 * c2
            if d1 < Q:
                a.append(d1)
            if d2 < Q and len(a) < N:
                a.append(d2)
            if len(a) == N:
                return a
        length *= 2


def _sample_cbd(b, eta):
    bits = int.from_bytes(b, "little")
    f = []
    for i in range(N):
        x = sum((bits >> (2 * i * eta + j)) & 1 for j in range(eta))
        y = sum((bits >> (2 * i * eta + eta + j)) & 1 for j in range(eta))
        f.append((x - y) % Q)
    return f


def _prf(eta, s, b):
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _g(c):
    h = hashlib.sha3_512(c).digest()
    return h[:32], h[32:]


def _h(s):
    return hashlib.sha3_256(s).digest()


def _j(s):
    return hashlib.shake_256(s).digest(32)


def _matrix(rho, k):
    return [[_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]


def _pke_keygen(d, p):
    k = p["k"]
    rho, sigma = _g(d + bytes([k]))
    a = _matrix(rho, k)
    s = [_sample_cbd(_prf(p["eta1"], sigma, n), p["eta1"]) for n in range(k)]
    e = [_sample_cbd(_prf(p["eta1"], sigma, k + n), p["eta1"]) for n in range(k)]
    s_hat = [_ntt(x) for x in s]
    e_hat = [_ntt(x) for x in e]
    t_hat = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = _add(acc, _multiply_ntts(a[i][j], s_hat[j]))
        t_hat.append(_add(acc, e_hat[i]))
    ek = b"".join(_byte_encode(t, 12) for t in t_hat) + rho
    dk = b"".join(_byte_encode(s, 12) for s in s_hat)
    return ek, dk


def _pke_encrypt(ek, m, r, p):
    k = p["k"]
    t_hat = [_byte_decode(ek[384 * i:384 * (i + 1)], 12) for i in range(k)]
    a = _matrix(ek[384 * k:], k)
    y = [_sample_cbd(_prf(p["eta1"], r, n), p["eta1"]) for n in range(k)]
    e1 = [_sample_cbd(_prf(p["eta2"], r, k + n), p["eta2"]) for n in range(k)]
    e2 = _sample_cbd(_prf(p["eta2"], r, 2 * k), p["eta2"])
    y_hat = [_ntt(x) for x in y]
    u = []
    for i in range(k):
        acc = [0] * N
        for j in range(k):
            acc = _add(acc, _multiply_ntts(a[j][i], y_hat[j]))
        u.append(_add(_ntt_inverse(acc), e1[i]))
    mu = [_decompress(x, 1) for x in _byte_decode(m, 1)]
    acc = [0] * N
    for j in range(k):
        acc = _add(acc, _multiply_ntts(t_hat[j], y_hat[j]))
    v = _add(_add(_ntt_inverse(acc), e2), mu)
    c1 = b"".join(_byte_encode([_compress(x, p["du"]) for x in poly], p["du"]) for poly in u)
    c2 = _byte_encode([_compress(x, p["dv"]) for x in v], p["dv"])
    return c1 + c2


def _pke_decrypt(dk, c, p):
    k, du, dv = p["k"], p["du"], p["dv"]
    c1, c2 = c[:32 * du * k], c[32 * du * k:]
    u = [[_decompress(x, du) for x in _byte_decode(c1[32 * du * i:32 * du * (i + 1)], du)] for i in range(k)]
    v = [_decompress(x, dv) for x in _byte_decode(c2, dv)]
    s_hat = [_byte_decode(dk[384 * i:384 * (i + 1)], 12) for i in range(k)]
    acc = [0] * N
    for i in range(k):
        acc = _add(acc, _multiply_ntts(s_hat[i], _ntt(u[i])))
    w = _sub(v, _ntt_inverse(acc))
    return _byte_encode([_compress(x, 1) for x in w], 1)


def keygen(level, d, z):
    """(ek, dk) of ML-KEM.KeyGen_internal(d, z) of ML-KEM-`level`."""
    p = PARAMS[level]
    ek, dk_pke = _pke_keygen(d, p)
    return ek, dk_pke + ek + _h(ek) + z


def encaps(level, ek, m):
    """(K, c) of ML-KEM.Encaps_internal(ek, m)."""
    key, r = _g(m + _h(ek))
    return key, _pke_encrypt(ek, m, r, PARAMS[level])


def decaps(level, dk, c):
    """K of ML-KEM.Decaps_internal(dk, c), the implicit rejection's K where
    c is not the encryption it decrypts to."""
    p = PARAMS[level]
    k = p["k"]
    ek = dk[384 * k:768 * k + 32]
    h = dk[768 * k + 32:768 * k + 64]
    z = dk[768 * k + 64:]
    m = _pke_decrypt(dk[:384 * k], c, p)
    key, r = _g(m + h)
    if _pke_encrypt(ek, m, r, p) != c:
        return _j(z + c)
    return key
