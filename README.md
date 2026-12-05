# slh-dsa-py

SLH-DSA — the FIPS 205 stateless hash-based signature standard (the
standardised form of SPHINCS+) — in pure, stdlib-only Python: WOTS+
one-time signatures, an XMSS hypertree, and FORS few-time signatures,
all glued together exactly the way the standard does it, with SHAKE256
as the hash family.

## Usage

```python
import slhdsa

pk, sk = slhdsa.keygen()
sig = slhdsa.sign(sk, b"hash-based and proud")
assert slhdsa.verify(pk, b"hash-based and proud", sig)
assert not slhdsa.verify(pk, b"tampered", sig)
```

Run the tests:

```
python3 test_slhdsa.py
```

## Parameter deviation — read this first

This code uses a **deliberately reduced parameter set** so the whole
lifecycle runs in a fraction of a second:

| | this code | FIPS 205 SLH-DSA-SHAKE-128s |
|---|---|---|
| hash length n | 16 bytes | 16 bytes |
| total height h | **8** | 63 |
| layers d | **2** | 7 |
| FORS (a, k) | **(5, 10)** | (12, 14) |
| Winternitz w | 16 | 16 |

With h = 8 the hypertree has only 256 leaves, so a key is exhausted
almost immediately and the security margin is nothing like the real
thing. **Output of this code is not SLH-DSA**, is not interoperable
with it, and must not be used to protect anything. What *is* faithful
to FIPS 205: the WOTS+ chaining and checksum, the hypertree layering
(bottom layer signs the FORS public key, each layer signs the root
below it), the FORS auth-path construction, the digest splitting
(message digest / tree index / leaf index), and address-based domain
separation for every hash call.

## Honest limits

- Address encoding is a simplified fixed-layout byte string carrying
  the same fields as the spec's ADRS, not the spec's exact layout.
- Hash functions are all SHAKE256 with distinct addresses; the spec's
  tweakable-hash parameter sets for SHA2 are not implemented.
- Not constant-time, not audited, educational only.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
