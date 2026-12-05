"""Tests for slhdsa.py -- plain asserts, run: python3 test_slhdsa.py"""
import slhdsa

pk, sk = slhdsa.keygen(seed=bytes(range(48)))
msg = b"hash-based and proud"
sig = slhdsa.sign(sk, msg)

# roundtrip
assert slhdsa.verify(pk, msg, sig)

# empty message
sig0 = slhdsa.sign(sk, b"")
assert slhdsa.verify(pk, b"", sig0)

# wrong message
assert not slhdsa.verify(pk, b"hash-based and proud!", sig)

# tampered R
r, fsig, hsig, it, il = sig
assert not slhdsa.verify(pk, msg, (bytes([r[0] ^ 1]) + r[1:], fsig, hsig, it, il))

# tampered FORS secret element
f0_sk, f0_auth = fsig[0]
bad_fsig = [(bytes([f0_sk[0] ^ 1]) + f0_sk[1:], f0_auth)] + list(fsig[1:])
assert not slhdsa.verify(pk, msg, (r, bad_fsig, hsig, it, il))

# tampered hypertree WOTS element
bad_h = [([bytes([hsig[0][0][0][0] ^ 1]) + hsig[0][0][0][1:]]
          + list(hsig[0][0][1:]), hsig[0][1])] + list(hsig[1:])
assert not slhdsa.verify(pk, msg, (r, fsig, bad_h, it, il))

# wrong leaf index in signature
assert not slhdsa.verify(pk, msg, (r, fsig, hsig, it, il ^ 1))

# wrong key
pk2, _ = slhdsa.keygen(seed=b"\xaa" * 48)
assert not slhdsa.verify(pk2, msg, sig)

# a second, independent keypair also roundtrips
pk3, sk3 = slhdsa.keygen()
assert slhdsa.verify(pk3, b"second", slhdsa.sign(sk3, b"second"))

print("all tests passed")
