import hashlib
import random
import unittest

from ecpy import ecrand
from ecpy.curves import Curve
from ecpy.ecdsa import ECDSA
from ecpy.ecschnorr import ECSchnorr
from ecpy.formatters import decode_sig
from ecpy.keys import ECPrivateKey


def _replay(state, q):
    """Draw a number from the module-level generator the way ecrand.rnd used to."""
    saved = random.getstate()
    random.setstate(state)
    nbits = q.bit_length()
    while True:
        k = random.getrandbits(nbits)
        if k < q:
            break
    random.setstate(saved)
    return k


class TestNonceSource(unittest.TestCase):
    def setUp(self):
        self.cv = Curve.get_curve('secp256k1')
        self.key = ECPrivateKey(0xfb26a4e75eec75544c0f44e937dcf5ee6355c7176600b9688c667e5c283b43c5, self.cv)
        self.msg = hashlib.sha256(b'ecrand nonce source').digest()

    def test_rnd_range(self):
        for _ in range(200):
            k = ecrand.rnd(self.cv.order)
            self.assertTrue(0 < k < self.cv.order)

    def test_rnd_independent_of_random_module(self):
        state = random.getstate()
        k = ecrand.rnd(self.cv.order)
        self.assertNotEqual(k, _replay(state, self.cv.order))

    def test_ecdsa_sign_independent_of_random_module(self):
        signer = ECDSA()
        G = self.cv.generator
        for _ in range(10):
            state = random.getstate()
            r, _s = decode_sig(signer.sign(self.msg, self.key))
            self.assertNotEqual(r, (G * _replay(state, self.cv.order)).x % self.cv.order)
            self.assertTrue(signer.verify(self.msg, signer.sign(self.msg, self.key), self.key.get_public_key()))

    def test_schnorr_sign_still_verifies(self):
        signer = ECSchnorr(hashlib.sha256)
        sig = signer.sign(self.msg, self.key)
        self.assertTrue(signer.verify(self.msg, sig, self.key.get_public_key()))


if __name__ == '__main__':
    unittest.main()
