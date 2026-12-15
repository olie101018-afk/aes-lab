import os
import tempfile
import unittest

from crypto_aes import IntegrityError, decrypt_file, encrypt_file


class RoundTrip(unittest.TestCase):
    def test_all_modes_and_sizes(self):
        master = os.urandom(32)
        with tempfile.TemporaryDirectory() as d:
            src, enc, dec = (os.path.join(d, n) for n in ("a", "b", "c"))
            for size in (0, 1, 15, 16, 17, 1024 * 1024 + 3):
                data = os.urandom(size)
                with open(src, "wb") as f:
                    f.write(data)
                for mode in ("gcm", "cbc", "ctr"):
                    for bits in (128, 192, 256):
                        encrypt_file(src, enc, master, "t", mode, bits)
                        decrypt_file(enc, dec, master)
                        with open(dec, "rb") as f:
                            self.assertEqual(f.read(), data)

    def test_wrong_key_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            src, enc, dec = (os.path.join(d, n) for n in ("a", "b", "c"))
            with open(src, "wb") as f:
                f.write(b"secret")
            encrypt_file(src, enc, os.urandom(32), "t")
            with self.assertRaises(IntegrityError):
                decrypt_file(enc, dec, os.urandom(32))
            self.assertFalse(os.path.exists(dec))


if __name__ == "__main__":
    unittest.main()
