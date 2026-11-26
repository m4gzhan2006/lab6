import base64
import hashlib
import json
import os
from pathlib import Path
import cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
...
text = "Ақпаратты қорғау"
raw = text.encode("utf-8")
b64 = base64.b64encode(raw).decode("ascii")
assert base64.b64decode(b64, validate=True) == raw
assert bytes.fromhex(raw.hex()).decode("utf-8") == text
binary = " ".join(f"{value:08b}" for value in raw)
digest = hashlib.sha256(raw).hexdigest()
changed_hash = hashlib.sha256((text + ".").encode("utf-8"))
assert changed_hash.hexdigest() != digest

key = AESGCM.generate_key(bit_length=256)
aes = AESGCM(key)
aad = b"encoding-crypto-lab-v1"
nonce = os.urandom(12)
ciphertext = aes.encrypt(nonce, raw, aad)
restored = aes.decrypt(nonce, ciphertext, aad)
assert restored == raw
assert len(ciphertext) == len(raw) + 16
nonce2 = os.urandom(12)
while nonce2 == nonce:
    nonce2 = os.urandom(12)
ciphertext2 = aes.encrypt(nonce2, raw, aad)
assert aes.decrypt(nonce2, ciphertext2, aad) == raw


def rejected(label, instance, n, ct, associated):
    try:
        instance.decrypt(n, ct, associated)
    except InvalidTag:
        return {"test": label, "result": "InvalidTag"}
    raise AssertionError(f"Unexpected success: {label}")


bad = bytearray(ciphertext)
bad[0] ^= 1
wrong_key = bytes([key[0] ^ 1]) + key[1:]
wrong_nonce = bytes([nonce[0] ^ 1]) + nonce[1:]
tests = [
    rejected("tampered", aes, nonce, bytes(bad), aad),
    rejected("wrong_key", AESGCM(wrong_key),
             nonce, ciphertext, aad),
    rejected("wrong_nonce", aes, wrong_nonce, ciphertext, aad),
    rejected("wrong_aad", aes, nonce, ciphertext, b"other"),
]
result = {
    "cryptography_version": cryptography.__version__,
    "text": text, "characters": len(text),
    "utf8_bytes": len(raw), "binary": binary,
    "hex": raw.hex(), "base64": b64,
    "base64_length": len(b64), "sha256": digest,
    "changed_sha256": changed_hash.hexdigest(),
    "ciphertext_with_tag_bytes": len(ciphertext),
    "nonce_bytes": len(nonce),
    "nonce_base64": base64.b64encode(nonce).decode("ascii"),
    "ciphertext_base64": base64.b64encode(ciphertext)
    .decode("ascii"),
    "second_ciphertext_differs": ciphertext2 != ciphertext,
    "restored": restored.decode("utf-8"), "tests": tests,
}
Path("results.json").write_text(
    json.dumps(result, ensure_ascii=False, indent=2),
    encoding="utf-8",
)
print(json.dumps(result, ensure_ascii=False, indent=2))
print("All checks passed")
# The key is not printed or saved. Decryption is done above.
