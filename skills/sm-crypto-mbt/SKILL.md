---
name: sm-crypto-mbt
description: "Use the sm-crypto-mbt MoonBit library for SM2/SM3/SM4 cryptography: key generation, encryption/decryption, signing/verification, ECDH, Z values, HMAC-SM3, PBKDF2-HMAC-SM3, SM4 ECB/CBC/CTR. Use when writing or reviewing MoonBit code that imports jeromexiong/sm-crypto-mbt/src or needs the sm-crypto-x API in MoonBit."
---

# sm-crypto-mbt

Use the pure MoonBit `sm-crypto-mbt` package as a drop-in implementation of the `sm-crypto-x` SM2/SM3/SM4 API. It does not call Rust, JavaScript crypto libraries, or WebAssembly glue.

## Import

Add the package to the caller's `moon.pkg`:

```moonbit
import {
  "jeromexiong/sm-crypto-mbt/src" @smx,
}
```

The package version follows the repository release version. Prefer the latest stable Mooncakes release unless the project pins a version.

## SM2

```moonbit
fn sm2Example() -> Unit raise Failure {
  let kp = @smx.sm2GenerateKeyPair()
  let cipher = @smx.sm2Encrypt("123456", kp.publicKey)
  let plain = @smx.sm2Decrypt(cipher, kp.privateKey)
  assert_eq(plain, "123456")

  let signature = @smx.sm2Sign(
    "order-1001",
    kp.privateKey,
    options=@smx.Sm2SignOptions::new(der=true, userId="alice@example.com"),
  )
  assert_true(
    @smx.sm2VerifySignature(
      "order-1001",
      signature,
      kp.publicKey,
      options=@smx.Sm2VerifyOptions::new(der=true, userId="alice@example.com"),
    ),
  )
}
```

Defaults and options:

- `sm2Encrypt(message, publicKey, cipherMode? = 1)`: `1` is C1C3C2, `0` is C1C2C3.
- `sm2Decrypt(cipherText, privateKey, cipherMode? = 1)`: return `""` for wrong key, tampering, mode mismatch, non-hex input, or short ciphertext.
- `Sm2SignOptions::new(der? = false, hash? = true, publicKey?, userId?)`.
- `Sm2VerifyOptions::new(der? = false, hash? = true, userId?)`.
- Default `userId` is `"1234567812345678"`. Signer and verifier must use the same `hash`, `der`, and `userId`.
- `sm2GetPublicKeyFromPrivateKey`, `sm2CompressPublicKey`, `sm2ComparePublicKey`, `sm2VerifyPublicKey`, `sm2GetPoint`, `sm2Ecdh`, and `sm2ComputeZ` are available with the same names.

## SM3 and HMAC-SM3

```moonbit
let digest = @smx.sm3("123456")
let mac = @smx.sm3(
  "123456",
  options=@smx.Sm3Options::new(key="0123456789abcdeffedcba9876543210"),
)
let derived = @smx.sm3Pbkdf2(
  "password",
  "73616c74",
  iterations=10000,
  outLength=32,
)
```

- `sm3(message)` returns 64 lowercase hex characters.
- `Sm3Options::new(key=...)`: a non-empty hex key enables HMAC-SM3; omitted, `None`, or `""` computes plain SM3.
- `sm3Pbkdf2` takes strict hex salt of 1–64 bytes, iterations 1–2147483647, and output length 1–4096 bytes.

## SM4

`sm4Encrypt` and `sm4Decrypt` return `Sm4Result`, not a bare string:

```moonbit
let key = "0123456789abcdeffedcba9876543210"
let encrypted = match @smx.sm4Encrypt("123456", key) {
  @smx.Text(hex) => hex
  @smx.Raw(_) => ""
}
let decrypted = match @smx.sm4Decrypt(encrypted, key) {
  @smx.Text(text) => text
  @smx.Raw(_) => ""
}
assert_eq(decrypted, "123456")
```

- Default is ECB + PKCS#7 and returns `Sm4Result::Text(hex)`.
- `Sm4Options::new(padding?="pkcs#7", mode?, iv?, output?)`.
- Only lowercase `mode="cbc"` enables CBC; CBC requires a 16-byte hex `iv`.
- `padding="pkcs#5"` or `"pkcs#7"` enables padding. Other values, including `"none"` and `""`, disable it and process full 16-byte blocks only.
- `output="array"` returns `Sm4Result::Raw(Bytes)`; other values return `Sm4Result::Text(String)`.
- `sm4CtrCrypt(dataHex, keyHex, ivHex)` is SM4-CTR and returns hex.

## Error handling

- Programmatic errors raise `Failure(message)`, for example `Invalid public key`, `Invalid private key`, `key is invalid`, `iv is invalid`, `padding is invalid`, `salt is invalid`, `iterations is invalid`, `out length is invalid`, `data is invalid`.
- `sm2Decrypt` returns `""` for decryption business failures but raises `Malformed UTF-8 data` when a valid ciphertext decrypts to invalid UTF-8.
- `sm2VerifySignature` returns `false` on verification failure and does not raise.
- `sm4Decrypt` raises `padding is invalid` when PKCS padding validation fails.
- `ensureSm2Ready()` is a synchronous no-op readiness hook.

## Target and randomness notes

- `wasm`, `js`, and `native` provide the platform random source used by key generation, encryption, and signing.
- MoonBit's `wasm-gc` core runtime currently has no entropy source: deterministic operations work, while random SM2 operations fail with `Failure("rng failed")` instead of using an insecure fallback.
- Do not silently replace a failed random operation with a deterministic or Math.random-based key.

## Full reference

- Repository: https://github.com/jeromexiong/sm-crypto-mbt
- Mooncakes: https://mooncakes.io/docs/jeromexiong/sm-crypto-mbt
- Chinese README: https://github.com/jeromexiong/sm-crypto-mbt/blob/main/README.mbt.md
- English README: https://github.com/jeromexiong/sm-crypto-mbt/blob/main/docs/en/README.md
