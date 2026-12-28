# sm-crypto-mbt

[中文](https://github.com/jeromexiong/sm-crypto-mbt/blob/main/README.mbt.md) | English

[GitHub](https://github.com/jeromexiong/sm-crypto-mbt) · [Mooncakes](https://mooncakes.io/docs/jeromexiong/sm-crypto-mbt) · [Usage Skill](https://mooncakes.io/skills/jeromexiong/sm-crypto-mbt@0.1.5)

A pure MoonBit implementation of the `sm-crypto-x` API for the SM2, SM3, and SM4 Chinese national cryptographic algorithms. It includes ECDH, PBKDF2-HMAC-SM3, and SM4-CTR, and does not depend on a Rust core, WebAssembly glue, or a JavaScript cryptography library.

Module: `jeromexiong/sm-crypto-mbt`

## Features

- Matches the string APIs and defaults of `sm-crypto-x` and `sm-crypto 0.5.9`.
- Implements SM2 key generation, public-key derivation, compression, comparison, and validation; C1C3C2 and C1C2C3 encryption and decryption; signing and verification; Z values; ECDH; and strict DER.
- Implements SM3, HMAC-SM3, and PBKDF2-HMAC-SM3.
- Implements SM4 ECB and CBC, PKCS#5, PKCS#7, no padding, byte-array output, and CTR.
- Preserves the original failure semantics: programmatic errors use `raise Failure("...")`, while SM2 decryption and verification return an empty string or `false` for business failures.
- Implements the core algorithms in MoonBit. Random operations use the platform entropy source through `@env.rand`.

## Quick start

Import the package in the caller's `moon.pkg`:

```moonbit nocheck
///|
import {
  "jeromexiong/sm-crypto-mbt/src" @smx,
}
```

```moonbit nocheck
///|
fn demo() -> Unit raise Failure {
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

  let sm4_key = "0123456789abcdeffedcba9876543210"
  let encrypted = match @smx.sm4Encrypt("123456", sm4_key) {
    @smx.Text(hex) => hex
    @smx.Raw(_) => ""
  }
  let decrypted = match @smx.sm4Decrypt(encrypted, sm4_key) {
    @smx.Text(text) => text
    @smx.Raw(_) => ""
  }
  assert_eq(decrypted, "123456")
  ignore((digest, mac, derived))
}
```

## API

### Lifecycle

| MoonBit | Description |
| --- | --- |
| `ensureSm2Ready() -> Unit` | Readiness hook. The pure MoonBit core is available synchronously, so the call has no side effects. |

### SM2

| MoonBit | Description |
| --- | --- |
| `sm2GenerateKeyPair() -> Sm2KeyPair raise Failure` | Generates a key pair. `privateKey` is 64 hex characters, and `publicKey` is 130 hex characters starting with `04`. |
| `sm2GetPublicKeyFromPrivateKey(privateKey)` | Derives the public key from a private key. An invalid private key raises `Invalid private key`. |
| `sm2CompressPublicKey(publicKey)` | Compresses a public key to 66 hex characters starting with `02` or `03`. |
| `sm2ComparePublicKey(a, b)` | Returns whether two valid public keys represent the same point. Compressed and uncompressed forms can be compared. |
| `sm2VerifyPublicKey(publicKey)` | Validates an uncompressed or compressed public key. Returns `false` for non-hex input or a point outside the curve. |
| `sm2Encrypt(message, publicKey, cipherMode? = 1)` | Encrypts with SM2. `1` selects C1C3C2 and `0` selects C1C2C3. An invalid public key raises `Invalid public key`. |
| `sm2Decrypt(cipherText, privateKey, cipherMode? = 1)` | Decrypts with SM2. Business failures return `""`. An invalid private key raises, and invalid UTF-8 plaintext raises `Malformed UTF-8 data`. |
| `sm2Sign(message, privateKey, options?)` | Signs a message. Defaults are `hash=true`, `der=false`, and `userId="1234567812345678"`. |
| `sm2VerifySignature(message, signature, publicKey, options?)` | Verifies a signature. Returns `false` on failure without raising. |
| `sm2GetPoint() -> Sm2Point raise Failure` | Returns a random point for debugging. `k == privateKey` and `x1 == publicKey[2:66]`. |
| `sm2Ecdh(privateKey, peerPublicKey)` | Returns the shared point's x-coordinate as 64 hex characters. |
| `sm2ComputeZ(publicKey, userId?)` | Returns the Z value as 64 hex characters. Omitting `userId` uses the default ID. |

`Sm2SignOptions::new(der? = false, hash? = true, publicKey?, userId?)`.
`publicKey` specifies the public key used to compute Z. By default, it is derived from the private key.

`Sm2VerifyOptions::new(der? = false, hash? = true, userId?)`.

The signer and verifier must use the same `hash`, `der`, and `userId`. With `hash=false`, the message bytes are interpreted directly as a big-endian integer and reduced to a scalar. The implementation does not compute the `Z || M` digest.

### SM3

| MoonBit | Description |
| --- | --- |
| `sm3(message, options?) -> String` | Computes an SM3 digest. A non-empty hex `options.key` selects HMAC-SM3. Key parsing keeps the original API's lenient hex rules. |
| `sm3Pbkdf2(password, saltHex, iterations? = 10000, outLength? = 32) -> String raise Failure` | Computes PBKDF2-HMAC-SM3. `saltHex` is strict hex for 1 to 64 bytes, `iterations` is 1 to 2147483647, and `outLength` is 1 to 4096 bytes. |

`Sm3Options::new(key?)`. Omitting `options`, using `key=None`, or using `key=""` computes plain SM3.

### SM4

| MoonBit | Description |
| --- | --- |
| `sm4Encrypt(message, key, options?) -> Sm4Result raise Failure` | Uses ECB with PKCS#7 by default and returns `Sm4Result::Text(hex)`. |
| `sm4Decrypt(cipherText, key, options?) -> Sm4Result raise Failure` | Uses the same options as encryption and returns `Sm4Result::Text(plaintext)` by default. |
| `sm4CtrCrypt(dataHex, keyHex, ivHex) -> String raise Failure` | Performs SM4-CTR encryption or decryption and returns hex of the same length as the input. |

`Sm4Options::new(padding?, mode?, iv?, output?)`:

- `padding`: `"pkcs#5"` or `"pkcs#7"` enables padding. The default is `"pkcs#7"`. Other values, such as `"none"` or `""`, disable padding.
- `mode`: Only lowercase `"cbc"` selects CBC. Other values use ECB.
- `iv`: CBC requires a 16-byte hex IV. ECB ignores it.
- `output`: `"array"` returns `Sm4Result::Raw(Bytes)`. Other values or an omitted value return `Sm4Result::Text(String)`.

MoonBit does not have the union type `string | number[]`, so `Sm4Result` represents the two result forms:

```moonbit nocheck
let key = "0123456789abcdeffedcba9876543210"
let raw = match @smx.sm4Encrypt("123456", key, options=@smx.Sm4Options::new(output="array")) {
  @smx.Raw(bytes) => bytes
  @smx.Text(_) => b""
}
assert_eq(raw.length(), 16)
```

## Failure semantics

Programmatic errors use `raise Failure(message)`, matching `sm-crypto-x`:

| Situation | Behavior |
| --- | --- |
| Invalid SM2 public key | `sm2Encrypt`, `sm2ComputeZ`, or `sm2Ecdh` raises `Failure("Invalid public key")`. |
| Invalid SM2 private key | `sm2Decrypt`, `sm2Sign`, `sm2GetPublicKeyFromPrivateKey`, or `sm2Ecdh` raises `Failure("Invalid private key")`. |
| SM2 decryption business failure | A wrong private key, modified ciphertext, mismatched mode, non-hex ciphertext, or short ciphertext returns `""`. |
| Invalid UTF-8 SM2 plaintext | `sm2Decrypt` raises `Failure("Malformed UTF-8 data")`. |
| SM2 verification failure | Returns `false`. |
| Invalid SM4 key, IV, or padding | Raises `Failure("key is invalid")`, `Failure("iv is invalid")`, or `Failure("padding is invalid")`. |
| Invalid PBKDF2 parameters | Raises `Failure("salt is invalid")`, `Failure("iterations is invalid")`, or `Failure("out length is invalid")`. |
| Invalid SM4-CTR parameters | Raises `Failure("key is invalid")`, `Failure("iv is invalid")`, or `Failure("data is invalid")`. |

The strict validation rules match the original implementation. A non-DER signature must contain exactly 128 hex characters. DER parsing rejects non-minimal integers, negative integers, and trailing data. Public keys with non-hex characters are invalid. SM2 ciphertext must be pure hex and at least 192 characters long.

## Randomness

`sm2GenerateKeyPair`, `sm2GetPoint`, `sm2Encrypt`, and `sm2Sign` read the host CSPRNG through `@env.rand(32)`. If entropy is unavailable, they raise `Failure("rng failed")` and do not fall back to a predictable random source.

- `wasm` (the default target, tested with the WASI runtime): available
- `js`: available when `globalThis.crypto.getRandomValues` is available
- `native`: available through the MoonBit native runtime entropy source
- `wasm-gc`: the current MoonBit core runtime does not provide entropy for this target. Deterministic algorithms and verification work, while random operations fail with the error above.

## Verification

```bash
moon test -d -p jeromexiong/sm-crypto-mbt/src
moon test --target js -d -p jeromexiong/sm-crypto-mbt/src
moon test --target native -d -p jeromexiong/sm-crypto-mbt/src
moon test --target wasm-gc -d -p jeromexiong/sm-crypto-mbt/src
```

Current results:

- `wasm`, `js`, and `native`: all 15 tests pass.
- `wasm-gc`: all 12 deterministic tests pass. Three tests that require randomness are skipped for this target.

The JavaScript reference implementation from `sm-crypto-x` is also checked in both directions:

```bash
moon build --target js
node scripts/interop.mjs
```

By default, the script reads the reference bundle from the sibling repository at `../sm-crypto-x/test/ref/sm-crypto-0.5.9.esm.js`. Set `SM_CRYPTO_REF=/path/to/ref.js` to use another copy. The matrix covers SM3, HMAC, PBKDF2, all SM4 modes, padding, array output, CTR, SM2 public-key operations, Z values, ECDH, encryption and decryption in both directions, signing and verification across `hash × der × userId`, and key generation. It contains 555 checks.

## Release process

Pushing a `v*` tag triggers `.github/workflows/release.yml`. The workflow verifies that the tag matches the version in `moon.mod`, runs tests on every target, publishes the module to Mooncakes, publishes [skills/sm-crypto-mbt](../../skills/sm-crypto-mbt/SKILL.md) to Mooncakes Skills, and creates a GitHub Release with the Mooncakes source package. The repository requires the Actions secret `MOONCAKES_TOKEN`.

## Repository layout

| Path | Contents |
| --- | --- |
| `src/types.mbt` | Public data structures, option constructors, and `Sm4Result` |
| `src/sm2.mbt` | SM2 curve arithmetic with BigInt and Jacobian coordinates, encryption, decryption, signing, verification, DER, ECDH, and Z |
| `src/sm3.mbt` | SM3, HMAC-SM3, and PBKDF2-HMAC-SM3 |
| `src/sm4.mbt` | SM4 block operations, ECB, CBC, CTR, and padding |
| `src/util.mbt` | Hex, UTF-8, and BigInt helpers |
| `src/*_test.mbt` | MoonBit tests and reference vectors |
| `cmd/interop` | MoonBit CLI bridge used by the interoperability script |
| `scripts/interop.mjs` | Cross-check matrix against the `sm-crypto-x` reference implementation |
| `skills/sm-crypto-mbt` | Agent skill for using the library |

## License

Apache-2.0
