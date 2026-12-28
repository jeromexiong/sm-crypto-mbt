///|
const K1_PRIV : String = "4c62eeb136f771702e809e0d72c8114395f7b1952a32d0f2f6d3bb52c37ae8f6"

///|
const K2_PRIV : String = "0000000000000000000000000000000000000000000000000000000000000002"

///|
const K1_PUB : String = "04842737c423bb932cb1d71a8a19c519301210e1c56dba6cfad38de1e036d3de7ab4a2927b17dc29bf2cb74bb7ea2a83b0fcaf5c757aee730cb836dbab0ea29d2d"

///|
const K2_PUB : String = "0456cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd5231b7e7e6cc8189f668535ce0f8eaf1bd6de84c182f6c8e716f780d3a970a23c3"

///|
const K1_PUB_C : String = "03842737c423bb932cb1d71a8a19c519301210e1c56dba6cfad38de1e036d3de7a"

///|
const K2_PUB_C : String = "0356cefd60d7c87c000d58ef57fa73ba4d9c0dfa08c08a7331495c2e1da3f2bd52"

///|
test "SM2 key derivation and public-key operations" {
  assert_eq(@smx.sm2GetPublicKeyFromPrivateKey(K1_PRIV), K1_PUB)
  assert_eq(@smx.sm2GetPublicKeyFromPrivateKey(K2_PRIV), K2_PUB)
  assert_eq(@smx.sm2GetPublicKeyFromPrivateKey("2"), K2_PUB)
  assert_eq(@smx.sm2CompressPublicKey(K1_PUB), K1_PUB_C)
  assert_eq(@smx.sm2CompressPublicKey(K2_PUB), K2_PUB_C)
  assert_true(@smx.sm2VerifyPublicKey(K1_PUB))
  assert_true(@smx.sm2VerifyPublicKey(K2_PUB))
  assert_true(@smx.sm2VerifyPublicKey(K1_PUB_C))
  assert_true(@smx.sm2VerifyPublicKey("06" + K1_PUB[2:].to_owned()))
  assert_true(@smx.sm2VerifyPublicKey("07" + K1_PUB[2:].to_owned()))
  assert_true(@smx.sm2ComparePublicKey(K1_PUB, K1_PUB_C))
  assert_true(@smx.sm2ComparePublicKey(K1_PUB, "06" + K1_PUB[2:].to_owned()))
  assert_eq(@smx.sm2ComparePublicKey(K1_PUB, K2_PUB), false)
  assert_eq(@smx.sm2ComparePublicKey("x", "y"), false)
  for
    bad in [
      "",
      "00",
      "0000",
      "zz",
      "05" + K1_PUB[2:].to_owned(),
      K1_PUB + "0",
      "04" + String::repeat("11", 32) + String::repeat("22", 32),
      K1_PUB[2:].to_owned(),
    ] {
    assert_eq(@smx.sm2VerifyPublicKey(bad), false)
  }
  assert_true(@smx.sm2VerifyPublicKey("02" + K2_PUB_C[2:].to_owned()))
  assert_eq(@smx.sm2VerifyPublicKey(" " + K1_PUB[1:].to_owned()), false)
  assert_true(
    @test.expect_error(() => @smx.sm2CompressPublicKey(K1_PUB[2:].to_owned()))
    is Failure::Failure("Invalid public key to compress"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm2GetPublicKeyFromPrivateKey("zz"))
    is Failure::Failure("Invalid private key"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm2GetPublicKeyFromPrivateKey("0"))
    is Failure::Failure("Invalid private key"),
  )
}

///|
test "SM2 Z values and ECDH" {
  assert_eq(
    @smx.sm2ComputeZ(K1_PUB),
    "b20fb9a21d3f844affca386d449c504be4b83962364c5388d490d6e45b89d477",
  )
  assert_eq(
    @smx.sm2ComputeZ(K1_PUB, userId="alice@example.com"),
    "1a9b5042c7fa2795338db75ae6008a5c5799735820afd9308cb0be6bcf4918d6",
  )
  assert_eq(
    @smx.sm2ComputeZ(K1_PUB, userId="自定义 ID😀"),
    "6afa3c487300110f0c56f79e35504fb117af3dad3bbef139f70710d141d3d83b",
  )
  assert_eq(
    @smx.sm2ComputeZ(K1_PUB, userId=""),
    "1355f777fbe8ffecf4fd1b5c43bf058064456a6c142dd40219bca1963b8324ae",
  )
  assert_eq(@smx.sm2ComputeZ(K1_PUB_C), @smx.sm2ComputeZ(K1_PUB))
  assert_eq(
    @smx.sm2ComputeZ(K2_PUB),
    "60371fc8ee7c0ce0aa65d8837b874cd744602ad5ac009830fa40ba371984526a",
  )
  assert_eq(@smx.sm2ComputeZ(K1_PUB[2:].to_owned()), @smx.sm2ComputeZ(K1_PUB))
  assert_eq(
    @smx.sm2Ecdh(K1_PRIV, K2_PUB),
    "8e60df69cfb324b829cfde8119fe65a45f3fa77382ad2f0e9976834302ddb369",
  )
  assert_eq(@smx.sm2Ecdh(K2_PRIV, K1_PUB), @smx.sm2Ecdh(K1_PRIV, K2_PUB))
  assert_eq(@smx.sm2Ecdh(K1_PRIV, K2_PUB_C), @smx.sm2Ecdh(K1_PRIV, K2_PUB))
  assert_true(
    @test.expect_error(() => @smx.sm2ComputeZ("zz"))
    is Failure::Failure("Invalid public key"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm2Ecdh("zz", K2_PUB))
    is Failure::Failure("Invalid private key"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm2Ecdh(K1_PRIV, "zz"))
    is Failure::Failure("Invalid public key"),
  )
}

///|
test "SM2 decrypts reference ciphertexts and handles failures" {
  let ct1 = "f9027693ac00bb54efcc76f2f77e18bbbb8eeb02cca9680b4ccfe6f0aed273b01b1191b211887d60233bdcb45d9d2e88c71796dfd9171892087c07bdcd3da71fcdbedff0e60eebb431fc6d7425212a4f34f049b9327a28bd408afcfecd21f99d3b6eb2112359"
  let ct0 = "1521924e3aa415c8bbf473dba25211add3f5b4506a255f7c82706ed1deb49c5332e3b15f57566ef7c63713f6d56e1e627402418c0341719827da42b183843151cbf2c7768d1071820445b7790af25e22e55847416514cd78ca809d877ca6fb47941f31c7fd8b13a72fc537b2dc618d82"
  let ct_empty = "7eae12bdbada7f3fbae34e672d46f52e4e7b0922ac01bcd414762438248f2aba70aa7f8cf8ab57a263f0e5d68c378cad45f1798db43eab3bd926c601f20ca733c0df444cd5866a01543636a06a1895aa646f9494cf9d9b0b890c9622ba2771d4"
  let ct_bad_utf8 = "a627c15e1ae8185f0ae22159afb7f1ef7aa7ce5829e5f95f24c43a70f73fdba7e7f99a3d16e51439c8f138bbf8696f9eb5be3d001367912354d26f6a16a22f7bd9ba7eeb5d1f386fe3ea96f03ca42e60cfee6cd3b4c38ca67271e2f7aa5d574fb7a960"
  let ct_nul = "7deb0232fc774ac67bc5f9c8cfd5b13ac4bb491449ec1561dba1c4bff6451e17625de4f105676bbb3ba3ed921d120c40f3920b338104a29181aa88ffeb28f6ae7603bad81eae594f841fd47ffe5aedc930134ec3b52c55b0c1ed45b378db34e52b1b72"
  assert_eq(@smx.sm2Decrypt(ct1, K1_PRIV), "123456")
  assert_eq(@smx.sm2Decrypt(ct1.to_upper(), K1_PRIV), "123456")
  assert_eq(@smx.sm2Decrypt(ct0, K1_PRIV, cipherMode=0), "中文密码😀")
  assert_eq(@smx.sm2Decrypt(ct_empty, K1_PRIV), "")
  assert_eq(@smx.sm2Decrypt(ct_nul, K1_PRIV), "A\u0000B")
  assert_true(
    @test.expect_error(() => @smx.sm2Decrypt(ct_bad_utf8, K1_PRIV))
    is Failure::Failure("Malformed UTF-8 data"),
  )
  assert_eq(@smx.sm2Decrypt(ct1, K2_PRIV), "")
  assert_eq(@smx.sm2Decrypt(ct1, K1_PRIV, cipherMode=0), "")
  for
    bad in [
      "",
      "00",
      "zz",
      String::repeat("00", 95),
      ct1 + "0",
      " " + ct1[1:].to_owned(),
    ] {
    assert_eq(@smx.sm2Decrypt(bad, K1_PRIV), "")
  }
  assert_true(
    @test.expect_error(() => @smx.sm2Decrypt("00", "zz"))
    is Failure::Failure("Invalid private key"),
  )
}

///|
// MoonBit's wasm-gc core runtime exposes no platform entropy; random SM2
// operations fail closed there with `rng failed`. The default wasm (WASI),
// JavaScript, and native targets provide entropy and run these tests.
#cfg(any(target="native", target="js", target="wasm"))
test "SM2 encrypt/decrypt round trips" {
  for public_key in [K1_PUB, K1_PUB_C, "06" + K1_PUB[2:].to_owned()] {
    for mode in [0, 1] {
      for
        message in [
          "",
          "123456",
          "中文密码😀",
          "A\u0000B",
          String::repeat("x", 100),
        ] {
        let cipher = @smx.sm2Encrypt(message, public_key, cipherMode=mode)
        assert_eq(@smx.sm2Decrypt(cipher, K1_PRIV, cipherMode=mode), message)
      }
    }
  }
  assert_eq(@smx.sm2Encrypt("", K1_PUB).length(), 192)
  assert_true(
    @test.expect_error(() => @smx.sm2Encrypt("hi", "zz"))
    is Failure::Failure("Invalid public key"),
  )
  let other_mode = @smx.sm2Encrypt("hi", K1_PUB, cipherMode=2)
  assert_eq(@smx.sm2Decrypt(other_mode, K1_PRIV, cipherMode=1), "hi")
}

///|
test "SM2 verifies sm-crypto reference signatures" {
  let raw = "43308f855c3f7dcbb334c1f365f7021dc43522a43be64bca791e0fcef1ff01524475cc76eafd8aeb4054742c0025a1f8652763079a4609f4992df11ad09ccbeb"
  let der = "3045022100867b0ce0d99b343950bdb60f02b8fb0351b52b7dc06b5c71b051a9d423389cb002203bba84f80d59be37e2adf1d0e22e4762a316ee9f302517c8ae31bdd2a40ffb80"
  let nohash = "9f281ee776fcdb7486299897bdf381d91cc6d3a119938b1602822e809a2b429c4e50ec83e5cef2f0b26ca111605f12c77bfde8c1666d3fc5a04ebf01fafa424d"
  assert_true(@smx.sm2VerifySignature("hello", raw, K1_PUB))
  assert_true(@smx.sm2VerifySignature("hello", raw, K1_PUB_C))
  assert_true(
    @smx.sm2VerifySignature("hello", raw, "06" + K1_PUB[2:].to_owned()),
  )
  assert_true(
    @smx.sm2VerifySignature(
      "hello",
      der,
      K1_PUB,
      options=@smx.Sm2VerifyOptions::new(der=true, userId="alice@example.com"),
    ),
  )
  assert_true(
    @smx.sm2VerifySignature(
      "hello",
      nohash,
      K1_PUB,
      options=@smx.Sm2VerifyOptions::new(hash=false),
    ),
  )
  assert_eq(@smx.sm2VerifySignature("hello!", raw, K1_PUB), false)
  assert_eq(@smx.sm2VerifySignature("hello", raw, K2_PUB), false)
  assert_eq(@smx.sm2VerifySignature("hello", der, K1_PUB), false)
  assert_eq(@smx.sm2VerifySignature("hello", nohash, K1_PUB), false)
  for
    bad in [
      "",
      "1",
      String::repeat("01", 32),
      String::repeat("01", 64),
      "3006020100020100",
      "3000",
      "3080020101020101",
      "zz",
      String::repeat("01", 63) + "zz",
    ] {
    assert_eq(@smx.sm2VerifySignature("hi", bad, K1_PUB), false)
    assert_eq(
      @smx.sm2VerifySignature(
        "hi",
        bad,
        K1_PUB,
        options=@smx.Sm2VerifyOptions::new(der=true),
      ),
      false,
    )
  }
  assert_eq(
    @smx.sm2VerifySignature(
      "hello",
      raw[0:64].to_owned() + "00" + raw[64:].to_owned(),
      K1_PUB,
    ),
    false,
  )
  assert_eq(
    @smx.sm2VerifySignature("hello", " " + raw[1:].to_owned(), K1_PUB),
    false,
  )
  assert_eq(@smx.sm2VerifySignature("hello", raw + "00", K1_PUB), false)
  assert_eq(
    @smx.sm2VerifySignature(
      "hello",
      " " + der[1:].to_owned(),
      K1_PUB,
      options=@smx.Sm2VerifyOptions::new(der=true),
    ),
    false,
  )
  assert_eq(
    @smx.sm2VerifySignature(
      "hello",
      der + "0",
      K1_PUB,
      options=@smx.Sm2VerifyOptions::new(der=true),
    ),
    false,
  )
  assert_eq(@smx.sm2VerifySignature("hello", raw, "zz"), false)
}

///|
#cfg(any(target="native", target="js", target="wasm"))
test "SM2 sign/verify options matrix" {
  for kp in [(K1_PRIV, K1_PUB), (K2_PRIV, K2_PUB)] {
    for hash in [true, false] {
      for der in [true, false] {
        for userId in ["1234567812345678", "", "自定义 ID😀"] {
          for message in ["hello", "中文", "", "A\u0000B"] {
            let sign_opts = @smx.Sm2SignOptions::new(der~, hash~, userId~)
            let verify_opts = @smx.Sm2VerifyOptions::new(der~, hash~, userId~)
            let signature = @smx.sm2Sign(message, kp.0, options=sign_opts)
            if der {
              assert_eq(signature[0:2].to_owned(), "30")
            } else {
              assert_eq(signature.length(), 128)
            }
            assert_true(
              @smx.sm2VerifySignature(
                message,
                signature,
                kp.1,
                options=verify_opts,
              ),
            )
            assert_eq(
              @smx.sm2VerifySignature(
                message + "!",
                signature,
                kp.1,
                options=verify_opts,
              ),
              false,
            )
            let mismatch_expected = if hash { false } else { true }
            assert_eq(
              @smx.sm2VerifySignature(
                message,
                signature,
                kp.1,
                options=@smx.Sm2VerifyOptions::new(der~, hash~, userId="other"),
              ),
              mismatch_expected,
            )
          }
        }
      }
    }
  }
  let default_sig = @smx.sm2Sign("hi", K1_PRIV)
  assert_eq(default_sig.length(), 128)
  assert_true(@smx.sm2VerifySignature("hi", default_sig, K1_PUB))
  let override_sig = @smx.sm2Sign(
    "hi",
    K1_PRIV,
    options=@smx.Sm2SignOptions::new(publicKey=K2_PUB),
  )
  assert_eq(@smx.sm2VerifySignature("hi", override_sig, K2_PUB), false)
  let raw_pub_sig = @smx.sm2Sign(
    "hi",
    K1_PRIV,
    options=@smx.Sm2SignOptions::new(publicKey=K1_PUB[2:].to_owned()),
  )
  assert_true(@smx.sm2VerifySignature("hi", raw_pub_sig, K1_PUB))
  assert_true(
    @test.expect_error(() => @smx.sm2Sign("hi", "zz"))
    is Failure::Failure("Invalid private key"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm2Sign("hi", "0"))
    is Failure::Failure("Invalid private key"),
  )
}

///|
#cfg(any(target="native", target="js", target="wasm"))
test "SM2 key generation, getPoint, and readiness hook" {
  @smx.ensureSm2Ready()
  let kp = @smx.sm2GenerateKeyPair()
  assert_eq(kp.privateKey.length(), 64)
  assert_eq(kp.publicKey.length(), 130)
  assert_eq(kp.publicKey[0:2].to_owned(), "04")
  assert_true(@smx.sm2VerifyPublicKey(kp.publicKey))
  assert_eq(@smx.sm2GetPublicKeyFromPrivateKey(kp.privateKey), kp.publicKey)
  let pt = @smx.sm2GetPoint()
  assert_eq(pt.privateKey.length(), 64)
  assert_eq(pt.publicKey.length(), 130)
  assert_eq(pt.k, pt.privateKey)
  assert_eq(pt.x1, pt.publicKey[2:66].to_owned())
  assert_eq(@smx.sm2GetPublicKeyFromPrivateKey(pt.privateKey), pt.publicKey)
  assert_true(@smx.sm2VerifyPublicKey(pt.publicKey))
}
