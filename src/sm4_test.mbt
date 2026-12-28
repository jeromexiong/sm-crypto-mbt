///|
fn sm4_text(result : @smx.Sm4Result) -> String {
  match result {
    @smx.Text(value) => value
    @smx.Raw(_) => ""
  }
}

///|
fn sm4_raw_hex(result : @smx.Sm4Result) -> String {
  match result {
    @smx.Text(_) => ""
    @smx.Raw(value) => @hex.encode(value)
  }
}

///|
test "SM4 ECB/CBC reference ciphertexts" {
  let key = "0123456789abcdeffedcba9876543210"
  let iv = "000102030405060708090a0b0c0d0e0f"
  assert_eq(
    sm4_text(@smx.sm4Encrypt("123456", key)),
    "13c71106a5aad6efddd2476f44565f37",
  )
  assert_eq(
    sm4_text(@smx.sm4Encrypt("中文密码😀", key)),
    "c043ca8ad5f2dfc92a76a25bf1e4bb8b002a8a4efa863ccad024ac0300bb40d2",
  )
  assert_eq(
    sm4_text(
      @smx.sm4Encrypt(
        "00112233445566778899aabbccddeeff",
        key,
        options=@smx.Sm4Options::new(padding="none"),
      ),
    ),
    "997bb0136400ccfc357a77be8b83a8d85840dbb4578774a34eaf8d2ce80434b7",
  )
  assert_eq(
    sm4_text(
      @smx.sm4Encrypt(
        "123456",
        key,
        options=@smx.Sm4Options::new(padding="pkcs#7", mode="cbc", iv~),
      ),
    ),
    "1b96f27b7f523118539b416810c91d4d",
  )
  assert_eq(
    sm4_text(
      @smx.sm4Encrypt(
        String::repeat("a", 32),
        key,
        options=@smx.Sm4Options::new(padding="pkcs#5", mode="cbc", iv~),
      ),
    ),
    "be3f4703934470c710623f9140b1444cbf6101d525df01113437e6f7875224fe739cacd58bcf601a591e985f68e060f7",
  )
  assert_eq(
    sm4_text(
      @smx.sm4Encrypt(
        "123456",
        key,
        options=@smx.Sm4Options::new(padding="none"),
      ),
    ),
    "",
  )
}

///|
test "SM4 decrypts reference ciphertexts and raw output" {
  let key = "0123456789abcdeffedcba9876543210"
  let iv = "000102030405060708090a0b0c0d0e0f"
  assert_eq(
    sm4_text(@smx.sm4Decrypt("13c71106a5aad6efddd2476f44565f37", key)),
    "123456",
  )
  assert_eq(
    sm4_text(
      @smx.sm4Decrypt(
        "1b96f27b7f523118539b416810c91d4d",
        key,
        options=@smx.Sm4Options::new(padding="pkcs#7", mode="cbc", iv~),
      ),
    ),
    "123456",
  )
  assert_eq(
    sm4_text(
      @smx.sm4Decrypt(
        "be3f4703934470c710623f9140b1444cbf6101d525df01113437e6f7875224fe739cacd58bcf601a591e985f68e060f7",
        key,
        options=@smx.Sm4Options::new(padding="pkcs#5", mode="cbc", iv~),
      ),
    ),
    String::repeat("a", 32),
  )
  assert_eq(
    sm4_raw_hex(
      @smx.sm4Encrypt(
        "123456",
        key,
        options=@smx.Sm4Options::new(output="array"),
      ),
    ),
    "13c71106a5aad6efddd2476f44565f37",
  )
  assert_eq(
    sm4_raw_hex(
      @smx.sm4Decrypt(
        "13c71106a5aad6efddd2476f44565f37",
        key,
        options=@smx.Sm4Options::new(output="array"),
      ),
    ),
    "313233343536",
  )
}

///|
test "SM4 round trips and error semantics" {
  let key = "0123456789abcdeffedcba9876543210"
  let iv = "000102030405060708090a0b0c0d0e0f"
  for mode in ["", "ecb", "cbc"] {
    for padding in ["pkcs#5", "pkcs#7", "none", ""] {
      let opts = @smx.Sm4Options::new(padding~, mode~, iv~)
      let message = "国密 SM4: " + padding + "/" + mode + " \u0000!"
      let cipher = sm4_text(@smx.sm4Encrypt(message, key, options=opts))
      if padding == "pkcs#5" || padding == "pkcs#7" {
        assert_eq(sm4_text(@smx.sm4Decrypt(cipher, key, options=opts)), message)
      }
    }
  }
  assert_eq(
    sm4_text(
      @smx.sm4Decrypt(
        sm4_text(
          @smx.sm4Encrypt(
            "0123456789abcdef",
            key,
            options=@smx.Sm4Options::new(padding="none"),
          ),
        ),
        key,
        options=@smx.Sm4Options::new(padding="none"),
      ),
    ),
    "0123456789abcdef",
  )
  assert_true(
    @test.expect_error(() => @smx.sm4Encrypt("hi", "0123"))
    is Failure::Failure("key is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm4Encrypt(
        "hi",
        key,
        options=@smx.Sm4Options::new(mode="cbc", iv="0011"),
      )
    })
    is Failure::Failure("iv is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm4Encrypt("hi", key, options=@smx.Sm4Options::new(mode="cbc"))
    })
    is Failure::Failure("iv is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm4Decrypt("dadcfc5257e97d94ca72868c482aaf51", key)
    })
    is Failure::Failure("padding is invalid"),
  )
}

///|
test "SM4-CTR reference vector and errors" {
  let raw_counter = String::from_array(
    Array::makei(16, i => i.unsafe_to_char()),
  )
  assert_eq(
    sm4_text(
      @smx.sm4Encrypt(
        raw_counter,
        "0123456789abcdeffedcba9876543210",
        options=@smx.Sm4Options::new(padding="none"),
      ),
    ),
    "06989c613da668ad2a8df782e1a8f96a",
  )
  let data = "00112233445566778899aabbccddeeff001122"
  let key = "0123456789abcdeffedcba9876543210"
  let iv = "000102030405060708090a0b0c0d0e0f"
  let cipher = @smx.sm4CtrCrypt(data, key, iv)
  assert_eq(cipher, "0689be5279f30edaa2145d392d7517956f162f")
  assert_eq(@smx.sm4CtrCrypt(cipher, key, iv), data)
  assert_true(
    @test.expect_error(() => @smx.sm4CtrCrypt("zz", key, iv))
    is Failure::Failure("data is invalid"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm4CtrCrypt(data, "00", iv))
    is Failure::Failure("key is invalid"),
  )
  assert_true(
    @test.expect_error(() => @smx.sm4CtrCrypt(data, key, "00"))
    is Failure::Failure("iv is invalid"),
  )
}
