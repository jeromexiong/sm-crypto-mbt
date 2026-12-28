///|
test "sm3 standard vectors and UTF-8 input" {
  assert_eq(
    @smx.sm3(""),
    "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b",
  )
  assert_eq(
    @smx.sm3("abc"),
    "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0",
  )
  assert_eq(
    @smx.sm3("123456"),
    "207cf410532f92a47dee245ce9b11ff71f578ebd763eb3bbea44ebd043d018fb",
  )
  assert_eq(
    @smx.sm3("中文密码😀"),
    "81a401e00315a21abd13b8c887096adcfd3f7f94d8beec3f80168a0406c4e597",
  )
  assert_eq(
    @smx.sm3("A\u0000B"),
    "8ad55d95a694ecc3a83c98528904279f0c8793ad233e806a7a284d71289c89b3",
  )
  assert_eq(
    @smx.sm3(String::repeat("a", 200)),
    "a8da99c801bbd65ec00992ed5cbef851f275e98da9fb2d4f5be184f81473d5dd",
  )
}

///|
test "sm3 HMAC vectors and empty-key fallback" {
  assert_eq(
    @smx.sm3(
      "123456",
      options=@smx.Sm3Options::new(key="0123456789abcdeffedcba9876543210"),
    ),
    "945294dd93c85729070a9d7001662342e57359f28428d766095613c9114bd9c7",
  )
  assert_eq(
    @smx.sm3(
      "The quick brown fox jumps over the lazy dog",
      options=@smx.Sm3Options::new(key=String::repeat("0b", 80)),
    ),
    "a62f1470059245fe0115cd3065f1a49d8d1151e8560ea26897016ab324ff5dee",
  )
  assert_eq(
    @smx.sm3("中文密码😀", options=@smx.Sm3Options::new(key="0abc")),
    "22bf9932245f9d074a7b727fb532c622459f0b46a28eb50f7398bfa1679cbbd8",
  )
  assert_eq(
    @smx.sm3("abc", options=@smx.Sm3Options::new(key="")),
    @smx.sm3("abc"),
  )
}

///|
test "pbkdf2-HMAC-SM3 vectors" {
  assert_eq(
    @smx.sm3Pbkdf2("password", "73616c74", iterations=1, outLength=32),
    "4612f922a1fdcefaf4312fc6f8f3322b489cbf24f2ea361b44c2bd8fa2c6dcb0",
  )
  assert_eq(
    @smx.sm3Pbkdf2("password", "73616c74", iterations=4096, outLength=32),
    "b6e8f2074c87432b78f62e5ced980fdff89e86af2f693dab1638e2b3683045dd",
  )
  assert_eq(
    @smx.sm3Pbkdf2("中文口令😀", "00", iterations=100, outLength=48),
    "cacdef6afb26c95b69e86ab02cc7135dedc07bdc3737e1209f1188e69724d6b8a602cd7bfa921c3ed551d4be7f59bd36",
  )
  assert_eq(
    @smx.sm3Pbkdf2("p", "a1b2c3d4", iterations=2, outLength=16),
    "3988bcb27fe0d7221ea52ca1258feda8",
  )
  assert_eq(
    @smx.sm3Pbkdf2("password", "73616c74"),
    @smx.sm3Pbkdf2("password", "73616c74", iterations=10000, outLength=32),
  )
}

///|
test "pbkdf2 parameter errors" {
  assert_true(
    @test.expect_error(() => @smx.sm3Pbkdf2("p", "", iterations=1, outLength=32))
    is Failure::Failure("salt is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm3Pbkdf2("p", "zz", iterations=1, outLength=32)
    })
    is Failure::Failure("salt is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm3Pbkdf2("p", "00", iterations=0, outLength=32)
    })
    is Failure::Failure("iterations is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm3Pbkdf2("p", "00", iterations=1, outLength=0)
    })
    is Failure::Failure("out length is invalid"),
  )
  assert_true(
    @test.expect_error(() => {
      @smx.sm3Pbkdf2("p", "00", iterations=1, outLength=4097)
    })
    is Failure::Failure("out length is invalid"),
  )
}
