///|
/// Small command-line bridge used by `scripts/interop.mjs` to exercise the
/// MoonBit implementation against sm-crypto-x's JavaScript reference.
fn parse_uint(s : String) -> Int32 {
  let bytes = @utf8.encode(s)
  let mut n = 0
  for i = 0; i < bytes.length(); i = i + 1 {
    n = n * 10 + (bytes[i].to_int() - 48)
  }
  n
}

///|
fn bool_arg(s : String) -> Bool {
  s == "1"
}

///|
fn main {
  let raw_args = @env.args()
  // Native/wasm runtimes put argv[0] first; Node's JS target exposes the
  // interpreter path before the generated script path.
  let start = if raw_args.length() > 1 && raw_args[1].has_suffix(".js") {
    2
  } else {
    1
  }
  let args : Array[String] = [""]
  for i = start; i < raw_args.length(); i = i + 1 {
    args.push(raw_args[i])
  }
  if args.length() < 2 {
    println("usage: moon run cmd/interop -- <operation> [args...]")
    return
  }
  let op = args[1]
  match op {
    "sm2_pub" => println(@smx.sm2GetPublicKeyFromPrivateKey(args[2]))
    "sm2_compress" => println(@smx.sm2CompressPublicKey(args[2]))
    "sm2_verify_pub" => println(@smx.sm2VerifyPublicKey(args[2]).to_string())
    "sm2_compare" =>
      println(@smx.sm2ComparePublicKey(args[2], args[3]).to_string())
    "sm2_z" => println(@smx.sm2ComputeZ(args[2], userId=args[3]))
    "sm2_ecdh" => println(@smx.sm2Ecdh(args[2], args[3]))
    "sm2_enc" =>
      println(@smx.sm2Encrypt(args[2], args[3], cipherMode=parse_uint(args[4])))
    "sm2_dec" => {
      let plain = @smx.sm2Decrypt(
        args[2],
        args[3],
        cipherMode=parse_uint(args[4]),
      )
      println(@hex.encode(@utf8.encode(plain)))
    }
    "sm2_sign" => {
      let der = bool_arg(args[4])
      let hash = bool_arg(args[5])
      let uid = args[6]
      let public_override = args[7]
      let opts = if public_override == "-" {
        @smx.Sm2SignOptions::new(der~, hash~, userId=uid)
      } else {
        @smx.Sm2SignOptions::new(
          der~,
          hash~,
          userId=uid,
          publicKey=public_override,
        )
      }
      println(@smx.sm2Sign(args[2], args[3], options=opts))
    }
    "sm2_verify" => {
      let opts = @smx.Sm2VerifyOptions::new(
        der=bool_arg(args[5]),
        hash=bool_arg(args[6]),
        userId=args[7],
      )
      println(
        @smx.sm2VerifySignature(args[2], args[3], args[4], options=opts).to_string(),
      )
    }
    "sm2_keygen" => {
      let kp = @smx.sm2GenerateKeyPair()
      println(kp.privateKey + "," + kp.publicKey)
    }
    "sm3" => println(@smx.sm3(args[2]))
    "sm3_hmac" =>
      println(@smx.sm3(args[2], options=@smx.Sm3Options::new(key=args[3])))
    "pbkdf2" =>
      println(
        @smx.sm3Pbkdf2(
          args[2],
          args[3],
          iterations=parse_uint(args[4]),
          outLength=parse_uint(args[5]),
        ),
      )
    "sm4_enc" => {
      let opts = @smx.Sm4Options::new(
        padding=args[4],
        mode=args[5],
        iv=args[6],
        output=args[7],
      )
      let result = @smx.sm4Encrypt(args[2], args[3], options=opts)
      match result {
        @smx.Text(value) => println(value)
        @smx.Raw(value) => println(@hex.encode(value))
      }
    }
    "sm4_dec" => {
      let opts = @smx.Sm4Options::new(
        padding=args[4],
        mode=args[5],
        iv=args[6],
        output=args[7],
      )
      let result = @smx.sm4Decrypt(args[2], args[3], options=opts)
      match result {
        @smx.Text(value) => println(@hex.encode(@utf8.encode(value)))
        @smx.Raw(value) => println(@hex.encode(value))
      }
    }
    "sm4_ctr" => println(@smx.sm4CtrCrypt(args[2], args[3], args[4]))
    _ => println("unknown operation: " + op)
  }
}
