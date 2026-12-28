///|
/// Public data shapes shared with the sm-crypto-x API contract.
pub struct Sm2KeyPair {
  privateKey : String
  publicKey : String
}

///|
pub struct Sm2Point {
  privateKey : String
  publicKey : String
  k : String
  x1 : String
}

///|
pub struct Sm2SignOptions {
  der : Bool
  hash : Bool
  publicKey : String?
  userId : String?
}

///|
pub fn Sm2SignOptions::new(
  der~ : Bool = false,
  hash~ : Bool = true,
  publicKey? : String,
  userId? : String,
) -> Sm2SignOptions {
  { der, hash, publicKey, userId, }
}

///|
pub struct Sm2VerifyOptions {
  der : Bool
  hash : Bool
  userId : String?
}

///|
pub fn Sm2VerifyOptions::new(
  der~ : Bool = false,
  hash~ : Bool = true,
  userId? : String,
) -> Sm2VerifyOptions {
  { der, hash, userId, }
}

///|
pub struct Sm3Options {
  key : String?
}

///|
pub fn Sm3Options::new(key? : String) -> Sm3Options {
  { key, }
}

///|
pub struct Sm4Options {
  padding : String?
  mode : String?
  iv : String?
  output : String?
}

///|
pub fn Sm4Options::new(
  padding? : String,
  mode? : String,
  iv? : String,
  output? : String,
) -> Sm4Options {
  { padding, mode, iv, output, }
}

///|
/// SM4 output is a static sum type in MoonBit: `Text` mirrors the string
/// result (hex ciphertext or decoded plaintext), while `Raw` mirrors the
/// UTS `output: "array"` branch.
pub enum Sm4Result {
  Text(String)
  Raw(Bytes)
}
