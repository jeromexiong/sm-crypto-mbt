///|
const SM2_P_HEX : String = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF"

///|
const SM2_A_HEX : String = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC"

///|
const SM2_B_HEX : String = "28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93"

///|
const SM2_GX_HEX : String = "32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7"

///|
const SM2_GY_HEX : String = "BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0"

///|
const SM2_N_HEX : String = "FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123"

///|
const SM2_DEFAULT_USER_ID : String = "1234567812345678"

///|
let sm2_p_value : @bigint.BigInt = bigint_from_hex_const(SM2_P_HEX)

///|
let sm2_a_value : @bigint.BigInt = bigint_from_hex_const(SM2_A_HEX)

///|
let sm2_b_value : @bigint.BigInt = bigint_from_hex_const(SM2_B_HEX)

///|
let sm2_n_value : @bigint.BigInt = bigint_from_hex_const(SM2_N_HEX)

///|
let sm2_gx_value : @bigint.BigInt = bigint_from_hex_const(SM2_GX_HEX)

///|
let sm2_gy_value : @bigint.BigInt = bigint_from_hex_const(SM2_GY_HEX)

///|
fn sm2_g_point() -> Sm2Affine {
  { x: sm2_gx_value, y: sm2_gy_value, }
}

///|
fn sm2_const_bytes(s : String) -> Bytes {
  match hex_decode_strict(s) {
    Some(v) => v
    None => abort("invalid built-in curve constant")
  }
}

///|
fn sm2_append_bytes(out : Array[Byte], data : Bytes) -> Unit {
  for i = 0; i < data.length(); i = i + 1 {
    out.push(data[i])
  }
}

///|
priv struct Sm2Affine {
  x : @bigint.BigInt
  y : @bigint.BigInt
}

///|
priv struct Sm2Jac {
  x : @bigint.BigInt
  y : @bigint.BigInt
  z : @bigint.BigInt
}

///|
fn sm2_jac_infinity() -> Sm2Jac {
  let zero = bigint_zero_value
  { x: zero, y: zero, z: zero, }
}

///|
fn sm2_jac_from_affine(pt : Sm2Affine) -> Sm2Jac {
  { x: pt.x, y: pt.y, z: bigint_one_value, }
}

///|
fn sm2_jac_double(
  pt : Sm2Jac,
  p : @bigint.BigInt,
  a : @bigint.BigInt,
) -> Sm2Jac {
  let zero = bigint_zero_value
  if pt.z == zero || pt.y == zero {
    return sm2_jac_infinity()
  }
  let y2 = pt.y * pt.y % p
  let xy2 = pt.x * y2 % p
  let s = xy2 * 4 % p
  let z2 = pt.z * pt.z % p
  let z4 = z2 * z2 % p
  let x2 = pt.x * pt.x % p
  let m = (x2 * 3 + a * z4) % p
  let x3 = bigint_mod(m * m - s * 2, p)
  let y4 = y2 * y2 % p
  let y3 = bigint_mod(m * (s - x3) - y4 * 8, p)
  let z3 = pt.y * pt.z * 2 % p
  { x: x3, y: y3, z: z3, }
}

///|
fn sm2_jac_add(
  p1 : Sm2Jac,
  p2 : Sm2Jac,
  p : @bigint.BigInt,
  a : @bigint.BigInt,
) -> Sm2Jac {
  let zero = bigint_zero_value
  if p1.z == zero {
    return p2
  }
  if p2.z == zero {
    return p1
  }
  let z1z1 = p1.z * p1.z % p
  let z2z2 = p2.z * p2.z % p
  let u1 = p1.x * z2z2 % p
  let u2 = p2.x * z1z1 % p
  let s1 = p1.y * z2z2 % p * p2.z % p
  let s2 = p2.y * z1z1 % p * p1.z % p
  if u1 == u2 {
    if s1 != s2 {
      return sm2_jac_infinity()
    }
    return sm2_jac_double(p1, p, a)
  }
  let h = bigint_mod(u2 - u1, p)
  let r = bigint_mod(s2 - s1, p)
  let h2 = h * h % p
  let h3 = h2 * h % p
  let u1h2 = u1 * h2 % p
  let x3 = bigint_mod(r * r - h3 - u1h2 * 2, p)
  let y3 = bigint_mod(r * (u1h2 - x3) - s1 * h3, p)
  let z3 = h * p1.z % p * p2.z % p
  { x: x3, y: y3, z: z3, }
}

///|
fn sm2_scalar_mul(
  scalar : @bigint.BigInt,
  pt : Sm2Affine,
  p : @bigint.BigInt,
  a : @bigint.BigInt,
) -> Sm2Jac {
  let n = sm2_n_value
  let mut k = bigint_mod(scalar, n)
  let zero = bigint_zero_value
  let one = bigint_one_value
  let mut result = sm2_jac_infinity()
  let mut addend = sm2_jac_from_affine(pt)
  while k > zero {
    if (k & one) != zero {
      result = sm2_jac_add(result, addend, p, a)
    }
    addend = sm2_jac_double(addend, p, a)
    k = k >> 1
  }
  result
}

///|
fn sm2_jac_to_affine(pt : Sm2Jac, p : @bigint.BigInt) -> Sm2Affine? {
  if pt.z == bigint_zero_value {
    return None
  }
  let z_inv = pt.z.pow(p - 2, modulus=p)
  let z2 = z_inv * z_inv % p
  let x = pt.x * z2 % p
  let y = pt.y * z2 % p * z_inv % p
  Some({ x, y, })
}

///|
fn sm2_parse_private(priv_hex : String) -> @bigint.BigInt? {
  let bytes = match strict_hex_int_to_bytes(priv_hex) {
    Some(v) => v
    None => return None
  }
  let d = bigint_mod(bigint_from_be_bytes(bytes), sm2_n_value)
  if d == bigint_zero_value {
    None
  } else {
    Some(d)
  }
}

///|
fn sm2_random_scalar() -> @bigint.BigInt raise Failure {
  let n = sm2_n_value
  let zero = bigint_zero_value
  while true {
    let bytes = match @env.rand(32) {
      Some(v) => v
      None => raise Failure("rng failed")
    }
    let value = bigint_mod(bigint_from_be_bytes(bytes), n)
    if value != zero {
      return value
    }
  }
  raise Failure("rng failed")
}

///|
fn sm2_decode_point(hex : String) -> Sm2Affine? {
  let bs = @utf8.encode(hex)
  let n = bs.length()
  if n < 2 || n % 2 != 0 {
    return None
  }
  let hi = hex_nibble(bs[0])
  let lo = hex_nibble(bs[1])
  if hi < 0 || lo < 0 {
    return None
  }
  let prefix = (hi << 4) | lo
  let p = sm2_p_value
  let a = sm2_a_value
  let b = sm2_b_value
  let zero = bigint_zero_value
  let one = bigint_one_value
  if prefix == 2 || prefix == 3 {
    if n != 66 {
      return None
    }
    let xb = match hex_decode_strict(hex[2:66].to_owned()) {
      Some(v) => v
      None => return None
    }
    let x = bigint_mod(bigint_from_be_bytes(xb), p)
    let x2 = x * x % p
    let alpha = bigint_mod(x2 * x % p + a * x % p + b, p)
    let mut y = alpha.pow((p + 1) / 4, modulus=p)
    if y * y % p != alpha {
      return None
    }
    let want_odd = prefix == 3
    let y_odd = (y & one) != zero
    if y_odd != want_odd {
      y = bigint_mod(p - y, p)
    }
    if ((y & one) != zero) != want_odd {
      return None
    }
    if y == zero && want_odd {
      return None
    }
    return Some({ x, y, })
  }
  if prefix == 4 || prefix == 6 || prefix == 7 {
    if n != 130 {
      return None
    }
    let xb = match hex_decode_strict(hex[2:66].to_owned()) {
      Some(v) => v
      None => return None
    }
    let yb = match hex_decode_strict(hex[66:130].to_owned()) {
      Some(v) => v
      None => return None
    }
    let x = bigint_mod(bigint_from_be_bytes(xb), p)
    let y = bigint_mod(bigint_from_be_bytes(yb), p)
    let lhs = y * y % p
    let x2 = x * x % p
    let rhs = bigint_mod(x2 * x % p + a * x % p + b, p)
    if lhs != rhs {
      return None
    }
    return Some({ x, y, })
  }
  None
}

///|
fn sm2_pub_from_scalar(d : @bigint.BigInt) -> String? {
  let p = sm2_p_value
  let jac = sm2_scalar_mul(d, sm2_g_point(), p, sm2_a_value)
  match sm2_jac_to_affine(jac, p) {
    Some(pt) => Some("04" + bigint_to_hex32(pt.x) + bigint_to_hex32(pt.y))
    None => None
  }
}

///|
fn sm2_generate_raw() -> (String, String) raise Failure {
  let d = sm2_random_scalar()
  match sm2_pub_from_scalar(d) {
    Some(public_hex) => (bigint_to_hex32(d), public_hex)
    None => raise Failure("rng failed")
  }
}

///|
pub fn sm2GetPublicKeyFromPrivateKey(
  privateKey : String,
) -> String raise Failure {
  let d = match sm2_parse_private(privateKey) {
    Some(v) => v
    None => raise Failure("Invalid private key")
  }
  match sm2_pub_from_scalar(d) {
    Some(v) => v
    None => raise Failure("Invalid private key")
  }
}

///|
fn sm2_jsbn_digit(b : Byte) -> Int32 {
  let c = b.to_int()
  if c >= 48 && c <= 57 {
    c - 48
  } else if c >= 97 && c <= 122 {
    c - 87
  } else if c >= 65 && c <= 90 {
    c - 55
  } else {
    -1
  }
}

///|
pub fn sm2CompressPublicKey(publicKey : String) -> String raise Failure {
  let bs = @utf8.encode(publicKey)
  if bs.length() != 130 {
    raise Failure("Invalid public key to compress")
  }
  for i = 0; i < bs.length(); i = i + 1 {
    if bs[i].to_int() >= 128 {
      raise Failure("Invalid public key to compress")
    }
  }
  let x_hex = publicKey[2:66].to_owned()
  let mut odd = 0
  for i = 129; i >= 66; i = i - 1 {
    let d = sm2_jsbn_digit(bs[i])
    if d >= 0 {
      odd = d & 1
      break
    }
  }
  (if odd == 1 { "03" } else { "02" }) + x_hex
}

///|
pub fn sm2VerifyPublicKey(publicKey : String) -> Bool {
  match sm2_decode_point(publicKey) {
    Some(_) => true
    None => false
  }
}

///|
pub fn sm2ComparePublicKey(publicKey1 : String, publicKey2 : String) -> Bool {
  let p1 = match sm2_decode_point(publicKey1) {
    Some(v) => v
    None => return false
  }
  let p2 = match sm2_decode_point(publicKey2) {
    Some(v) => v
    None => return false
  }
  p1.x == p2.x && p1.y == p2.y
}

///|
fn sm2_compute_z_raw(
  publicKey : String,
  userId : String,
) -> String raise Failure {
  let bs = @utf8.encode(publicKey)
  let (px, py) = if bs.length() == 128 {
    for i = 0; i < bs.length(); i = i + 1 {
      if bs[i].to_int() >= 128 {
        raise Failure("Invalid public key")
      }
    }
    let x = match hex_decode_strict(publicKey[0:64].to_owned()) {
      Some(v) => v
      None => raise Failure("Invalid public key")
    }
    let y = match hex_decode_strict(publicKey[64:128].to_owned()) {
      Some(v) => v
      None => raise Failure("Invalid public key")
    }
    (x, y)
  } else {
    let pt = match sm2_decode_point(publicKey) {
      Some(v) => v
      None => raise Failure("Invalid public key")
    }
    (pt.x.to_octets(length=32), pt.y.to_octets(length=32))
  }
  let uid = @utf8.encode(userId)
  let entl = uid.length() * 8
  let data : Array[Byte] = []
  data.push(((entl >> 8) & 255).to_byte())
  data.push((entl & 255).to_byte())
  sm2_append_bytes(data, uid)
  sm2_append_bytes(data, sm2_const_bytes(SM2_A_HEX))
  sm2_append_bytes(data, sm2_const_bytes(SM2_B_HEX))
  sm2_append_bytes(data, sm2_const_bytes(SM2_GX_HEX))
  sm2_append_bytes(data, sm2_const_bytes(SM2_GY_HEX))
  sm2_append_bytes(data, px)
  sm2_append_bytes(data, py)
  hex_encode(sm3_digest_bytes(Bytes::from_array(data)))
}

///|
pub fn sm2ComputeZ(
  publicKey : String,
  userId? : String,
) -> String raise Failure {
  let uid = match userId {
    Some(v) => v
    None => SM2_DEFAULT_USER_ID
  }
  sm2_compute_z_raw(publicKey, uid)
}

///|
fn sm2_hash_to_scalar(
  msg : Bytes,
  publicKey : String,
  userId : String,
) -> @bigint.BigInt raise Failure {
  let z_hex = sm2_compute_z_raw(publicKey, userId)
  let z = match hex_decode_strict(z_hex) {
    Some(v) => v
    None => raise Failure("Invalid public key")
  }
  let data : Array[Byte] = []
  sm2_append_bytes(data, z)
  sm2_append_bytes(data, msg)
  let digest = sm3_digest_bytes(Bytes::from_array(data))
  bigint_mod(bigint_from_be_bytes(digest), sm2_n_value)
}

///|
fn sm2_kdf(z : Bytes, len : Int32) -> Bytes {
  let out : Array[Byte] = []
  let mut counter = 1U
  while out.length() < len {
    let input : Array[Byte] = []
    sm2_append_bytes(input, z)
    input.push(((counter >> 24) & 0xffU).to_byte())
    input.push(((counter >> 16) & 0xffU).to_byte())
    input.push(((counter >> 8) & 0xffU).to_byte())
    input.push((counter & 0xffU).to_byte())
    let digest = sm3_digest_bytes(Bytes::from_array(input))
    let take = if len - out.length() < 32 { len - out.length() } else { 32 }
    for i = 0; i < take; i = i + 1 {
      out.push(digest[i])
    }
    counter = counter + 1U
  }
  Bytes::from_array(out)
}

///|
pub fn sm2Encrypt(
  message : String,
  publicKey : String,
  cipherMode~ : Int32 = 1,
) -> String raise Failure {
  let pub_pt = match sm2_decode_point(publicKey) {
    Some(v) => v
    None => raise Failure("Invalid public key")
  }
  let k = sm2_random_scalar()
  let p = sm2_p_value
  let a = sm2_a_value
  let c1 = match sm2_jac_to_affine(sm2_scalar_mul(k, sm2_g_point(), p, a), p) {
    Some(v) => v
    None => raise Failure("rng failed")
  }
  let p2 = match sm2_jac_to_affine(sm2_scalar_mul(k, pub_pt, p, a), p) {
    Some(v) => v
    None => raise Failure("Invalid public key")
  }
  let x1 = c1.x.to_octets(length=32)
  let y1 = c1.y.to_octets(length=32)
  let x2 = p2.x.to_octets(length=32)
  let y2 = p2.y.to_octets(length=32)
  let msg = @utf8.encode(message)
  let c3_data : Array[Byte] = []
  sm2_append_bytes(c3_data, x2)
  sm2_append_bytes(c3_data, msg)
  sm2_append_bytes(c3_data, y2)
  let c3 = sm3_digest_bytes(Bytes::from_array(c3_data))
  let z : Array[Byte] = []
  sm2_append_bytes(z, x2)
  sm2_append_bytes(z, y2)
  let mask = sm2_kdf(Bytes::from_array(z), msg.length())
  let c2 : Array[Byte] = []
  for i = 0; i < msg.length(); i = i + 1 {
    c2.push(msg[i] ^ mask[i])
  }
  let c1_hex = hex_encode(x1) + hex_encode(y1)
  let c2_hex = hex_encode(Bytes::from_array(c2))
  let c3_hex = hex_encode(c3)
  if cipherMode == 0 {
    c1_hex + c2_hex + c3_hex
  } else {
    c1_hex + c3_hex + c2_hex
  }
}

///|
pub fn sm2Decrypt(
  cipherText : String,
  privateKey : String,
  cipherMode~ : Int32 = 1,
) -> String raise Failure {
  let d = match sm2_parse_private(privateKey) {
    Some(v) => v
    None => raise Failure("Invalid private key")
  }
  if !is_hex_string(cipherText) || @utf8.encode(cipherText).length() < 192 {
    return ""
  }
  let n = cipherText.length()
  let c1_hex = "04" + cipherText[0:128].to_owned()
  let c1 = match sm2_decode_point(c1_hex) {
    Some(v) => v
    None => return ""
  }
  let p = sm2_p_value
  let p2 = match sm2_jac_to_affine(sm2_scalar_mul(d, c1, p, sm2_a_value), p) {
    Some(v) => v
    None => return ""
  }
  let (c3_hex, c2_hex) = if cipherMode == 0 {
    (cipherText[n - 64:n].to_owned(), cipherText[128:n - 64].to_owned())
  } else {
    (cipherText[128:192].to_owned(), cipherText[192:n].to_owned())
  }
  let c2 = match hex_decode_strict(c2_hex) {
    Some(v) => v
    None => return ""
  }
  let c3 = match hex_decode_strict(c3_hex) {
    Some(v) => v
    None => return ""
  }
  let x2 = p2.x.to_octets(length=32)
  let y2 = p2.y.to_octets(length=32)
  let z : Array[Byte] = []
  sm2_append_bytes(z, x2)
  sm2_append_bytes(z, y2)
  let mask = sm2_kdf(Bytes::from_array(z), c2.length())
  let msg : Array[Byte] = []
  for i = 0; i < c2.length(); i = i + 1 {
    msg.push(c2[i] ^ mask[i])
  }
  let c3_data : Array[Byte] = []
  sm2_append_bytes(c3_data, x2)
  sm2_append_bytes(c3_data, Bytes::from_array(msg))
  sm2_append_bytes(c3_data, y2)
  if sm3_digest_bytes(Bytes::from_array(c3_data)) != c3 {
    return ""
  }
  @utf8.decode(Bytes::from_array(msg)) catch {
    _ => raise Failure("Malformed UTF-8 data")
  }
}

///|
pub fn sm2Ecdh(
  privateKey : String,
  peerPublicKey : String,
) -> String raise Failure {
  let d = match sm2_parse_private(privateKey) {
    Some(v) => v
    None => raise Failure("Invalid private key")
  }
  let peer = match sm2_decode_point(peerPublicKey) {
    Some(v) => v
    None => raise Failure("Invalid public key")
  }
  let p = sm2_p_value
  let shared = match
    sm2_jac_to_affine(sm2_scalar_mul(d, peer, p, sm2_a_value), p) {
    Some(v) => v
    None => raise Failure("Invalid public key")
  }
  bigint_to_hex32(shared.x)
}

///|
pub fn sm2GenerateKeyPair() -> Sm2KeyPair raise Failure {
  let (privateKey, publicKey) = sm2_generate_raw()
  { privateKey, publicKey, }
}

///|
pub fn sm2GetPoint() -> Sm2Point raise Failure {
  let (privateKey, publicKey) = sm2_generate_raw()
  let x1 = publicKey[2:66].to_owned()
  { privateKey, publicKey, k: privateKey, x1, }
}

///|
fn sm2_der_integer(v : @bigint.BigInt) -> Array[Byte] {
  let raw = v.to_octets(length=32)
  let mut start = 0
  while start + 1 < raw.length() && raw[start] == b'\x00' {
    start += 1
  }
  let value : Array[Byte] = []
  for i = start; i < raw.length(); i = i + 1 {
    value.push(raw[i])
  }
  let high = value.length() > 0 && (value[0].to_int() & 0x80) != 0
  let out : Array[Byte] = [b'\x02']
  out.push((value.length() + (if high { 1 } else { 0 })).to_byte())
  if high {
    out.push(b'\x00')
  }
  for i = 0; i < value.length(); i = i + 1 {
    out.push(value[i])
  }
  out
}

///|
fn sm2_der_encode(r : @bigint.BigInt, s : @bigint.BigInt) -> String {
  let content : Array[Byte] = []
  let rb = sm2_der_integer(r)
  let sb = sm2_der_integer(s)
  for i = 0; i < rb.length(); i = i + 1 {
    content.push(rb[i])
  }
  for i = 0; i < sb.length(); i = i + 1 {
    content.push(sb[i])
  }
  let out : Array[Byte] = [b'\x30', content.length().to_byte()]
  for i = 0; i < content.length(); i = i + 1 {
    out.push(content[i])
  }
  hex_encode(Bytes::from_array(out))
}

///|
fn sm2_der_length(bytes : Bytes, off : Int32) -> (Int32, Int32)? {
  if off >= bytes.length() {
    return None
  }
  let first = bytes[off].to_int()
  if first < 0x80 {
    return Some((first, 1))
  }
  let num = first & 0x7f
  if num == 0 || num > 4 || off + 1 + num > bytes.length() {
    return None
  }
  let mut len = 0U
  for i = 0; i < num; i = i + 1 {
    len = (len << 8) | bytes[off + 1 + i].to_uint()
  }
  if len < 0x80U || bytes[off + 1] == b'\x00' || len > 0x7fffffffU {
    return None
  }
  Some((len.reinterpret_as_int(), 1 + num))
}

///|
fn sm2_der_tlv(bytes : Bytes, start : Int32) -> (Int32, Int32, Int32, Int32)? {
  if start + 2 > bytes.length() {
    return None
  }
  let tag = bytes[start].to_int()
  let (len, len_size) = match sm2_der_length(bytes, start + 1) {
    Some(v) => v
    None => return None
  }
  let value_start = start + 1 + len_size
  let value_end = value_start + len
  if value_end > bytes.length() {
    return None
  }
  Some((tag, value_start, value_end, value_end))
}

///|
fn sm2_der_minimal_integer(v : BytesView) -> Bool {
  let n = v.length()
  if n == 0 {
    return false
  }
  let first = v[0].to_int()
  if (first & 0x80) != 0 {
    return false
  }
  if first == 0 {
    if n == 1 {
      return true
    }
    return (v[1].to_int() & 0x80) != 0
  }
  true
}

///|
fn sm2_scalar_from_int_checked(v : BytesView) -> @bigint.BigInt? {
  let mut start = 0
  while start < v.length() && v[start] == b'\x00' {
    start += 1
  }
  let body_len = v.length() - start
  if body_len == 0 || body_len > 32 {
    return None
  }
  let body : Array[Byte] = []
  for i = start; i < v.length(); i = i + 1 {
    body.push(v[i])
  }
  let u = bigint_from_be_bytes(Bytes::from_array(body))
  let n = sm2_n_value
  if u == bigint_zero_value || u >= n {
    return None
  }
  Some(u)
}

///|
fn sm2_der_decode(input : String) -> (@bigint.BigInt, @bigint.BigInt)? {
  let bytes = match hex_decode_strict(input) {
    Some(v) => v
    None => return None
  }
  if bytes.length() < 2 || bytes[0] != b'\x30' {
    return None
  }
  let (seq_len, seq_len_size) = match sm2_der_length(bytes, 1) {
    Some(v) => v
    None => return None
  }
  let seq_start = 1 + seq_len_size
  if seq_start + seq_len != bytes.length() {
    return None
  }
  let (r_tag, r_start, r_end, next) = match sm2_der_tlv(bytes, seq_start) {
    Some(v) => v
    None => return None
  }
  if r_tag != 2 ||
    !sm2_der_minimal_integer(bytes.unsafe_view(start=r_start, end=r_end)) {
    return None
  }
  let (s_tag, s_start, s_end, next2) = match sm2_der_tlv(bytes, next) {
    Some(v) => v
    None => return None
  }
  if s_tag != 2 ||
    !sm2_der_minimal_integer(bytes.unsafe_view(start=s_start, end=s_end)) {
    return None
  }
  if next2 != bytes.length() {
    return None
  }
  let r = match
    sm2_scalar_from_int_checked(bytes.unsafe_view(start=r_start, end=r_end)) {
    Some(v) => v
    None => return None
  }
  let s = match
    sm2_scalar_from_int_checked(bytes.unsafe_view(start=s_start, end=s_end)) {
    Some(v) => v
    None => return None
  }
  Some((r, s))
}

///|
fn sm2_hash_to_scalar_opt(
  msg : Bytes,
  publicKey : String,
  userId : String,
) -> @bigint.BigInt? {
  let value = sm2_hash_to_scalar(msg, publicKey, userId) catch {
    _ => return None
  }
  Some(value)
}

///|
pub fn sm2Sign(
  message : String,
  privateKey : String,
  options? : Sm2SignOptions,
) -> String raise Failure {
  let d = match sm2_parse_private(privateKey) {
    Some(v) => v
    None => raise Failure("Invalid private key")
  }
  let opts = match options {
    Some(v) => v
    None => Sm2SignOptions::new()
  }
  let msg = @utf8.encode(message)
  let n = sm2_n_value
  let e = if opts.hash {
    let pub_hex = match opts.publicKey {
      Some(v) => v
      None =>
        match sm2_pub_from_scalar(d) {
          Some(v) => v
          None => raise Failure("Invalid private key")
        }
    }
    let uid = match opts.userId {
      Some(v) => v
      None => SM2_DEFAULT_USER_ID
    }
    sm2_hash_to_scalar(msg, pub_hex, uid)
  } else {
    bigint_mod(bigint_from_be_bytes(msg), n)
  }
  let p = sm2_p_value
  let a = sm2_a_value
  let g = sm2_g_point()
  let one = bigint_one_value
  let zero = bigint_zero_value
  let denom = bigint_mod(one + d, n)
  let inv_opt : @bigint.BigInt? = if denom == zero {
    None
  } else {
    Some(denom.pow(n - 2, modulus=n))
  }
  for attempt = 0; attempt < 64; attempt = attempt + 1 {
    let k = sm2_random_scalar()
    let c1 = match sm2_jac_to_affine(sm2_scalar_mul(k, g, p, a), p) {
      Some(v) => v
      None => continue
    }
    let r = bigint_mod(e + c1.x, n)
    if r == zero || bigint_mod(r + k, n) == zero {
      continue
    }
    let inv = match inv_opt {
      Some(v) => v
      None => continue
    }
    let s = bigint_mod(inv * bigint_mod(k - bigint_mod(r * d, n), n), n)
    if s == zero {
      continue
    }
    return if opts.der {
      sm2_der_encode(r, s)
    } else {
      bigint_to_hex32(r) + bigint_to_hex32(s)
    }
  }
  raise Failure("sign failed")
}

///|
pub fn sm2VerifySignature(
  message : String,
  signature : String,
  publicKey : String,
  options? : Sm2VerifyOptions,
) -> Bool {
  let pub_pt = match sm2_decode_point(publicKey) {
    Some(v) => v
    None => return false
  }
  let opts = match options {
    Some(v) => v
    None => Sm2VerifyOptions::new()
  }
  let msg = @utf8.encode(message)
  let n = sm2_n_value
  let e = if opts.hash {
    let uid = match opts.userId {
      Some(v) => v
      None => SM2_DEFAULT_USER_ID
    }
    match sm2_hash_to_scalar_opt(msg, publicKey, uid) {
      Some(v) => v
      None => return false
    }
  } else {
    bigint_mod(bigint_from_be_bytes(msg), n)
  }
  let (r, s) = if opts.der {
    match sm2_der_decode(signature) {
      Some(v) => v
      None => return false
    }
  } else {
    if !is_hex_string(signature) || @utf8.encode(signature).length() != 128 {
      return false
    }
    let rb = match hex_decode_strict(signature[0:64].to_owned()) {
      Some(v) => v
      None => return false
    }
    let sb = match hex_decode_strict(signature[64:128].to_owned()) {
      Some(v) => v
      None => return false
    }
    let r = match sm2_scalar_from_int_checked(rb) {
      Some(v) => v
      None => return false
    }
    let s = match sm2_scalar_from_int_checked(sb) {
      Some(v) => v
      None => return false
    }
    (r, s)
  }
  let t = bigint_mod(r + s, n)
  if t == bigint_zero_value {
    return false
  }
  let p = sm2_p_value
  let a = sm2_a_value
  let q = sm2_jac_add(
    sm2_scalar_mul(s, sm2_g_point(), p, a),
    sm2_scalar_mul(t, pub_pt, p, a),
    p,
    a,
  )
  let aff = match sm2_jac_to_affine(q, p) {
    Some(v) => v
    None => return false
  }
  let r_calc = bigint_mod(e + aff.x, n)
  r == r_calc
}

///|
pub fn ensureSm2Ready() -> Unit {
  ()
}
