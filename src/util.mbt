///|
fn hex_encode(bytes : Bytes) -> String {
  @hex.encode(bytes)
}

///|
fn hex_nibble(b : Byte) -> Int32 {
  let c = b.to_int()
  if c >= 48 && c <= 57 {
    c - 48
  } else if c >= 97 && c <= 102 {
    c - 87
  } else if c >= 65 && c <= 70 {
    c - 55
  } else {
    -1
  }
}

///|
fn hex_decode_strict(s : String) -> Bytes? {
  let bs = @utf8.encode(s)
  let n = bs.length()
  if n % 2 != 0 {
    return None
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i < n {
    let hi = hex_nibble(bs[i])
    let lo = hex_nibble(bs[i + 1])
    if hi < 0 || lo < 0 {
      return None
    }
    out.push(((hi << 4) | lo).to_byte())
    i += 2
  }
  Some(Bytes::from_array(out))
}

///|
fn is_hex_string(s : String) -> Bool {
  let bs = @utf8.encode(s)
  let n = bs.length()
  if n == 0 || n % 2 != 0 {
    return false
  }
  for i = 0; i < n; i = i + 1 {
    if hex_nibble(bs[i]) < 0 {
      return false
    }
  }
  true
}

///|
/// sm-crypto `hexToArray` semantics: odd input gets a leading zero; each
/// pair keeps its longest valid hexadecimal prefix and otherwise becomes 0.
fn hex_to_array_lenient(s : String) -> Bytes {
  let bs = @utf8.encode(s)
  let padded : Array[Byte] = []
  if bs.length() % 2 != 0 {
    padded.push(b'0')
  }
  for i = 0; i < bs.length(); i = i + 1 {
    padded.push(bs[i])
  }
  let out : Array[Byte] = []
  let mut i = 0
  while i + 1 < padded.length() {
    let mut v = 0
    let mut seen = false
    let hi = hex_nibble(padded[i])
    if hi >= 0 {
      v = hi
      seen = true
      let lo = hex_nibble(padded[i + 1])
      if lo >= 0 {
        v = v * 16 + lo
      }
    }
    out.push(if seen { (v & 255).to_byte() } else { b'\x00' })
    i += 2
  }
  Bytes::from_array(out)
}

///|
fn strict_hex_int_to_bytes(s : String) -> Bytes? {
  if s.length() == 0 {
    return Some(b"")
  }
  let bs = @utf8.encode(s)
  for i = 0; i < bs.length(); i = i + 1 {
    if hex_nibble(bs[i]) < 0 {
      return None
    }
  }
  if bs.length() % 2 == 1 {
    hex_decode_strict("0" + s)
  } else {
    hex_decode_strict(s)
  }
}

///|
fn bigint_from_be_bytes(bytes : Bytes) -> @bigint.BigInt {
  @bigint.BigInt::from_octets(bytes)
}

///|
fn bigint_from_hex_const(s : String) -> @bigint.BigInt {
  match hex_decode_strict(s) {
    Some(bytes) => bigint_from_be_bytes(bytes)
    None => abort("invalid built-in hexadecimal constant")
  }
}

///|
let bigint_zero_value : @bigint.BigInt = @bigint.BigInt::from_int(0)

///|
let bigint_one_value : @bigint.BigInt = @bigint.BigInt::from_int(1)

///|
fn bigint_mod(x : @bigint.BigInt, m : @bigint.BigInt) -> @bigint.BigInt {
  let r = x % m
  if r < bigint_zero_value {
    r + m
  } else {
    r
  }
}

///|
fn bigint_to_hex32(x : @bigint.BigInt) -> String {
  hex_encode(x.to_octets(length=32))
}

///|
/// Lenient UTF-8 decoder used by sm-crypto's SM4 `arrayToUtf8`: continuation
/// bytes are masked with 63 and only an out-of-range code point raises.
fn lenient_utf8_decode(bytes : Bytes) -> String raise Failure {
  let out = StringBuilder()
  let n = bytes.length()
  let mut i = 0
  while i < n {
    let b = bytes[i].to_int()
    let mut cp = 0
    if b >= 240 && b <= 247 {
      let b1 = if i + 1 < n { bytes[i + 1].to_int() } else { 0 }
      let b2 = if i + 2 < n { bytes[i + 2].to_int() } else { 0 }
      let b3 = if i + 3 < n { bytes[i + 3].to_int() } else { 0 }
      i += 3
      cp = ((b & 7) << 18) + ((b1 & 63) << 12) + ((b2 & 63) << 6) + (b3 & 63)
    } else if b >= 224 && b <= 239 {
      let b1 = if i + 1 < n { bytes[i + 1].to_int() } else { 0 }
      let b2 = if i + 2 < n { bytes[i + 2].to_int() } else { 0 }
      i += 2
      cp = ((b & 15) << 12) + ((b1 & 63) << 6) + (b2 & 63)
    } else if b >= 192 && b <= 223 {
      let b1 = if i + 1 < n { bytes[i + 1].to_int() } else { 0 }
      i += 1
      cp = ((b & 31) << 6) + (b1 & 63)
    } else {
      cp = b
    }
    if cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) {
      raise Failure("Invalid code point " + cp.to_string())
    }
    out.write_char(cp.unsafe_to_char())
    i += 1
  }
  out.to_string()
}
