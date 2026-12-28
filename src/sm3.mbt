///|
fn rotl32(x : UInt32, n : Int32) -> UInt32 {
  let k = n % 32
  if k == 0 {
    x
  } else {
    (x << k) | (x >> (32 - k))
  }
}

///|
fn sm3_p0(x : UInt32) -> UInt32 {
  x ^ rotl32(x, 9) ^ rotl32(x, 17)
}

///|
fn sm3_p1(x : UInt32) -> UInt32 {
  x ^ rotl32(x, 15) ^ rotl32(x, 23)
}

///|
fn load_u32_be(bytes : BytesView, off : Int32) -> UInt32 {
  (bytes[off].to_uint() << 24) |
  (bytes[off + 1].to_uint() << 16) |
  (bytes[off + 2].to_uint() << 8) |
  bytes[off + 3].to_uint()
}

///|
fn sm3_compress(state : Array[UInt32], block : BytesView) -> Unit {
  let w : Array[UInt32] = Array::make(68, 0U)
  for i = 0; i < 16; i = i + 1 {
    w[i] = load_u32_be(block, i * 4)
  }
  for i = 16; i < 68; i = i + 1 {
    let x = w[i - 16] ^ w[i - 9] ^ rotl32(w[i - 3], 15)
    w[i] = sm3_p1(x) ^ rotl32(w[i - 13], 7) ^ w[i - 6]
  }
  let w1 : Array[UInt32] = Array::make(64, 0U)
  for i = 0; i < 64; i = i + 1 {
    w1[i] = w[i] ^ w[i + 4]
  }
  let mut a = state[0]
  let mut b = state[1]
  let mut c = state[2]
  let mut d = state[3]
  let mut e = state[4]
  let mut f = state[5]
  let mut g = state[6]
  let mut h = state[7]
  for j = 0; j < 64; j = j + 1 {
    let t : UInt32 = if j < 16 { 0x79cc4519U } else { 0x7a879d8aU }
    let a12 = rotl32(a, 12)
    let ss1 = rotl32(a12 + e + rotl32(t, j), 7)
    let ss2 = ss1 ^ a12
    let ff : UInt32 = if j < 16 {
      a ^ b ^ c
    } else {
      (a & b) | (a & c) | (b & c)
    }
    let gg : UInt32 = if j < 16 {
      e ^ f ^ g
    } else {
      (e & f) | ((e ^ 0xffffffffU) & g)
    }
    let tt1 = ff + d + ss2 + w1[j]
    let tt2 = gg + h + ss1 + w[j]
    d = c
    c = rotl32(b, 9)
    b = a
    a = tt1
    h = g
    g = rotl32(f, 19)
    f = e
    e = sm3_p0(tt2)
  }
  state[0] = state[0] ^ a
  state[1] = state[1] ^ b
  state[2] = state[2] ^ c
  state[3] = state[3] ^ d
  state[4] = state[4] ^ e
  state[5] = state[5] ^ f
  state[6] = state[6] ^ g
  state[7] = state[7] ^ h
}

///|
fn sm3_digest_bytes(data : Bytes) -> Bytes {
  let padded : Array[Byte] = []
  for i = 0; i < data.length(); i = i + 1 {
    padded.push(data[i])
  }
  padded.push(b'\x80')
  while padded.length() % 64 != 56 {
    padded.push(b'\x00')
  }
  let bit_len = data.length().to_uint64() * 8UL
  for i = 7; i >= 0; i = i - 1 {
    padded.push(((bit_len >> (i * 8)) & 0xffUL).to_byte())
  }
  let state : Array[UInt32] = [
    0x7380166fU, 0x4914b2b9U, 0x172442d7U, 0xda8a0600U, 0xa96f30bcU, 0x163138aaU,
    0xe38dee4dU, 0xb0fb0e4eU,
  ]
  let bytes = Bytes::from_array(padded)
  let blocks = bytes.length() / 64
  for i = 0; i < blocks; i = i + 1 {
    sm3_compress(state, bytes.unsafe_view(start=i * 64, end=i * 64 + 64))
  }
  let out : Array[Byte] = []
  for i = 0; i < 8; i = i + 1 {
    let v = state[i]
    out.push(((v >> 24) & 0xffU).to_byte())
    out.push(((v >> 16) & 0xffU).to_byte())
    out.push(((v >> 8) & 0xffU).to_byte())
    out.push((v & 0xffU).to_byte())
  }
  Bytes::from_array(out)
}

///|
fn sm3_hmac_bytes(msg : Bytes, key : Bytes) -> Bytes {
  let k : Array[Byte] = []
  let source = if key.length() > 64 { sm3_digest_bytes(key) } else { key }
  for i = 0; i < source.length(); i = i + 1 {
    k.push(source[i])
  }
  while k.length() < 64 {
    k.push(b'\x00')
  }
  let inner : Array[Byte] = []
  let outer : Array[Byte] = []
  for i = 0; i < 64; i = i + 1 {
    inner.push(k[i] ^ b'\x36')
    outer.push(k[i] ^ b'\x5c')
  }
  for i = 0; i < msg.length(); i = i + 1 {
    inner.push(msg[i])
  }
  let inner_hash = sm3_digest_bytes(Bytes::from_array(inner))
  for i = 0; i < inner_hash.length(); i = i + 1 {
    outer.push(inner_hash[i])
  }
  sm3_digest_bytes(Bytes::from_array(outer))
}

///|
pub fn sm3(message : String, options? : Sm3Options) -> String {
  let msg = @utf8.encode(message)
  let key_opt = match options {
    Some(opts) => opts.key
    None => None
  }
  match key_opt {
    Some(key_hex) if key_hex.length() > 0 => {
      let key = hex_to_array_lenient(key_hex)
      hex_encode(sm3_hmac_bytes(msg, key))
    }
    _ => hex_encode(sm3_digest_bytes(msg))
  }
}

///|
pub fn sm3Pbkdf2(
  password : String,
  saltHex : String,
  iterations~ : Int32 = 10000,
  outLength~ : Int32 = 32,
) -> String raise Failure {
  let salt = match hex_decode_strict(saltHex) {
    Some(v) => v
    None => raise Failure("salt is invalid")
  }
  if salt.length() == 0 || salt.length() > 64 {
    raise Failure("salt is invalid")
  }
  if iterations < 1 || iterations > 2147483647 {
    raise Failure("iterations is invalid")
  }
  if outLength < 1 || outLength > 4096 {
    raise Failure("out length is invalid")
  }
  let password_bytes = @utf8.encode(password)
  let out : Array[Byte] = []
  let mut block_index = 1U
  while out.length() < outLength {
    let seed : Array[Byte] = []
    for i = 0; i < salt.length(); i = i + 1 {
      seed.push(salt[i])
    }
    seed.push(((block_index >> 24) & 0xffU).to_byte())
    seed.push(((block_index >> 16) & 0xffU).to_byte())
    seed.push(((block_index >> 8) & 0xffU).to_byte())
    seed.push((block_index & 0xffU).to_byte())
    let mut u = sm3_hmac_bytes(Bytes::from_array(seed), password_bytes)
    let acc : Array[Byte] = []
    for i = 0; i < 32; i = i + 1 {
      acc.push(u[i])
    }
    for k = 1; k < iterations; k = k + 1 {
      u = sm3_hmac_bytes(u, password_bytes)
      for i = 0; i < 32; i = i + 1 {
        acc[i] = acc[i] ^ u[i]
      }
    }
    let take = if outLength - out.length() < 32 {
      outLength - out.length()
    } else {
      32
    }
    for i = 0; i < take; i = i + 1 {
      out.push(acc[i])
    }
    block_index = block_index + 1U
  }
  hex_encode(Bytes::from_array(out))
}
