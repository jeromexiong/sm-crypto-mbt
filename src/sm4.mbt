///|
// Read-only lookup tables are shared; rebuilding them per round is pure waste.
let sm4_sbox_table : Array[Byte] = [
  b'\xd6', b'\x90', b'\xe9', b'\xfe', b'\xcc', b'\xe1', b'\x3d', b'\xb7', b'\x16',
  b'\xb6', b'\x14', b'\xc2', b'\x28', b'\xfb', b'\x2c', b'\x05', b'\x2b', b'\x67',
  b'\x9a', b'\x76', b'\x2a', b'\xbe', b'\x04', b'\xc3', b'\xaa', b'\x44', b'\x13',
  b'\x26', b'\x49', b'\x86', b'\x06', b'\x99', b'\x9c', b'\x42', b'\x50', b'\xf4',
  b'\x91', b'\xef', b'\x98', b'\x7a', b'\x33', b'\x54', b'\x0b', b'\x43', b'\xed',
  b'\xcf', b'\xac', b'\x62', b'\xe4', b'\xb3', b'\x1c', b'\xa9', b'\xc9', b'\x08',
  b'\xe8', b'\x95', b'\x80', b'\xdf', b'\x94', b'\xfa', b'\x75', b'\x8f', b'\x3f',
  b'\xa6', b'\x47', b'\x07', b'\xa7', b'\xfc', b'\xf3', b'\x73', b'\x17', b'\xba',
  b'\x83', b'\x59', b'\x3c', b'\x19', b'\xe6', b'\x85', b'\x4f', b'\xa8', b'\x68',
  b'\x6b', b'\x81', b'\xb2', b'\x71', b'\x64', b'\xda', b'\x8b', b'\xf8', b'\xeb',
  b'\x0f', b'\x4b', b'\x70', b'\x56', b'\x9d', b'\x35', b'\x1e', b'\x24', b'\x0e',
  b'\x5e', b'\x63', b'\x58', b'\xd1', b'\xa2', b'\x25', b'\x22', b'\x7c', b'\x3b',
  b'\x01', b'\x21', b'\x78', b'\x87', b'\xd4', b'\x00', b'\x46', b'\x57', b'\x9f',
  b'\xd3', b'\x27', b'\x52', b'\x4c', b'\x36', b'\x02', b'\xe7', b'\xa0', b'\xc4',
  b'\xc8', b'\x9e', b'\xea', b'\xbf', b'\x8a', b'\xd2', b'\x40', b'\xc7', b'\x38',
  b'\xb5', b'\xa3', b'\xf7', b'\xf2', b'\xce', b'\xf9', b'\x61', b'\x15', b'\xa1',
  b'\xe0', b'\xae', b'\x5d', b'\xa4', b'\x9b', b'\x34', b'\x1a', b'\x55', b'\xad',
  b'\x93', b'\x32', b'\x30', b'\xf5', b'\x8c', b'\xb1', b'\xe3', b'\x1d', b'\xf6',
  b'\xe2', b'\x2e', b'\x82', b'\x66', b'\xca', b'\x60', b'\xc0', b'\x29', b'\x23',
  b'\xab', b'\x0d', b'\x53', b'\x4e', b'\x6f', b'\xd5', b'\xdb', b'\x37', b'\x45',
  b'\xde', b'\xfd', b'\x8e', b'\x2f', b'\x03', b'\xff', b'\x6a', b'\x72', b'\x6d',
  b'\x6c', b'\x5b', b'\x51', b'\x8d', b'\x1b', b'\xaf', b'\x92', b'\xbb', b'\xdd',
  b'\xbc', b'\x7f', b'\x11', b'\xd9', b'\x5c', b'\x41', b'\x1f', b'\x10', b'\x5a',
  b'\xd8', b'\x0a', b'\xc1', b'\x31', b'\x88', b'\xa5', b'\xcd', b'\x7b', b'\xbd',
  b'\x2d', b'\x74', b'\xd0', b'\x12', b'\xb8', b'\xe5', b'\xb4', b'\xb0', b'\x89',
  b'\x69', b'\x97', b'\x4a', b'\x0c', b'\x96', b'\x77', b'\x7e', b'\x65', b'\xb9',
  b'\xf1', b'\x09', b'\xc5', b'\x6e', b'\xc6', b'\x84', b'\x18', b'\xf0', b'\x7d',
  b'\xec', b'\x3a', b'\xdc', b'\x4d', b'\x20', b'\x79', b'\xee', b'\x5f', b'\x3e',
  b'\xd7', b'\xcb', b'\x39', b'\x48',
]

///|
fn sm4_tau(x : UInt32) -> UInt32 {
  (sm4_sbox_table[((x >> 24) & 0xffU).reinterpret_as_int()].to_uint() << 24) |
  (sm4_sbox_table[((x >> 16) & 0xffU).reinterpret_as_int()].to_uint() << 16) |
  (sm4_sbox_table[((x >> 8) & 0xffU).reinterpret_as_int()].to_uint() << 8) |
  sm4_sbox_table[(x & 0xffU).reinterpret_as_int()].to_uint()
}

///|
fn sm4_l(x : UInt32) -> UInt32 {
  x ^ rotl32(x, 2) ^ rotl32(x, 10) ^ rotl32(x, 18) ^ rotl32(x, 24)
}

///|
fn sm4_l_prime(x : UInt32) -> UInt32 {
  x ^ rotl32(x, 13) ^ rotl32(x, 23)
}

///|
let sm4_ck_table : Array[UInt32] = [
  0x00070e15U, 0x1c232a31U, 0x383f464dU, 0x545b6269U, 0x70777e85U, 0x8c939aa1U, 0xa8afb6bdU,
  0xc4cbd2d9U, 0xe0e7eef5U, 0xfc030a11U, 0x181f262dU, 0x343b4249U, 0x50575e65U, 0x6c737a81U,
  0x888f969dU, 0xa4abb2b9U, 0xc0c7ced5U, 0xdce3eaf1U, 0xf8ff060dU, 0x141b2229U, 0x30373e45U,
  0x4c535a61U, 0x686f767dU, 0x848b9299U, 0xa0a7aeb5U, 0xbcc3cad1U, 0xd8dfe6edU, 0xf4fb0209U,
  0x10171e25U, 0x2c333a41U, 0x484f565dU, 0x646b7279U,
]

///|
let sm4_fk_table : Array[UInt32] = [
  0xa3b1bac6U, 0x56aa3350U, 0x677d9197U, 0xb27022dcU,
]

///|
fn sm4_key_expansion(key : Bytes) -> Array[UInt32] {
  let k : Array[UInt32] = Array::make(36, 0U)
  for i = 0; i < 4; i = i + 1 {
    k[i] = load_u32_be(key, i * 4) ^ sm4_fk_table[i]
  }
  let rk : Array[UInt32] = Array::make(32, 0U)
  for i = 0; i < 32; i = i + 1 {
    let t = k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ sm4_ck_table[i]
    k[i + 4] = k[i] ^ sm4_l_prime(sm4_tau(t))
    rk[i] = k[i + 4]
  }
  rk
}

///|
fn sm4_crypt_block(
  block : Array[Byte],
  rk : Array[UInt32],
  decrypt : Bool,
) -> Array[Byte] {
  let x : Array[UInt32] = Array::make(36, 0U)
  let bytes = Bytes::from_array(block)
  for i = 0; i < 4; i = i + 1 {
    x[i] = load_u32_be(bytes, i * 4)
  }
  for i = 0; i < 32; i = i + 1 {
    let round_key = if decrypt { rk[31 - i] } else { rk[i] }
    let t = x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ round_key
    x[i + 4] = x[i] ^ sm4_l(sm4_tau(t))
  }
  let out : Array[Byte] = []
  for j = 35; j >= 32; j = j - 1 {
    let v = x[j]
    out.push(((v >> 24) & 0xffU).to_byte())
    out.push(((v >> 16) & 0xffU).to_byte())
    out.push(((v >> 8) & 0xffU).to_byte())
    out.push((v & 0xffU).to_byte())
  }
  out
}

///|
priv struct Sm4Config {
  rk : Array[UInt32]
  pad : Bool
  cbc : Bool
  iv : Array[Byte]
  output_array : Bool
}

///|
fn sm4_config(
  keyHex : String,
  options : Sm4Options?,
) -> Sm4Config raise Failure {
  let key = hex_to_array_lenient(keyHex)
  if key.length() != 16 {
    raise Failure("key is invalid")
  }
  let opts = match options {
    Some(v) => v
    None => Sm4Options::new()
  }
  let padding = match opts.padding {
    Some(v) => v
    None => "pkcs#7"
  }
  let mode = match opts.mode {
    Some(v) => v
    None => ""
  }
  let cbc = mode == "cbc"
  let iv : Array[Byte] = []
  if cbc {
    let iv_hex = match opts.iv {
      Some(v) => v
      None => ""
    }
    let bytes = hex_to_array_lenient(iv_hex)
    if bytes.length() != 16 {
      raise Failure("iv is invalid")
    }
    for i = 0; i < 16; i = i + 1 {
      iv.push(bytes[i])
    }
  }
  let output_array = match opts.output {
    Some(v) => v == "array"
    None => false
  }
  {
    rk: sm4_key_expansion(key),
    pad: padding == "pkcs#5" || padding == "pkcs#7",
    cbc,
    iv,
    output_array,
  }
}

///|
fn sm4_encrypt_bytes(data : Bytes, cfg : Sm4Config) -> Bytes {
  let buf : Array[Byte] = []
  for i = 0; i < data.length(); i = i + 1 {
    buf.push(data[i])
  }
  if cfg.pad {
    let n = 16 - buf.length() % 16
    for i = 0; i < n; i = i + 1 {
      buf.push(n.to_byte())
    }
  }
  let bytes = Bytes::from_array(buf)
  let out : Array[Byte] = []
  let prev : Array[Byte] = Array::make(16, b'\x00')
  if cfg.cbc {
    for i = 0; i < 16; i = i + 1 {
      prev[i] = cfg.iv[i]
    }
  }
  let blocks = bytes.length() / 16
  for block_index = 0; block_index < blocks; block_index = block_index + 1 {
    let off = block_index * 16
    let block : Array[Byte] = []
    for i = 0; i < 16; i = i + 1 {
      let b = bytes[off + i]
      block.push(if cfg.cbc { b ^ prev[i] } else { b })
    }
    let encrypted = sm4_crypt_block(block, cfg.rk, false)
    if cfg.cbc {
      for i = 0; i < 16; i = i + 1 {
        prev[i] = encrypted[i]
      }
    }
    for i = 0; i < 16; i = i + 1 {
      out.push(encrypted[i])
    }
  }
  Bytes::from_array(out)
}

///|
fn sm4_decrypt_bytes(data : Bytes, cfg : Sm4Config) -> Bytes raise Failure {
  let out : Array[Byte] = []
  let prev : Array[Byte] = Array::make(16, b'\x00')
  if cfg.cbc {
    for i = 0; i < 16; i = i + 1 {
      prev[i] = cfg.iv[i]
    }
  }
  let blocks = data.length() / 16
  for block_index = 0; block_index < blocks; block_index = block_index + 1 {
    let off = block_index * 16
    let block : Array[Byte] = []
    for i = 0; i < 16; i = i + 1 {
      block.push(data[off + i])
    }
    let decrypted = sm4_crypt_block(block, cfg.rk, true)
    if cfg.cbc {
      for i = 0; i < 16; i = i + 1 {
        decrypted[i] = decrypted[i] ^ prev[i]
        prev[i] = block[i]
      }
    }
    for i = 0; i < 16; i = i + 1 {
      out.push(decrypted[i])
    }
  }
  if cfg.pad && out.length() > 0 {
    let n = out[out.length() - 1].to_int()
    for i = 1; i <= n; i = i + 1 {
      let idx = out.length() - i
      if idx < 0 || out[idx] != n.to_byte() {
        raise Failure("padding is invalid")
      }
    }
    let keep = out.length() - n
    let trimmed : Array[Byte] = []
    for i = 0; i < keep; i = i + 1 {
      trimmed.push(out[i])
    }
    return Bytes::from_array(trimmed)
  }
  Bytes::from_array(out)
}

///|
pub fn sm4Encrypt(
  message : String,
  key : String,
  options? : Sm4Options,
) -> Sm4Result raise Failure {
  let cfg = sm4_config(key, options)
  let out = sm4_encrypt_bytes(@utf8.encode(message), cfg)
  if cfg.output_array {
    Raw(out)
  } else {
    Text(hex_encode(out))
  }
}

///|
pub fn sm4Decrypt(
  cipherText : String,
  key : String,
  options? : Sm4Options,
) -> Sm4Result raise Failure {
  let cfg = sm4_config(key, options)
  let data = hex_to_array_lenient(cipherText)
  let out = sm4_decrypt_bytes(data, cfg)
  if cfg.output_array {
    Raw(out)
  } else {
    Text(lenient_utf8_decode(out))
  }
}

///|
pub fn sm4CtrCrypt(
  dataHex : String,
  keyHex : String,
  ivHex : String,
) -> String raise Failure {
  let data = match hex_decode_strict(dataHex) {
    Some(v) => v
    None => raise Failure("data is invalid")
  }
  let key = match hex_decode_strict(keyHex) {
    Some(v) => v
    None => raise Failure("key is invalid")
  }
  if key.length() != 16 {
    raise Failure("key is invalid")
  }
  let iv = match hex_decode_strict(ivHex) {
    Some(v) => v
    None => raise Failure("iv is invalid")
  }
  if iv.length() != 16 {
    raise Failure("iv is invalid")
  }
  let rk = sm4_key_expansion(key)
  let counter : Array[Byte] = []
  for i = 0; i < 16; i = i + 1 {
    counter.push(iv[i])
  }
  let out : Array[Byte] = []
  let mut off = 0
  while off < data.length() {
    let stream = sm4_crypt_block(counter, rk, false)
    let take = if data.length() - off < 16 { data.length() - off } else { 16 }
    for i = 0; i < take; i = i + 1 {
      out.push(data[off + i] ^ stream[i])
    }
    for i = 15; i >= 0; i = i - 1 {
      let v = counter[i].to_int() + 1
      counter[i] = (v & 255).to_byte()
      if v <= 255 {
        break
      }
    }
    off += take
  }
  hex_encode(Bytes::from_array(out))
}
