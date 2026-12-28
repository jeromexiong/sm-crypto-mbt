// Cross-checks the MoonBit JS build against the existing sm-crypto-x
// reference bundle (sm-crypto 0.5.9). Run after `moon build --target js`.
import { spawnSync } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const root = path.resolve(here, '..')
const cli = path.join(root, '_build/js/debug/build/cmd/interop/interop.js')
const refPath =
  process.env.SM_CRYPTO_REF ||
  path.resolve(root, '..', 'sm-crypto-x/test/ref/sm-crypto-0.5.9.esm.js')
const ref = (await import(pathToFileURL(refPath).href)).default

let pass = 0
let fail = 0
const failures = []

function check(name, condition, detail = '') {
  if (condition) {
    pass++
  } else {
    fail++
    failures.push(`${name}${detail ? ` :: ${detail}` : ''}`)
  }
}

function eq(name, got, want) {
  check(name, got === want, `got=${JSON.stringify(got)} want=${JSON.stringify(want)}`)
}

function mbt(op, ...args) {
  const result = spawnSync(process.execPath, [cli, op, ...args.map(String)], {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
  })
  if (result.status !== 0) {
    throw new Error(`moonbit ${op} failed (${result.status}): ${result.stderr || result.stdout}`)
  }
  return result.stdout.replace(/\r?\n$/, '')
}

const hex = (s) => Buffer.from(s, 'utf8').toString('hex')
const hexToBytes = (h) => Array.from(Buffer.from(h, 'hex'))
const bytesToHex = (b) => Buffer.from(b).toString('hex')
const pad64 = (h) => h.padStart(64, '0')

/* ---------------- independent reference helpers ---------------- */
const P = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF')
const AA = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC')
const BB = BigInt('0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93')
const N = BigInt('0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123')
const G = [
  BigInt('0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7'),
  BigInt('0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0'),
]
const modp = (x) => ((x % P) + P) % P
function invp(x) {
  let a = modp(x)
  let e = P - 2n
  let r = 1n
  while (e > 0n) {
    if (e & 1n) r = (r * a) % P
    a = (a * a) % P
    e >>= 1n
  }
  return r
}
function ptAdd(p1, p2) {
  if (p1 === null) return p2
  if (p2 === null) return p1
  const [x1, y1] = p1
  const [x2, y2] = p2
  if (x1 === x2 && modp(y1 + y2) === 0n) return null
  const lambda =
    p1 === p2
      ? (modp(3n * x1 * x1 + AA) * invp(2n * y1)) % P
      : (modp(y2 - y1) * invp(modp(x2 - x1))) % P
  const x3 = modp(lambda * lambda - x1 - x2)
  return [x3, modp(lambda * (x1 - x3) - y1)]
}
function ptMul(k, p) {
  let acc = null
  let add = p
  let d = ((k % N) + N) % N
  while (d > 0n) {
    if (d & 1n) acc = ptAdd(acc, add)
    add = ptAdd(add, add)
    d >>= 1n
  }
  return acc
}
const hx = (v) => v.toString(16).padStart(64, '0')

function refZ(pubHex, userId = '1234567812345678') {
  if (pubHex.length === 128) {
    pubHex = '04' + pubHex
  }
  if (pubHex.length === 66) {
    const x = BigInt('0x' + pubHex.slice(2))
    const alpha = modp(x * x * x + AA * x + BB)
    let y = 1n
    let e = (P + 1n) / 4n
    let base = alpha
    while (e > 0n) {
      if (e & 1n) y = (y * base) % P
      base = (base * base) % P
      e >>= 1n
    }
    const wantOdd = pubHex.startsWith('03')
    if ((y & 1n) === (wantOdd ? 0n : 1n)) y = P - y
    pubHex = '04' + hx(x) + hx(y)
  }
  const uid = Array.from(Buffer.from(userId, 'utf8'))
  const entl = uid.length * 8
  const data = [entl >> 8, entl & 255, ...uid]
  for (const h of [
    'FFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC',
    '28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93',
    '32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7',
    'BC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0',
    pubHex.slice(2, 66),
    pubHex.slice(66),
  ]) {
    data.push(...hexToBytes(h))
  }
  return ref.sm3(data)
}

function hmac(keyBytes, msgBytes) {
  return Buffer.from(ref.sm3(msgBytes, { key: bytesToHex(keyBytes) }), 'hex')
}
function refPbkdf2(password, salt, iterations, outLen) {
  const out = []
  const pw = Array.from(Buffer.from(password, 'utf8'))
  for (let block = 1; out.length < outLen; block++) {
    const be = [(block >>> 24) & 255, (block >>> 16) & 255, (block >>> 8) & 255, block & 255]
    let u = hmac(pw, [...salt, ...be])
    const acc = Buffer.from(u)
    for (let i = 1; i < iterations; i++) {
      u = hmac(pw, Array.from(u))
      for (let j = 0; j < 32; j++) acc[j] ^= u[j]
    }
    out.push(...acc.subarray(0, Math.min(32, outLen - out.length)))
  }
  return bytesToHex(out)
}
function refCtr(dataBytes, keyBytes, ivBytes) {
  const out = []
  const ctr = ivBytes.slice()
  for (let off = 0; off < dataBytes.length; off += 16) {
    const ks = hexToBytes(ref.sm4.encrypt(ctr, bytesToHex(keyBytes), { padding: 'none' }))
    for (let i = 0; i < 16 && off + i < dataBytes.length; i++) out.push(dataBytes[off + i] ^ ks[i])
    for (let i = 15; i >= 0; i--) {
      ctr[i] = (ctr[i] + 1) & 255
      if (ctr[i] !== 0) break
    }
  }
  return bytesToHex(out)
}

/* ================= SM3 / HMAC / PBKDF2 ================= */
const messages = ['', '123456', 'hello', '中文密码😀', 'a'.repeat(200)]
for (const message of messages) {
  eq(`sm3 ${message.slice(0, 8)}`, mbt('sm3', message), ref.sm3(message))
}
const hmacKeys = ['00', '0102030405', '0abc', 'zz'.repeat(16), 'ab'.repeat(35), '0123456789abcdeffedcba9876543210']
for (const message of messages) {
  for (const key of hmacKeys) {
    eq(`hmac ${key.slice(0, 8)} ${message.slice(0, 8)}`, mbt('sm3_hmac', message, key), ref.sm3(message, { key }))
  }
}
for (const [pw, saltHex, iters, outLen] of [
  ['password', '73616c74', 1, 32],
  ['password', '73616c74', 4096, 32],
  ['中文口令😀', '00', 100, 48],
  ['p', 'a1b2c3d4', 2, 16],
  ['p', '00', 3, 65],
]) {
  eq(`pbkdf2 ${pw} ${iters}/${outLen}`, mbt('pbkdf2', pw, saltHex, iters, outLen), refPbkdf2(pw, hexToBytes(saltHex), iters, outLen))
}

/* ================= SM4 ================= */
const SM4_KEY = '0123456789abcdeffedcba9876543210'
const SM4_IV = '000102030405060708090a0b0c0d0e0f'
const sm4Messages = ['', '123456', 'hello', '中文密码😀', 'a'.repeat(200)]
for (const message of sm4Messages) {
  for (const padding of ['pkcs#5', 'pkcs#7', 'none', '']) {
    for (const mode of ['', 'cbc']) {
      const iv = mode === 'cbc' ? SM4_IV : ''
      const refOpts = { padding, mode }
      if (mode === 'cbc') refOpts.iv = iv
      let wantEnc
      try {
        wantEnc = ref.sm4.encrypt(message, SM4_KEY, refOpts)
      } catch (e) {
        wantEnc = `THROW:${e.message}`
      }
      let gotEnc
      try {
        gotEnc = mbt('sm4_enc', message, SM4_KEY, padding, mode, iv, 'hex')
      } catch (e) {
        gotEnc = `THROW:${e.message}`
      }
      eq(`sm4 enc ${padding}/${mode}/${message.slice(0, 8)}`, gotEnc, wantEnc)
      if (wantEnc.startsWith('THROW:')) continue
      eq(`sm4 enc array ${padding}/${mode}/${message.slice(0, 8)}`, mbt('sm4_enc', message, SM4_KEY, padding, mode, iv, 'array'), wantEnc)
      if (padding === 'none' || padding === '') {
        if (Buffer.byteLength(message) % 16 !== 0) continue
      }
      let wantDec
      try {
        wantDec = ref.sm4.decrypt(wantEnc, SM4_KEY, refOpts)
      } catch (e) {
        wantDec = `THROW:${e.message}`
      }
      let gotDec
      try {
        gotDec = mbt('sm4_dec', wantEnc, SM4_KEY, padding, mode, iv, 'hex')
        gotDec = Buffer.from(gotDec, 'hex').toString('hex')
      } catch (e) {
        gotDec = `THROW:${e.message}`
      }
      if (wantDec.startsWith('THROW:')) {
        check(`sm4 dec throws ${padding}/${mode}`, gotDec.startsWith('THROW:'))
      } else {
        eq(`sm4 dec ${padding}/${mode}/${message.slice(0, 8)}`, gotDec, hex(wantDec))
        eq(`sm4 dec array ${padding}/${mode}/${message.slice(0, 8)}`, mbt('sm4_dec', wantEnc, SM4_KEY, padding, mode, iv, 'array'), hex(wantDec))
      }
    }
  }
}
for (const dataHex of ['', '00', '00112233445566778899aabbccddeeff', '00112233445566778899aabbccddeeff001122']) {
  eq(`sm4 ctr ${dataHex.slice(0, 12)}`, mbt('sm4_ctr', dataHex, SM4_KEY, SM4_IV), refCtr(hexToBytes(dataHex), hexToBytes(SM4_KEY), hexToBytes(SM4_IV)))
}

/* ================= SM2 key/public operations ================= */
const K1 = '4c62eeb136f771702e809e0d72c8114395f7b1952a32d0f2f6d3bb52c37ae8f6'
const K2 = '0000000000000000000000000000000000000000000000000000000000000002'
const PUB1 = ref.sm2.getPublicKeyFromPrivateKey(K1)
const PUB2 = ref.sm2.getPublicKeyFromPrivateKey(K2)
const PUB1C = ref.sm2.compressPublicKeyHex(PUB1)
const PUB2C = ref.sm2.compressPublicKeyHex(PUB2)
for (const [label, priv, want] of [['K1', K1, PUB1], ['K2', K2, PUB2], ['odd short', '2', PUB2]]) {
  eq(`sm2 pub ${label}`, mbt('sm2_pub', priv), want)
}
for (const [label, pub, want] of [['K1', PUB1, PUB1C], ['K2', PUB2, PUB2C]]) {
  eq(`sm2 compress ${label}`, mbt('sm2_compress', pub), want)
}
const verifyCases = [
  ['K1 04', PUB1], ['K2 04', PUB2], ['K1 06', '06' + PUB1.slice(2)], ['K1 07', '07' + PUB1.slice(2)],
  ['K1 compressed', PUB1C], ['K2 compressed', PUB2C], ['K1 flipped prefix', '02' + PUB1C.slice(2)],
  ['128 hex', PUB1.slice(2)], ['00', '00'], ['empty', ''], ['nonhex', 'zz'], ['odd', PUB1 + '0'],
  ['05 prefix', '05' + PUB1.slice(2)], ['off-curve', '04' + '11'.repeat(32) + '22'.repeat(32)],
  ['garbage y', '04' + PUB1.slice(2, 66) + 'zz'.repeat(32)],
]
for (const [label, pub] of verifyCases) {
  eq(`sm2 verify pub ${label}`, mbt('sm2_verify_pub', pub), String(ref.sm2.verifyPublicKey(pub)))
}
for (const [label, a, b] of [
  ['04 vs 06', PUB1, '06' + PUB1.slice(2)], ['04 vs compressed', PUB1, PUB1C],
  ['04 vs flipped prefix', PUB1, '02' + PUB1C.slice(2)], ['K1 vs K2', PUB1, PUB2], ['bad vs bad', 'x', 'y'],
]) {
  eq(`sm2 compare ${label}`, mbt('sm2_compare', a, b), String(ref.sm2.comparePublicKeyHex(a, b)))
}
for (const [label, pub] of [['K1', PUB1], ['K1 06', '06' + PUB1.slice(2)], ['K1 compressed', PUB1C], ['K2', PUB2], ['raw128', PUB1.slice(2)]]) {
  for (const uid of ['1234567812345678', '', 'alice@example.com', '自定义 ID😀']) {
    eq(`sm2 Z ${label} uid=${uid}`, mbt('sm2_z', pub, uid), refZ(pub, uid))
  }
}
const sharedWant = hx(ptMul(BigInt('0x' + K1), [BigInt('0x' + PUB2.slice(2, 66)), BigInt('0x' + PUB2.slice(66))])[0])
eq('sm2 ecdh K1/K2', mbt('sm2_ecdh', K1, PUB2), sharedWant)
eq('sm2 ecdh K2/K1', mbt('sm2_ecdh', K2, PUB1), sharedWant)
eq('sm2 ecdh compressed peer', mbt('sm2_ecdh', K1, PUB2C), sharedWant)

/* ================= SM2 encryption ================= */
for (const [label, pub, priv] of [['K1', PUB1, K1], ['K1 compressed', PUB1C, K1], ['K1 06', '06' + PUB1.slice(2), K1], ['K2', PUB2, K2]]) {
  for (const mode of [0, 1]) {
    for (const message of messages) {
      const ours = mbt('sm2_enc', message, pub, mode)
      eq(`sm2 ours->ref ${label} m${mode} ${message.slice(0, 8)}`, ref.sm2.doDecrypt(ours, priv, mode), message)
      const theirs = ref.sm2.doEncrypt(message, pub, mode)
      eq(`sm2 ref->ours ${label} m${mode} ${message.slice(0, 8)}`, mbt('sm2_dec', theirs, priv, mode), hex(message))
    }
  }
}
const refCt1 = ref.sm2.doEncrypt('123456', PUB1, 1)
eq('sm2 decrypt uppercase', mbt('sm2_dec', refCt1.toUpperCase(), K1, 1), hex('123456'))
eq('sm2 decrypt wrong key', mbt('sm2_dec', refCt1, K2, 1), '')
eq('sm2 decrypt wrong mode', mbt('sm2_dec', refCt1, K1, 0), '')
eq('sm2 encrypt empty length', mbt('sm2_enc', '', PUB1, 1).length, 192)

/* ================= SM2 signatures ================= */
for (const [label, priv, pub] of [['K1', K1, PUB1], ['K2', K2, PUB2]]) {
  for (const hash of [true, false]) {
    for (const der of [true, false]) {
      for (const uid of ['1234567812345678', '', '自定义 ID😀']) {
        for (const message of ['hello', '中文', '']) {
          const opts = { hash, der, userId: uid }
          const ours = mbt('sm2_sign', message, priv, der ? 1 : 0, hash ? 1 : 0, uid, '-')
          eq(`sm2 ours sig -> ref verify ${label} h${hash} d${der} u=${uid} m=${message}`, ref.sm2.doVerifySignature(message, ours, pub, opts), true)
          const theirs = ref.sm2.doSignature(message, priv, opts)
          eq(`sm2 ref sig -> ours verify ${label} h${hash} d${der} u=${uid} m=${message}`, mbt('sm2_verify', message, theirs, pub, der ? 1 : 0, hash ? 1 : 0, uid), 'true')
          eq(`sm2 ours rejects tamper ${label} h${hash} d${der} u=${uid} m=${message}`, mbt('sm2_verify', message + '!', ours, pub, der ? 1 : 0, hash ? 1 : 0, uid), 'false')
        }
      }
    }
  }
}
const overrideSig = mbt('sm2_sign', 'hi', K1, 0, 1, '1234567812345678', PUB2)
eq('sm2 sign pub override ref', ref.sm2.doVerifySignature('hi', overrideSig, PUB2, {}), false)
eq('sm2 sign pub override ours', mbt('sm2_verify', 'hi', overrideSig, PUB2, 0, 1, '1234567812345678'), 'false')
const rawPubSig = mbt('sm2_sign', 'hi', K1, 0, 1, '1234567812345678', PUB1.slice(2))
eq('sm2 sign raw 128 pub', ref.sm2.doVerifySignature('hi', rawPubSig, PUB1, {}), true)

/* ================= generated keys ================= */
for (let i = 0; i < 4; i++) {
  const [priv, pub] = mbt('sm2_keygen').split(',')
  eq(`keygen ${i} priv length`, priv.length, 64)
  eq(`keygen ${i} pub length`, pub.length, 130)
  eq(`keygen ${i} pub prefix`, pub.slice(0, 2), '04')
  eq(`keygen ${i} reference verify`, ref.sm2.verifyPublicKey(pub), true)
  eq(`keygen ${i} reference derive`, ref.sm2.getPublicKeyFromPrivateKey(priv), pub)
  const ct = mbt('sm2_enc', 'keygen roundtrip', pub, 1)
  eq(`keygen ${i} reference decrypt`, ref.sm2.doDecrypt(ct, priv, 1), 'keygen roundtrip')
}

console.log(`\n==== MoonBit <-> sm-crypto-x interop: pass=${pass} fail=${fail} ====`)
if (fail > 0) {
  for (const failure of failures.slice(0, 40)) console.log(' -', failure)
  process.exit(1)
}
