# sm-crypto-mbt

中文 | [English](https://github.com/jeromexiong/sm-crypto-mbt/blob/main/docs/en/README.md)

[GitHub](https://github.com/jeromexiong/sm-crypto-mbt) · [Mooncakes](https://mooncakes.io/docs/jeromexiong/sm-crypto-mbt) · [使用 Skill](https://mooncakes.io/skills/jeromexiong/sm-crypto-mbt@0.1.5)

`sm-crypto-x` 接口的纯 MoonBit 实现：SM2 / SM3 / SM4 国密算法，保留 ECDH、PBKDF2-HMAC-SM3、SM4-CTR 等增强接口，不依赖 Rust 核心、WebAssembly 胶水或 JavaScript 密码库。

模块名：`jeromexiong/sm-crypto-mbt`

## 特性

- 对齐 `sm-crypto-x` / `sm-crypto 0.5.9` 的字符串 API 与默认值。
- 完整实现：SM2 密钥生成、公私钥推导、压缩/比较/校验、C1C3C2 与 C1C2C3 加解密、签名验签、Z 值、ECDH、严格 DER；SM3、HMAC-SM3、PBKDF2-HMAC-SM3；SM4 ECB/CBC、PKCS#5/PKCS#7/无填充、字节数组输出、CTR。
- 失败语义与原接口一致：程序性错误 `raise Failure("...")`，SM2 解密/验签业务失败返回空串或 `false`。
- 纯 MoonBit 实现核心算法；随机数使用 MoonBit 核心库 `@env.rand` 的平台熵源。

## 快速开始

在调用方的 `moon.pkg` 中导入：

```moonbit nocheck
///|
import {
  "jeromexiong/sm-crypto-mbt/src" @smx,
}
```

```moonbit nocheck
///|
fn demo() -> Unit raise Failure {
  let kp = @smx.sm2GenerateKeyPair()
  let cipher = @smx.sm2Encrypt("123456", kp.publicKey)
  let plain = @smx.sm2Decrypt(cipher, kp.privateKey)
  assert_eq(plain, "123456")

  let signature = @smx.sm2Sign(
    "order-1001",
    kp.privateKey,
    options=@smx.Sm2SignOptions::new(der=true, userId="alice@example.com"),
  )
  assert_true(
    @smx.sm2VerifySignature(
      "order-1001",
      signature,
      kp.publicKey,
      options=@smx.Sm2VerifyOptions::new(der=true, userId="alice@example.com"),
    ),
  )

  let digest = @smx.sm3("123456")
  let mac = @smx.sm3(
    "123456",
    options=@smx.Sm3Options::new(key="0123456789abcdeffedcba9876543210"),
  )
  let derived = @smx.sm3Pbkdf2(
    "password",
    "73616c74",
    iterations=10000,
    outLength=32,
  )

  let sm4_key = "0123456789abcdeffedcba9876543210"
  let encrypted = match @smx.sm4Encrypt("123456", sm4_key) {
    @smx.Text(hex) => hex
    @smx.Raw(_) => ""
  }
  let decrypted = match @smx.sm4Decrypt(encrypted, sm4_key) {
    @smx.Text(text) => text
    @smx.Raw(_) => ""
  }
  assert_eq(decrypted, "123456")
  ignore((digest, mac, derived))
}
```

## API

### 生命周期

| MoonBit | 说明 |
| --- | --- |
| `ensureSm2Ready() -> Unit` | 就绪钩子；纯 MoonBit 核心同步可用，调用无副作用 |

### SM2

| MoonBit | 说明 |
| --- | --- |
| `sm2GenerateKeyPair() -> Sm2KeyPair raise Failure` | 生成密钥对；`privateKey` 为 64 位 hex，`publicKey` 为 `04` 开头 130 位 hex |
| `sm2GetPublicKeyFromPrivateKey(privateKey)` | 由私钥推导公钥；非法私钥 `Invalid private key` |
| `sm2CompressPublicKey(publicKey)` | 压缩为 `02`/`03` 开头 66 位 hex |
| `sm2ComparePublicKey(a, b)` | 比较两个合法公钥是否表示同一点（压缩/非压缩可互比） |
| `sm2VerifyPublicKey(publicKey)` | 校验未压缩/压缩公钥；非 hex 或不在曲线上返回 `false` |
| `sm2Encrypt(message, publicKey, cipherMode? = 1)` | SM2 加密；`1` = C1C3C2，`0` = C1C2C3；非法公钥 `Invalid public key` |
| `sm2Decrypt(cipherText, privateKey, cipherMode? = 1)` | SM2 解密；业务失败返回 `""`，非法私钥抛错，非法 UTF-8 明文 `Malformed UTF-8 data` |
| `sm2Sign(message, privateKey, options?)` | 签名；默认 `hash=true`、`der=false`、`userId="1234567812345678"` |
| `sm2VerifySignature(message, signature, publicKey, options?)` | 验签；失败返回 `false`，不抛错 |
| `sm2GetPoint() -> Sm2Point raise Failure` | 调试用随机点；`k == privateKey`，`x1 == publicKey[2:66]` |
| `sm2Ecdh(privateKey, peerPublicKey)` | 返回共享点 x 坐标（64 位 hex） |
| `sm2ComputeZ(publicKey, userId?)` | 返回 Z 值（64 位 hex）；`userId` 省略时使用默认 ID |

`Sm2SignOptions::new(der? = false, hash? = true, publicKey?, userId?)`。
`publicKey` 可用于指定 Z 计算所用公钥（默认由私钥推导）。

`Sm2VerifyOptions::new(der? = false, hash? = true, userId?)`。

签验双方的 `hash`、`der`、`userId` 必须一致。`hash=false` 时直接把消息字节按大端整数规约到标量，不计算 `Z || M` 摘要。

### SM3

| MoonBit | 说明 |
| --- | --- |
| `sm3(message, options?) -> String` | SM3 摘要；`options.key` 为非空 hex 时计算 HMAC-SM3（key 解析沿用原接口的宽松 hex 规则） |
| `sm3Pbkdf2(password, saltHex, iterations? = 10000, outLength? = 32) -> String raise Failure` | PBKDF2-HMAC-SM3；`saltHex` 为 1–64 字节严格 hex，`iterations` 1–2147483647，`outLength` 1–4096 字节 |

`Sm3Options::new(key?)`。省略 `options`、`key=None` 或 `key=""` 均计算普通 SM3。

### SM4

| MoonBit | 说明 |
| --- | --- |
| `sm4Encrypt(message, key, options?) -> Sm4Result raise Failure` | 默认 ECB + PKCS#7，返回 `Sm4Result::Text(hex)` |
| `sm4Decrypt(cipherText, key, options?) -> Sm4Result raise Failure` | 选项需与加密一致；默认返回 `Sm4Result::Text(plaintext)` |
| `sm4CtrCrypt(dataHex, keyHex, ivHex) -> String raise Failure` | SM4-CTR，加解密同一函数，返回等长 hex |

`Sm4Options::new(padding?, mode?, iv?, output?)`：

- `padding`：`"pkcs#5"` / `"pkcs#7"` 启用填充（默认 `"pkcs#7"`）；其他值（如 `"none"`、`""`）不填充。
- `mode`：仅小写 `"cbc"` 启用 CBC；其他值按 ECB。
- `iv`：CBC 必填 16 字节 hex；ECB 忽略。
- `output`：`"array"` 返回 `Sm4Result::Raw(Bytes)`；其他或省略返回 `Sm4Result::Text(String)`。

MoonBit 没有联合类型 `string | number[]`，因此用静态和类型 `Sm4Result` 表达原接口的两种返回形态：

```moonbit nocheck
let key = "0123456789abcdeffedcba9876543210"
let raw = match @smx.sm4Encrypt("123456", key, options=@smx.Sm4Options::new(output="array")) {
  @smx.Raw(bytes) => bytes
  @smx.Text(_) => b""
}
assert_eq(raw.length(), 16)
```

## 失败语义

与 `sm-crypto-x` 一致，程序性错误使用 `raise Failure(message)`：

| 场景 | 行为 |
| --- | --- |
| SM2 公钥非法 | `sm2Encrypt` / `sm2ComputeZ` / `sm2Ecdh` → `Failure("Invalid public key")` |
| SM2 私钥非法 | `sm2Decrypt` / `sm2Sign` / `sm2GetPublicKeyFromPrivateKey` / `sm2Ecdh` → `Failure("Invalid private key")` |
| SM2 解密业务失败 | 错私钥、密文被改、模式不符、非纯 hex、长度不足 → 返回 `""` |
| SM2 明文非合法 UTF-8 | `sm2Decrypt` → `Failure("Malformed UTF-8 data")` |
| SM2 验签失败 | 返回 `false` |
| SM4 密钥/IV/填充非法 | `Failure("key is invalid")` / `Failure("iv is invalid")` / `Failure("padding is invalid")` |
| PBKDF2 参数非法 | `Failure("salt is invalid")` / `Failure("iterations is invalid")` / `Failure("out length is invalid")` |
| SM4-CTR 参数非法 | `Failure("key is invalid")` / `Failure("iv is invalid")` / `Failure("data is invalid")` |

严格校验规则与原实现保持一致：非 DER 签名必须恰好 128 位纯 hex；DER 解析拒绝非最小整数、负整数、多余尾随数据；公钥含非 hex 字符一律判非法；SM2 密文必须为纯 hex 且不少于 192 位。

## 随机数

`sm2GenerateKeyPair`、`sm2GetPoint`、`sm2Encrypt`、`sm2Sign` 使用 `@env.rand(32)` 读取宿主 CSPRNG。拿不到熵时返回 `Failure("rng failed")`，不会回退到可预测随机源。

- `wasm`（默认目标，WASI 测试运行时）：可用
- `js`：可用（需要 `globalThis.crypto.getRandomValues`）
- `native`：可用（MoonBit native 运行时熵源）
- `wasm-gc`：MoonBit 当前核心库未给该目标提供熵源；确定性算法和验签可用，随机相关接口会按上述契约失败

## 验证

```bash
moon test -d -p jeromexiong/sm-crypto-mbt/src
moon test --target js -d -p jeromexiong/sm-crypto-mbt/src
moon test --target native -d -p jeromexiong/sm-crypto-mbt/src
moon test --target wasm-gc -d -p jeromexiong/sm-crypto-mbt/src
```

当前结果：

- `wasm` / `js` / `native`：15 项测试全部通过
- `wasm-gc`：12 项确定性测试全部通过（3 项随机相关测试按目标条件跳过）

与 `sm-crypto-x` 的 JavaScript 参考包做双向互操作矩阵：

```bash
moon build --target js
node scripts/interop.mjs
```

脚本默认读取同级仓库的参考包 `../sm-crypto-x/test/ref/sm-crypto-0.5.9.esm.js`，也可用 `SM_CRYPTO_REF=/path/to/ref.js` 指定。矩阵覆盖 SM3/HMAC/PBKDF2、SM4 全模式/填充/数组输出/CTR、SM2 公钥操作/Z/ECDH、双向加解密、`hash × der × userId` 签名验签、密钥生成，共 555 项检查。

## 发布

推送 `v*` tag 会触发 `.github/workflows/release.yml`：校验 tag 与 `moon.mod` 版本一致，运行全目标测试，发布到 Mooncakes，并把 [skills/sm-crypto-mbt](skills/sm-crypto-mbt/SKILL.md) 同步发布到 Mooncakes Skills，最后创建 GitHub Release 上传 Mooncakes 源码包。仓库需配置 Actions secret `MOONCAKES_TOKEN`（MoonBit 发布 token）。

## 目录

| 文件 | 内容 |
| --- | --- |
| `src/types.mbt` | 公开数据结构、选项构造器、`Sm4Result` |
| `src/sm2.mbt` | SM2 曲线运算（BigInt + Jacobian 坐标）、加解密、签验、DER、ECDH、Z |
| `src/sm3.mbt` | SM3、HMAC-SM3、PBKDF2-HMAC-SM3 |
| `src/sm4.mbt` | SM4 分组算法、ECB/CBC/CTR、填充 |
| `src/util.mbt` | hex、UTF-8、BigInt 工具 |
| `src/*_test.mbt` | MoonBit 测试与参考向量 |
| `cmd/interop` | 供互操作脚本调用的 MoonBit CLI 桥接 |
| `scripts/interop.mjs` | 与 `sm-crypto-x` 参考实现的交叉验证矩阵 |

## 许可证

Apache-2.0
