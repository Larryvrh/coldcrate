<p align="center">
  <img src="https://raw.githubusercontent.com/Larryvrh/coldcrate/main/assets/logo.png" alt="ColdCrate" width="520">
</p>

<p align="center">
  <b>行式、自描述、单文件的冷存储格式。</b><br>
  结构化行 + 重 blob,一次归档、按 offset 读回 —— 内置压缩与加密。
</p>

<p align="center">
  <a href="https://pypi.org/project/coldcrate/"><img alt="PyPI" src="https://img.shields.io/pypi/v/coldcrate?color=2b7bba"></a>
  <img alt="Python" src="https://img.shields.io/badge/python-3.9%2B-2b7bba">
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-2b7bba"></a>
  <img alt="Format" src="https://img.shields.io/badge/format-v1-2b7bba">
  <img alt="Dependencies" src="https://img.shields.io/badge/core%20deps-xxhash-2b7bba">
</p>

<p align="center">
  <a href="README.md">English</a> · <b>简体中文</b>
</p>

---

## ColdCrate 是什么?

ColdCrate 是一种文件**格式**(以及一个轻量、依赖极少的 Python 库),用于归档"每条记录是**结构化行 + 一个重 blob**"的数据集 —— 比如带元数据的图片、embedding、文档、模型分片。

一个 *chunk* 就是单个文件:一个小 header、一段**内嵌的 JSON schema**(完整描述每一行),后面是**只追加**的、带长度前缀的 entry 流。每条 entry 的 payload 可以独立**压缩**(LZ4 / Zstd)和**加密**(AES-256-XTS,由 passphrase 派生)。

```
┌──────────────┬───────────────┬──────── 只追加 ──────────────────────┐
│  Header 128B │  JSON schema  │  entry · entry · entry · entry · …   │
└──────────────┴───────────────┴──────────────────────────────────────┘
                  ▲ schema 随数据走 —— 文件自解释
```

它刻意**不内置索引**。快速查找是调用方的事,通过一份外部 manifest 记录 `(resource_id, offset)` —— 这样格式始终是一个干净、可预期的字节容器。

## 为什么用 ColdCrate?

- 📦 **自描述。** schema 就在文件里。把一个 chunk 给别人,他能读到每个字段的名字、类型、描述,无需额外文档。`scan()` 能完整重建丢失的 manifest。
- 🧬 **真类型、真嵌套。** `u8…u64 / i8…i64 / f32 / f64 / bool / bytes / utf8 / uuid / timestamp`,外加定长/变长数组和嵌套 struct,可任意组合。
- 🗜️ **内置压缩。** 逐条 LZ4 或 Zstd,level 可调;对已压缩的 blob 可逐条跳过。
- 🔐 **内置加密。** AES-256-XTS,由 passphrase 派生(随机 salt + scrypt 存在 header)。schema 也一起加密,字段名不泄露。错误 passphrase 在 `open()` 时即快速失败。
- ➕ **只追加、无 seal。** 随时可继续追加;崩溃绝不破坏已有 entry。带 checksum 的 `scan()` 恢复一切合法数据;`repair()` 截掉尾部垃圾。
- 🧊 **为规模而生。** 流式读写(内存与 chunk 大小无关恒定平坦)、8 字节对齐便于 `mmap`、跨 chunk 天然并行 —— 数 GB 的 chunk、成千上万个,正是设计目标。
- 🪶 **轻量。** 核心安装只拉 `xxhash`。压缩和加密后端是可选 extras,用到才懒加载。
- 🔎 **完全类型化。** 附带 `py.typed`(PEP 561)、mypy 严格模式零问题,你的 type checker 能看到每个签名。

## 安装

```bash
pip install coldcrate            # 核心(仅 xxhash 校验)
pip install coldcrate[zstd]      # + Zstd 压缩
pip install coldcrate[lz4]       # + LZ4 压缩
pip install coldcrate[crypto]    # + AES-256-XTS 加密
pip install coldcrate[all]       # 全部
```

后端懒加载;用了没装的会抛清晰的 `CompressionError` / `EncryptionError`。

## 快速上手

```python
import coldcrate as cc

schema = cc.Schema(
    description="image dataset",
    fields=[
        cc.Field("source",     "utf8", description="origin URL"),
        cc.Field("category",   "utf8"),
        cc.Field("dimensions", cc.Struct([
            cc.Field("width",  "u32"),
            cc.Field("height", "u32"),
        ])),
        cc.Field("tags",       cc.VarArray("utf8")),
        cc.Field("embedding",  cc.FixedArray("f32", 768), nullable=True),
        cc.Field("image_data", "bytes"),
    ],
)

# --- 写 ---
manifest = []
with cc.ChunkWriter.create("images.coldcrate", schema, compression="zstd") as w:
    res = w.append(b"img-001", {
        "source": "http://example.com/a.jpg",
        "category": "cat",
        "dimensions": {"width": 800, "height": 600},
        "tags": ["cute", "outdoor"],
        "embedding": None,
        "image_data": jpeg_bytes,
    })
    manifest.append((b"img-001", res.offset))   # 记下落点

# --- 按 offset 读(manifest 驱动)---
with cc.ChunkReader.open("images.coldcrate") as r:
    entry = r.read_at(manifest[0][1])
    print(entry.fields["category"], entry.checksum_ok)

    # 或者顺序遍历
    for entry in r.scan():
        ...
```

**行就是一个匹配 schema 的 `dict`**:嵌套 struct 是嵌套 dict,数组是 list。校验是严格的 —— 整数越界、类型不对、缺非空字段、多余的 key 都会抛 `SchemaError`,绝不静默强转。

## 什么时候用 —— 什么时候别用

**适合 ColdCrate 的场景:**

- 归档大量结构化记录,每条带一个较大 blob,按 **offset**(或全量 scan)读回,而非临时查询。
- 想要**单个自包含文件**自解释,可选压缩加密,不用跑数据库。
- 访问模式是**写一次为主、偶尔读** —— 冷存储、数据集分发、ML 训练分片。

**该用别的:**

| 你需要…… | 改用 |
| --- | --- |
| 临时查询 / 二级索引 | SQLite、DuckDB、真数据库 |
| 宽表列式分析 | Parquet / Arrow |
| 原地随机更新或删除 | 可变存储(ColdCrate 只追加) |
| 开箱即用的防主动篡改认证 | 自己叠 HMAC/签名(XTS 无 MAC —— 见 [加密](#加密)) |
| 不碰其余字段只读一个子字段 | —— 读取会 **eager** 解码整行 |
| 今天就要非 Python reader | —— 目前只有 Python 实现(格式本身很简单) |

## 核心概念

- **Chunk** —— 一个文件。创建时定下 header + schema,之后只追加。
- **Schema** —— 行定义,以 JSON 内嵌。一个 chunk 一个 schema,每条 entry 都遵循它。
- **resource_id** —— 每条 entry 的不透明句柄(1–512 字节),用于从 manifest 引用 entry。明文 chunk 里是明文;加密 chunk 里**一起加密**(随 schema 和 payload),敏感 id 不泄漏。
- **Manifest** —— **你的**外部索引:通常是从每次 `append()` 收集的 `(resource_id, chunk_path, offset, …)`。ColdCrate 不内置索引,因为没有 manifest 时 resource_id 无从查起,有 manifest 时 offset 已经在里面了。全量 `scan()` 可重建它。

## 什么存进 crate、什么由你提供

chunk 是自描述的:读取它所需的算法和参数都写进了 header 和 schema,所以打开时无从指错、也就不会静默读出垃圾。

| `create()` 时设的 | 存进 chunk? | 读取时需要传? |
| --- | --- | --- |
| `schema` | ✅ 内嵌 JSON | 否 —— 从文件读 |
| `compression` 算法 | ✅ header | 否 |
| `encryption` 算法 | ✅ header | 否 |
| `kdf` 参数 + 随机 salt | ✅ header | 否 |
| `chunk_id`、`created_at` | ✅ header | 否 |
| `compression_level` | ❌ 仅 writer 端 | 永不需要 —— 解压用不上 |
| `passphrase` | ❌ 它是秘密 | **是**,加密 chunk 才需要 |

所以你传给 `ChunkReader.open()` 的**只有** `passphrase`,且仅加密 chunk 需要。你无法"传错"压缩/加密算法、level 或 KDF —— 它们来自文件而非你。**错误 passphrase 在 `open()` 即快速失败**(加密的 schema 解不出),绝不静默读出垃圾。

## 指南

### Schema 与类型

原始类型是字符串;复合类型是 helper 对象,可任意嵌套。

| 类型 | Python 值 |
| --- | --- |
| `u8 u16 u32 u64 i8 i16 i32 i64` | `int`(范围校验) |
| `f32 f64` | `float` |
| `bool` | `bool`(严格 —— 非 `0/1`) |
| `bytes` | `bytes` / `bytearray` / `memoryview` |
| `utf8` | `str` |
| `uuid` | `uuid.UUID`(或 16 字节) |
| `timestamp` | `int` —— Unix 微秒(无时区魔法) |
| `Struct([Field, …])` | 嵌套 `dict` |
| `FixedArray(elem, n)` | 正好 `n` 个的 `list` |
| `VarArray(elem)` | 任意长的 `list` |

任意 `Field` 可 `nullable=True`(值为 `None`,或省略该 key)。嵌套深度上限 64 层,读取时内嵌 schema 上限 8 MiB,所以病态或恶意 schema 会抛干净错误而不是把栈撑爆。单个变长字段(`bytes`/`utf8`/数组)受 u32 长度前缀限制(~4 GiB)。

### 压缩

按 chunk 设置,可逐条退出。level 是 writer 端的速度/压缩比旋钮,**不入格式**(解压不需要它)。

```python
cc.ChunkWriter.create("c.coldcrate", schema, compression="zstd", compression_level=19)
...
w.append(rid, row, compress=False)   # 这个 blob 已是压缩格式(如 JPEG)
```

### 加密

**passphrase 是你提供的唯一秘密。** 随机 salt 和 scrypt 参数存在 header,所以文件完整描述了如何重新派生密钥;同口令在不同 chunk 得到不同密文。

```python
with cc.ChunkWriter.create(
    "secret.coldcrate", schema,
    compression="zstd", encryption="aes-256-xts", passphrase="correct horse",
    kdf=(18, 8, 1),                  # 可选:冷存储可调高 scrypt log2n
) as w:
    w.append(b"k", {...})

with cc.ChunkReader.open("secret.coldcrate", passphrase="correct horse") as r:
    entry = r.read_at(off)           # 透明解密
```

chunk 加密时,其 **schema 和 `resource_id` 也一起加密** —— 字段名和 id 都和值一样敏感,开了加密就不该泄漏它们。无密钥 `open()` 仍能看 header、尺寸、做完整性校验、用 `scan_raw()`(存储态字节),但 `reader.schema is None`,字段**和** `resource_id` 都需要密钥。**错误 passphrase 在 `open()` 即失败**(schema 解不出)。代价:重建 `resource_id`→offset 的 manifest 现在也需要密钥 —— 无密钥的完整性巡检(数条数、offset、checksum)仍可用。

> **威胁模型。** AES-256-XTS 只保证机密性,不提供认证(等长加密 → 无处放 MAC)。XXH64 校验和检测**损坏**,不检测**篡改**(它无密钥)。若威胁模型含主动篡改,请自己在外层叠 HMAC 或签名。

### 删除(tombstone)

只追加 ⇒ 删除是逻辑的。`append_tombstone(rid)` 写一个标记(tombstone flag、空 payload);reader 返回时 `tombstone is True`、`fields is None`。解析是调用方逻辑,和 `resource_id` 唯一性一样:

```python
w.append(b"img-001", {...})
w.append_tombstone(b"img-001")       # 后写的标记逻辑删除它

live = {}
for e in r.scan():
    if e.tombstone:
        live.pop(e.resource_id, None)
    else:
        live[e.resource_id] = e.offset
```

### 持久化与恢复

`append()` 只写 entry,别的不动。header 的 `entry_count` / `tail_offset` 在 `flush()` / `close()` 时提交;`flush(sync=True)` 加 `fsync`。`tail_offset` 最后写、作为提交标记:reader **只在** `tail_offset == 文件大小`时才信任缓存计数,否则两者都读作 `None` —— 绝不给似是而非的陈旧值。

崩溃后,`coldcrate.repair(path)` 扫描最长合法 entry 序列(checksum 校验、无需 passphrase)、截掉尾部残块、重写计数。`ChunkWriter.open()` 在脏 chunk 上拒绝追加,直到你 repair。损坏的 chunk 绝不让 reader 崩:`scan()` resync 跳过损坏、产出合法部分;任何畸形输入抛干净的 `ColdCrateError`。

### 并发

一个 chunk **单 writer**:`create()` / `open()` 取 best-effort 排他锁(有 `fcntl.flock` 则用),第二个 writer 快速失败而非交错写坏。**reader 不加锁** —— 多个 `ChunkReader`(以及共享同一个的多线程,因为 `read_at` 是定位读)可并发读,甚至在 writer 追加期间。跨 chunk 并行不受限:每个 chunk 是独立文件。

### 性能与规模

ColdCrate 是流式的 —— 读写都是一次一条 entry 在内存里 —— 所以内存与 chunk/数据集大小无关恒定平坦,单个 chunk 可远超 RAM。单核参考吞吐,**512 KiB 不可压缩 payload**(真实的 entry 尺寸,已压缩媒体;实际取决于数据和硬件):

| 管线 | 写 | scan | 随机 `read_at` |
| --- | --- | --- | --- |
| 明文 | ~2.5 GiB/s | ~3.8 GiB/s | ~4.3 GiB/s |
| + zstd | ~1.7 GiB/s | ~3.3 GiB/s | ~3.5 GiB/s |
| + AES-256-XTS | ~1.0 GiB/s | ~2.0 GiB/s | ~2.1 GiB/s |

这个尺寸下受内存带宽限制。加密大致把写吞吐砍半;entry 很小(几 KiB)时差距会大得多,因为瓶颈变成每条的 cipher 构造而非 AES 本身 —— 所以 entry 别切太碎。因为 chunk 独立,**聚合吞吐随核数扩展** —— 22 核机器上 8 个并行 加密+zstd writer 达 ~3.5 GiB/s,单个约 ~700 MiB/s(~5×)。TB 级数据集就分片到多 chunk、每核(或每机)一个 writer:

```python
from concurrent.futures import ProcessPoolExecutor

def write_shard(task):
    path, rows = task
    with cc.ChunkWriter.create(path, SCHEMA, compression="zstd") as w:
        for rid, row in rows:
            w.append(rid, row)

with ProcessPoolExecutor(max_workers=16) as ex:
    list(ex.map(write_shard, shard_tasks))
```

在你自己的硬件上测:

```bash
python benchmarks/bench.py                          # 压缩 × 加密矩阵
python benchmarks/bench.py --codec                  # 纯编解码吞吐
python benchmarks/bench.py --parallel-chunks 16     # 多进程扩展
python benchmarks/bench.py --stress --target-gb 10  # 持续大写入
python benchmarks/gil_scaling_probe.py              # 为什么加密不上多线程
```

## 注意事项与坑

依赖它之前值得知道的:

- **无内置索引。** 你得自己维护 offset 的 manifest,或用 `scan()` 找东西。这是有意为之。
- **无认证。** XTS 只保机密性、校验和无密钥。怕篡改就自己叠 MAC/签名。
- **读取整行解码。** 没有 lazy/部分字段访问 —— 取一个子字段也会物化整条 entry。
- **大单 payload 瞬时占几倍内存**(压缩/加密/解码期间)。单个变长字段上限 ~4 GiB;更大的 blob 拆到多条 entry。
- **加密随机访问:复用 reader。** `open()` 跑 scrypt(几十毫秒)。每次读都开会让 KDF 主导成本 —— 让 reader 开着 / 池化。
- **压缩 `level` 不存储**;只影响 writer。解压一律可行。
- **每 chunk 单 writer。** 有 `flock` 处并发 writer 被挡,无处(如 Windows)行为未定义 —— 那里自己守单 writer 纪律。
- **格式未到 1.0。** 磁盘布局(`FORMAT_VERSION = 2`)在 1.0 前可能变;暂无跨版本兼容保证。(reader 仍接受 v1 chunk,其 `resource_id` 是明文。)

---

## API 参考

```python
import coldcrate as cc          # 下面一切都从这里重导出
```

本包附带 `py.typed`(PEP 561)且完全注解,type checker 能解析每个签名。

| 分组 | 符号 |
| --- | --- |
| **Schema 与类型** | `Schema` · `Field` · `Struct` · `FixedArray` · `VarArray` |
| **写** | `ChunkWriter` · `AppendResult` |
| **读** | `ChunkReader` · `Entry` · `RawEntry` |
| **header 与恢复** | `ChunkHeader` · `repair()` · `RepairResult` |
| **错误** | `ColdCrateError` + 5 个子类 |

<details>
<summary><b>Schema、Field 与类型</b> —— 定义一行的形状</summary>

```python
Schema(fields: list[Field], description: str | None = None, version: int = 1)
```

内嵌在 chunk 里的行定义;构造时校验(形状非法抛 `SchemaError`,嵌套上限 64 层)。

```python
schema.encode_row(row: dict) -> bytes
schema.decode_row(buf: bytes | bytearray | memoryview) -> dict
schema.to_dict() -> dict
schema.to_json_bytes() -> bytes
Schema.from_dict(d: dict) -> Schema            # 类方法
Schema.from_json_bytes(raw: bytes) -> Schema   # 类方法
```

```python
Field(name: str, type: TypeExpr, nullable: bool = False, description: str | None = None)
Struct(fields: list[Field])
FixedArray(elem: TypeExpr, count: int)         # count >= 1
VarArray(elem: TypeExpr)
```

`type` 是**类型字符串**或复合类型。`nullable=True` 允许 `None`(或省略该 key)。

**类型字符串** —— `u8 u16 u32 u64` · `i8 i16 i32 i64` · `f32 f64` · `bool` · `bytes` · `utf8` · `uuid` · `timestamp`

</details>

<details>
<summary><b>ChunkWriter</b> —— 新建 chunk 并追加 entry</summary>

```python
ChunkWriter.create(
    path: str | os.PathLike,
    schema: Schema,
    *,
    compression: str = "none",              # "none" | "lz4" | "zstd"
    compression_level: int | None = None,   # 后端 level;writer 端,不存储
    encryption: str = "none",               # "none" | "aes-256-xts"(需 passphrase)
    passphrase: str | bytes | None = None,  # 唯一的加密秘密
    kdf: tuple[int, int, int] | None = None, # (log2n, r, p),默认 (15, 8, 1)
    chunk_id: uuid.UUID | None = None,
    created_at: int | None = None,          # Unix 微秒
) -> ChunkWriter
```

新建 chunk —— 排他创建,已存在则抛 `FileExistsError` —— 并写入 header 和 schema。

```python
ChunkWriter.open(path, *, passphrase=None, compression_level=None) -> ChunkWriter
```

打开已有 chunk 以追加。加密则需 `passphrase`;脏 chunk 抛 `InvalidChunkError`(先 `repair()`),被别的 writer 锁住抛 `ColdCrateError`。

```python
writer.append(resource_id: bytes, row: dict, *,
              compress: bool | None = None, encrypt: bool | None = None) -> AppendResult
writer.append_tombstone(resource_id: bytes) -> AppendResult
writer.append_many(items: Iterable[tuple[bytes, dict]]) -> list[AppendResult]
writer.flush(*, sync: bool = False) -> None
writer.close(*, sync: bool = False) -> None
```

`append` 把 `row`(按 schema 校验)序列化、可选压缩+加密、追加;`compress`/`encrypt` 默认跟随 chunk 设置,传 `False` 跳过。header 计数在 `flush`/`close` 提交(`sync=True` 加 `fsync`)。

**属性** —— `header` · `schema` · `entry_count` · `tail_offset`

</details>

<details>
<summary><b>ChunkReader</b> —— 按 offset 读或扫描</summary>

```python
ChunkReader.open(path, *, passphrase=None, mmap=True) -> ChunkReader
```

`passphrase` 用于解码加密 chunk 的字段**和** `resource_id`;header、尺寸、`scan_raw`(存储态字节)无需它。`mmap=True` 内存映射便于随机访问。

```python
reader.read_at(offset: int) -> Entry
reader.scan(*, verify: bool = True) -> Iterator[Entry]
reader.scan_raw(*, verify: bool = True) -> Iterator[RawEntry]
reader.close() -> None
```

- **`read_at`** —— 按绝对 offset(来自 manifest)读单条;完整性经 `Entry.checksum_ok` 报告,不抛。
- **`scan`** —— 顺序产出每条解码 entry。`verify=True` 跳过损坏 resync(恢复);`verify=False` 更快、信任 framing、遇首个异常即停。
- **`scan_raw`** —— 同 `scan`,但产出**存储态**(仍压缩/加密)payload;无需 passphrase。

**属性** —— `header -> ChunkHeader` · `schema -> Schema | None`(无密钥打开加密 chunk 时为 `None`)

</details>

<details>
<summary><b>结果与 header</b> —— <code>AppendResult</code>、<code>Entry</code>、<code>RawEntry</code>、<code>ChunkHeader</code></summary>

```python
AppendResult(offset: int, checksum: int)
# 记进你的 manifest

Entry(offset: int, resource_id: bytes, fields: dict | None,
      checksum_ok: bool | None, flags: int)
# .tombstone  .compressed  .encrypted —— tombstone 时 fields 为 None,
# 未校验时 checksum_ok 为 None

RawEntry(offset: int, resource_id: bytes, payload: bytes,
         checksum_ok: bool | None, flags: int)
# payload 是存储态(压缩/加密)字节;flag 属性相同

ChunkHeader(version, flags, chunk_id, created_at, schema_size,
            compression, encryption, kdf_salt, kdf_log2n, kdf_r, kdf_p,
            entry_count, tail_offset)
# .data_start;entry_count / tail_offset 为 int 或 None(非 None ⇒ 精确)
```

</details>

<details>
<summary><b><code>repair()</code> 与错误</b></summary>

```python
coldcrate.repair(path: str | os.PathLike) -> RepairResult
RepairResult(entry_count: int, tail_offset: int, truncated_bytes: int)
```

恢复崩溃留下的脏 chunk:保留最长 checksum 合法前缀、截掉尾部垃圾、重写计数。

所有异常派生自 **`ColdCrateError`**:

| 异常 | 何时抛 |
| --- | --- |
| `InvalidChunkError` | magic/version/header 损坏、schema 超大、或追加时脏 |
| `InvalidEntryError` | entry 畸形/截断,或行不匹配 schema |
| `SchemaError` | schema 非法,或行的值不匹配 |
| `CompressionError` | 缺后端或(解)压缩失败 |
| `EncryptionError` | 缺 passphrase/后端,或 KDF 参数非法 |

**常量** —— `coldcrate.__version__` · `MAGIC`(`b"COLDCRT\0"`)· `FORMAT_VERSION`(`2`)

</details>

---

## 许可

[MIT](LICENSE) © larryvrh
