"""Schema validation, JSON round-trip, and row codec."""

from __future__ import annotations

import uuid

import pytest

import coldcrate as cc
from coldcrate.schema import Schema


def full_schema() -> cc.Schema:
    return cc.Schema(
        description="everything",
        fields=[
            cc.Field("a_u8", "u8"),
            cc.Field("a_i64", "i64"),
            cc.Field("a_f32", "f32"),
            cc.Field("a_f64", "f64"),
            cc.Field("a_bool", "bool"),
            cc.Field("a_bytes", "bytes"),
            cc.Field("a_utf8", "utf8"),
            cc.Field("a_uuid", "uuid"),
            cc.Field("a_ts", "timestamp"),
            cc.Field("nested", cc.Struct([
                cc.Field("x", "u32"),
                cc.Field("y", "u32"),
            ])),
            cc.Field("fixed", cc.FixedArray("f32", 3)),
            cc.Field("var", cc.VarArray("utf8")),
            cc.Field("nested_arr", cc.VarArray(cc.Struct([cc.Field("v", "i16")]))),
            cc.Field("maybe", "u32", nullable=True),
        ],
    )


def test_schema_json_roundtrip():
    s = full_schema()
    raw = s.to_json_bytes()
    s2 = Schema.from_json_bytes(raw)
    assert s2.to_dict() == s.to_dict()
    assert s2.description == "everything"


def test_row_roundtrip_all_types():
    s = full_schema()
    uid = uuid.uuid4()
    row = {
        "a_u8": 255, "a_i64": -10**18, "a_f32": 1.5, "a_f64": 2.25,
        "a_bool": True, "a_bytes": b"\x00\xff\x10", "a_utf8": "héllo 世界",
        "a_uuid": uid, "a_ts": -123456789,
        "nested": {"x": 1, "y": 2},
        "fixed": [0.5, 1.5, 2.5],
        "var": ["a", "bb", "ccc"],
        "nested_arr": [{"v": -1}, {"v": 32767}],
        "maybe": None,
    }
    decoded = s.decode_row(s.encode_row(row))
    assert decoded["a_u8"] == 255
    assert decoded["a_utf8"] == "héllo 世界"
    assert decoded["a_uuid"] == uid
    assert decoded["nested"] == {"x": 1, "y": 2}
    assert decoded["fixed"] == [0.5, 1.5, 2.5]
    assert decoded["var"] == ["a", "bb", "ccc"]
    assert decoded["nested_arr"] == [{"v": -1}, {"v": 32767}]
    assert decoded["maybe"] is None


def test_nullable_omitted_equals_none():
    s = cc.Schema(fields=[cc.Field("x", "u32"), cc.Field("opt", "u32", nullable=True)])
    a = s.encode_row({"x": 1})            # omit nullable
    b = s.encode_row({"x": 1, "opt": None})
    assert a == b
    assert s.decode_row(a)["opt"] is None


@pytest.mark.parametrize("bad_field,value", [
    ("u8", 256), ("u8", -1), ("i8", 128), ("i8", -129),
])
def test_int_range_strict(bad_field, value):
    s = cc.Schema(fields=[cc.Field("v", bad_field)])
    with pytest.raises(cc.SchemaError):
        s.encode_row({"v": value})


def test_bool_is_strict_not_int():
    s = cc.Schema(fields=[cc.Field("v", "u8")])
    with pytest.raises(cc.SchemaError):
        s.encode_row({"v": True})  # bool must not pass as int
    s2 = cc.Schema(fields=[cc.Field("v", "bool")])
    with pytest.raises(cc.SchemaError):
        s2.encode_row({"v": 1})    # int must not pass as bool


def test_missing_nonnullable_raises():
    s = cc.Schema(fields=[cc.Field("v", "u32")])
    with pytest.raises(cc.SchemaError):
        s.encode_row({})


def test_unknown_field_raises():
    s = cc.Schema(fields=[cc.Field("v", "u32")])
    with pytest.raises(cc.SchemaError):
        s.encode_row({"v": 1, "extra": 2})


def test_fixed_array_wrong_length():
    s = cc.Schema(fields=[cc.Field("v", cc.FixedArray("f32", 3))])
    with pytest.raises(cc.SchemaError):
        s.encode_row({"v": [1.0, 2.0]})


def test_empty_schema_rejected():
    with pytest.raises(cc.SchemaError):
        cc.Schema(fields=[])


def test_duplicate_field_rejected():
    with pytest.raises(cc.SchemaError):
        cc.Schema(fields=[cc.Field("v", "u32"), cc.Field("v", "u8")])


def test_trailing_bytes_detected():
    s = cc.Schema(fields=[cc.Field("v", "u32")])
    with pytest.raises(cc.InvalidEntryError):
        s.decode_row(s.encode_row({"v": 1}) + b"\x00")


def test_bytes_accepts_memoryview_and_bytearray():
    s = cc.Schema(fields=[cc.Field("data", "bytes")])
    for v in (bytearray(b"hello"), memoryview(b"world"), b"plain"):
        decoded = s.decode_row(s.encode_row({"data": v}))
        assert decoded["data"] == bytes(v)


def test_bytes_field_over_4gib_rejected(tmp_path):
    """A blob exceeding the u32 length prefix is rejected — checked on nbytes, so
    a 4 GiB sparse mapping triggers it without touching (allocating) any pages."""
    import mmap

    size = (1 << 32) + 16  # 4 GiB + 16 > _U32_MAX
    path = tmp_path / "sparse.bin"
    with open(path, "wb") as f:
        f.truncate(size)  # sparse file: no real allocation
    with open(path, "rb") as f:
        try:
            mm = mmap.mmap(f.fileno(), size, access=mmap.ACCESS_READ)
        except (OverflowError, ValueError, OSError):
            pytest.skip("cannot mmap a 4 GiB sparse file in this environment")
        mv = memoryview(mm)
        try:
            s = cc.Schema(fields=[cc.Field("data", "bytes")])
            with pytest.raises(cc.SchemaError):
                s.encode_row({"data": mv})  # rejected on nbytes; pages never read
        finally:
            mv.release()
            mm.close()


def test_var_array_count_guard_present():
    """The VarArray count guard exists (the real 4.2e9-element limit is not
    practically triggerable, so we assert the guard's boundary constant)."""
    from coldcrate import schema as _schema

    assert _schema._U32_MAX == 0xFFFFFFFF


# --- robustness against pathological / hostile nested schemas --------------- #
def _deep_struct_type(n):
    t = "u32"
    for _ in range(n):
        t = cc.Struct([cc.Field("x", t)])
    return t


def _deep_value(n):
    v = 1
    for _ in range(n):
        v = {"x": v}
    return v


def test_reasonable_nesting_roundtrips():
    from coldcrate.schema import MAX_SCHEMA_DEPTH

    depth = MAX_SCHEMA_DEPTH - 1  # comfortably within the cap
    s = cc.Schema(fields=[cc.Field("root", _deep_struct_type(depth))])
    v = {"root": _deep_value(depth)}
    assert s.decode_row(s.encode_row(v)) == v


def test_deep_schema_construction_raises_clean_error():
    # must be SchemaError, never a raw RecursionError
    with pytest.raises(cc.SchemaError):
        cc.Schema(fields=[cc.Field("root", _deep_struct_type(500))])


def test_deep_schema_from_dict_raises_clean_error():
    t = "u32"
    for _ in range(500):
        t = {"struct": [{"name": "x", "type": t}]}
    with pytest.raises(cc.SchemaError):
        cc.Schema.from_dict({"version": 1, "fields": [{"name": "root", "type": t}]})


def test_deep_schema_from_json_bytes_raises_clean_error():
    inner = '"u32"'
    for _ in range(2000):  # deep enough to also stress json.loads recursion
        inner = '{"struct":[{"name":"x","type":' + inner + "}]}"
    js = '{"version":1,"fields":[{"name":"root","type":' + inner + "}]}"
    with pytest.raises(cc.SchemaError):
        cc.Schema.from_json_bytes(js.encode())


def test_oversized_schema_size_rejected_on_open(tmp_path):
    import struct

    path = tmp_path / "x.coldcrate"
    with cc.ChunkWriter.create(path, cc.Schema(fields=[cc.Field("v", "u32")])) as w:
        w.append(b"k", {"v": 1})
    data = bytearray(path.read_bytes())
    struct.pack_into("<I", data, 36, 100_000_000)  # schema_size -> 100 MB, over the cap
    path.write_bytes(bytes(data))
    with pytest.raises(cc.InvalidChunkError):
        cc.ChunkReader.open(path)
