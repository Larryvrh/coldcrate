"""Self-describing row schema and binary row codec.

A ColdCrate chunk embeds its schema (as JSON) right after the header, so a file
can always be interpreted on its own.  The schema defines the structured
``payload`` of every entry; ``resource_id`` is opaque and lives outside the
schema.

Type system
-----------
* primitives: u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 bool bytes utf8 uuid timestamp
* ``FixedArray(elem, count)`` — fixed-length homogeneous array, no length prefix
* ``VarArray(elem)`` — variable-length array, u32 element-count prefix
* ``Struct(fields)`` — nested record

Composites nest arbitrarily.  Any field may be ``nullable`` (1-byte present flag
prepended at serialisation time).

Serialisation is little-endian and strictly validated: out-of-range integers,
wrong Python types, missing non-nullable fields, and unknown field names all
raise :class:`SchemaError` rather than being silently coerced.
"""

from __future__ import annotations

import array
import json
import struct
import sys
import uuid as _uuid
from dataclasses import dataclass, field as _dc_field
from typing import Any, Dict, List, Tuple, Union

from .errors import InvalidEntryError, SchemaError

# --------------------------------------------------------------------------- #
# primitive tables
# --------------------------------------------------------------------------- #
_U32 = struct.Struct("<I")

_PRIM_STRUCT = {
    "u8": struct.Struct("<B"),
    "u16": struct.Struct("<H"),
    "u32": struct.Struct("<I"),
    "u64": struct.Struct("<Q"),
    "i8": struct.Struct("<b"),
    "i16": struct.Struct("<h"),
    "i32": struct.Struct("<i"),
    "i64": struct.Struct("<q"),
    "f32": struct.Struct("<f"),
    "f64": struct.Struct("<d"),
    "timestamp": struct.Struct("<q"),  # Unix microseconds
}

_INT_RANGE = {
    "u8": (0, 0xFF),
    "u16": (0, 0xFFFF),
    "u32": (0, 0xFFFFFFFF),
    "u64": (0, 0xFFFFFFFFFFFFFFFF),
    "i8": (-0x80, 0x7F),
    "i16": (-0x8000, 0x7FFF),
    "i32": (-0x80000000, 0x7FFFFFFF),
    "i64": (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
    "timestamp": (-0x8000000000000000, 0x7FFFFFFFFFFFFFFF),
}

_FLOAT_TYPES = {"f32", "f64"}
# array typecodes for the numeric fast path (homogeneous arrays).
_ARRAY_CODE = {
    "u8": "B", "u16": "H", "u32": "I", "u64": "Q",
    "i8": "b", "i16": "h", "i32": "i", "i64": "q",
    "f32": "f", "f64": "d",
}
_PRIMITIVES = set(_PRIM_STRUCT) | {"bool", "bytes", "utf8", "uuid"}

_U32_MAX = 0xFFFFFFFF
_BIG_ENDIAN = sys.byteorder == "big"

# Cap nesting so a pathological or malicious schema (e.g. thousands of nested
# structs, possibly from an untrusted chunk header) raises a clean SchemaError
# instead of a raw RecursionError / stack exhaustion. Real schemas nest a
# handful of levels; 64 is far beyond any legitimate use and well under Python's
# recursion limit even with the multi-frame codec recursion.
MAX_SCHEMA_DEPTH = 64


# --------------------------------------------------------------------------- #
# composite type expressions
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class FixedArray:
    """A fixed-length homogeneous array of ``count`` elements of type ``elem``."""

    elem: "TypeExpr"
    count: int


@dataclass(frozen=True)
class VarArray:
    """A variable-length array of elements of type ``elem`` (u32 count prefix)."""

    elem: "TypeExpr"


@dataclass(frozen=True)
class Struct:
    """A nested record; its value is a ``dict`` keyed by the field names."""

    fields: List["Field"]


@dataclass(frozen=True)
class Field:
    """One named field. ``type`` is a type string or a composite type;
    ``nullable=True`` allows ``None`` (or omitting the key)."""

    name: str
    type: "TypeExpr"
    nullable: bool = False
    description: "str | None" = None


TypeExpr = Union[str, FixedArray, VarArray, Struct]


@dataclass(frozen=True)
class Schema:
    """The row definition embedded in a chunk. Validated on construction
    (``SchemaError`` on a bad shape; nesting capped at 64 levels)."""

    fields: List[Field]
    description: "str | None" = None
    version: int = 1

    def __post_init__(self) -> None:
        _validate_fields(self.fields, 0)

    # -- JSON round-trip ---------------------------------------------------- #
    def to_dict(self) -> Dict[str, Any]:
        """Return the schema as a JSON-serialisable dict."""
        out: Dict[str, Any] = {"version": self.version}
        if self.description is not None:
            out["description"] = self.description
        out["fields"] = [_field_to_dict(f) for f in self.fields]
        return out

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Schema":
        """Build a :class:`Schema` from its dict form (inverse of ``to_dict``)."""
        if "fields" not in d or not isinstance(d["fields"], list):
            raise SchemaError("schema must contain a 'fields' list")
        return cls(
            fields=[_field_from_dict(f, 0) for f in d["fields"]],
            description=d.get("description"),
            version=int(d.get("version", 1)),
        )

    def to_json_bytes(self) -> bytes:
        """Serialise the schema to the UTF-8 JSON form stored in the chunk."""
        # indent=2 keeps the embedded schema human-readable in a hexdump; the
        # schema is written once so its size is irrelevant next to the payload.
        text = json.dumps(self.to_dict(), ensure_ascii=False, indent=2)
        return text.encode("utf-8")

    @classmethod
    def from_json_bytes(cls, raw: bytes) -> "Schema":
        """Parse a schema from its embedded JSON bytes (raises ``SchemaError``
        on invalid or pathologically deep JSON)."""
        try:
            d = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SchemaError(f"schema block is not valid JSON: {exc}") from exc
        except RecursionError:
            # pathologically deep JSON nesting
            raise SchemaError("schema JSON nests too deeply") from None
        return cls.from_dict(d)

    # -- row codec ---------------------------------------------------------- #
    def encode_row(self, row: Dict[str, Any]) -> bytes:
        """Serialise a row dict to bytes. Strictly validated — out-of-range
        ints, wrong types, missing non-nullable fields, and unknown keys all
        raise ``SchemaError``."""
        out = bytearray()
        _encode_fields(self.fields, row, out)
        return bytes(out)

    def decode_row(self, buf: Union[bytes, bytearray, memoryview]) -> Dict[str, Any]:
        """Deserialise bytes (produced by :meth:`encode_row`) back into a row dict."""
        mv = memoryview(buf)
        value, pos = _decode_fields(self.fields, mv, 0)
        if pos != len(mv):
            raise InvalidEntryError(
                f"row has {len(mv) - pos} trailing byte(s) after schema decode"
            )
        return value


# --------------------------------------------------------------------------- #
# schema validation
# --------------------------------------------------------------------------- #
def _validate_fields(fields: List[Field], depth: int) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        raise SchemaError(f"schema nesting exceeds maximum depth {MAX_SCHEMA_DEPTH}")
    if not fields:
        raise SchemaError("schema must define at least one field")
    seen = set()
    for f in fields:
        if not isinstance(f, Field):
            raise SchemaError(f"expected Field, got {type(f).__name__}")
        if not isinstance(f.name, str) or not f.name:
            raise SchemaError("field name must be a non-empty string")
        if f.name in seen:
            raise SchemaError(f"duplicate field name {f.name!r}")
        seen.add(f.name)
        _validate_type(f.type, f.name, depth)


def _validate_type(t: TypeExpr, where: str, depth: int) -> None:
    if depth > MAX_SCHEMA_DEPTH:
        raise SchemaError(f"schema nesting exceeds maximum depth {MAX_SCHEMA_DEPTH}")
    if isinstance(t, str):
        if t not in _PRIMITIVES:
            raise SchemaError(f"unknown primitive type {t!r} at {where!r}")
    elif isinstance(t, FixedArray):
        if not isinstance(t.count, int) or t.count < 1:
            raise SchemaError(f"fixed_array count must be >= 1 at {where!r}")
        _validate_type(t.elem, where, depth + 1)
    elif isinstance(t, VarArray):
        _validate_type(t.elem, where, depth + 1)
    elif isinstance(t, Struct):
        _validate_fields(t.fields, depth + 1)
    else:
        raise SchemaError(f"unsupported type expression {t!r} at {where!r}")


# --------------------------------------------------------------------------- #
# JSON <-> type expressions
# --------------------------------------------------------------------------- #
def _type_to_json(t: TypeExpr) -> Any:
    if isinstance(t, str):
        return t
    if isinstance(t, FixedArray):
        return {"fixed_array": [_type_to_json(t.elem), t.count]}
    if isinstance(t, VarArray):
        return {"var_array": _type_to_json(t.elem)}
    if isinstance(t, Struct):
        return {"struct": [_field_to_dict(f) for f in t.fields]}
    raise SchemaError(f"unsupported type expression {t!r}")


def _type_from_json(j: Any, depth: int) -> TypeExpr:
    # Bound recursion while building the tree so deep untrusted JSON raises a
    # clean SchemaError rather than RecursionError mid-parse.
    if depth > MAX_SCHEMA_DEPTH:
        raise SchemaError(f"schema nesting exceeds maximum depth {MAX_SCHEMA_DEPTH}")
    if isinstance(j, str):
        return j
    if isinstance(j, dict):
        if "fixed_array" in j:
            elem, count = j["fixed_array"]
            return FixedArray(_type_from_json(elem, depth + 1), int(count))
        if "var_array" in j:
            return VarArray(_type_from_json(j["var_array"], depth + 1))
        if "struct" in j:
            return Struct([_field_from_dict(f, depth + 1) for f in j["struct"]])
    raise SchemaError(f"unrecognised type expression in schema JSON: {j!r}")


def _field_to_dict(f: Field) -> Dict[str, Any]:
    d: Dict[str, Any] = {"name": f.name, "type": _type_to_json(f.type)}
    if f.nullable:
        d["nullable"] = True
    if f.description is not None:
        d["description"] = f.description
    return d


def _field_from_dict(d: Dict[str, Any], depth: int) -> Field:
    if "name" not in d or "type" not in d:
        raise SchemaError(f"field requires 'name' and 'type': {d!r}")
    return Field(
        name=d["name"],
        type=_type_from_json(d["type"], depth),
        nullable=bool(d.get("nullable", False)),
        description=d.get("description"),
    )


# --------------------------------------------------------------------------- #
# encoding
# --------------------------------------------------------------------------- #
def _encode_fields(fields: List[Field], row: Dict[str, Any], out: bytearray) -> None:
    if not isinstance(row, dict):
        raise SchemaError(f"expected a dict row/struct, got {type(row).__name__}")
    allowed = {f.name for f in fields}
    extra = set(row) - allowed
    if extra:
        raise SchemaError(f"unknown field(s) for schema: {sorted(extra)}")
    for f in fields:
        present = f.name in row
        value = row.get(f.name)
        if f.nullable:
            if not present or value is None:
                out += b"\x00"
                continue
            out += b"\x01"
        elif not present or value is None:
            raise SchemaError(f"missing value for non-nullable field {f.name!r}")
        _encode_type(f.type, value, out, f.name)


def _encode_type(t: TypeExpr, v: Any, out: bytearray, where: str) -> None:
    if isinstance(t, str):
        _encode_primitive(t, v, out, where)
    elif isinstance(t, FixedArray):
        if not isinstance(v, (list, tuple)):
            raise SchemaError(f"field {where!r} expects an array, got {type(v).__name__}")
        if len(v) != t.count:
            raise SchemaError(
                f"field {where!r} expects {t.count} elements, got {len(v)}"
            )
        _encode_array_elems(t.elem, v, out, where)
    elif isinstance(t, VarArray):
        if not isinstance(v, (list, tuple)):
            raise SchemaError(f"field {where!r} expects an array, got {type(v).__name__}")
        if len(v) > _U32_MAX:
            raise SchemaError(f"field {where!r} array too long ({len(v)} elements)")
        out += _U32.pack(len(v))
        _encode_array_elems(t.elem, v, out, where)
    elif isinstance(t, Struct):
        _encode_fields(t.fields, v, out)
    else:  # pragma: no cover - guarded by _validate_type
        raise SchemaError(f"unsupported type at {where!r}")


def _encode_array_elems(elem: TypeExpr, values: Any, out: bytearray, where: str) -> None:
    # numeric fast path: homogeneous primitive arrays via array.array
    if isinstance(elem, str) and elem in _ARRAY_CODE:
        try:
            arr = array.array(_ARRAY_CODE[elem], values)
        except (OverflowError, TypeError, ValueError) as exc:
            raise SchemaError(f"field {where!r} array element invalid: {exc}") from None
        if _BIG_ENDIAN:
            arr.byteswap()
        out += arr.tobytes()
        return
    for elem_value in values:
        _encode_type(elem, elem_value, out, where)


def _encode_primitive(t: str, v: Any, out: bytearray, where: str) -> None:
    if t in _INT_RANGE:
        if not isinstance(v, int) or isinstance(v, bool):
            raise SchemaError(f"field {where!r} expects int ({t}), got {type(v).__name__}")
        lo, hi = _INT_RANGE[t]
        if not lo <= v <= hi:
            raise SchemaError(f"field {where!r} value {v} out of range for {t}")
        out += _PRIM_STRUCT[t].pack(v)
    elif t in _FLOAT_TYPES:
        if isinstance(v, bool) or not isinstance(v, (int, float)):
            raise SchemaError(f"field {where!r} expects float ({t}), got {type(v).__name__}")
        out += _PRIM_STRUCT[t].pack(float(v))
    elif t == "bool":
        if not isinstance(v, bool):
            raise SchemaError(f"field {where!r} expects bool, got {type(v).__name__}")
        out += b"\x01" if v else b"\x00"
    elif t == "bytes":
        if not isinstance(v, (bytes, bytearray, memoryview)):
            raise SchemaError(f"field {where!r} expects bytes, got {type(v).__name__}")
        # Check the length before materialising, so an over-size blob is rejected
        # without first copying gigabytes.
        n = v.nbytes if isinstance(v, memoryview) else len(v)
        if n > _U32_MAX:
            raise SchemaError(f"field {where!r} bytes too long ({n} bytes > 4 GiB limit)")
        out += _U32.pack(n)
        out += v
    elif t == "utf8":
        if not isinstance(v, str):
            raise SchemaError(f"field {where!r} expects str, got {type(v).__name__}")
        b = v.encode("utf-8")
        if len(b) > _U32_MAX:
            raise SchemaError(f"field {where!r} string too long ({len(b)} bytes)")
        out += _U32.pack(len(b))
        out += b
    elif t == "uuid":
        if isinstance(v, _uuid.UUID):
            out += v.bytes
        elif isinstance(v, (bytes, bytearray, memoryview)) and len(v) == 16:
            out += bytes(v)
        else:
            raise SchemaError(f"field {where!r} expects uuid.UUID or 16 bytes")
    else:  # pragma: no cover
        raise SchemaError(f"unknown primitive {t!r} at {where!r}")


# --------------------------------------------------------------------------- #
# decoding
# --------------------------------------------------------------------------- #
def _decode_fields(fields: List[Field], mv: memoryview, pos: int) -> Tuple[Dict[str, Any], int]:
    out: Dict[str, Any] = {}
    for f in fields:
        if f.nullable:
            flag = _take(mv, pos, 1)[0]
            pos += 1
            if flag == 0:
                out[f.name] = None
                continue
            if flag != 1:
                raise InvalidEntryError(
                    f"field {f.name!r} has invalid null flag {flag}"
                )
        value, pos = _decode_type(f.type, mv, pos, f.name)
        out[f.name] = value
    return out, pos


def _decode_type(t: TypeExpr, mv: memoryview, pos: int, where: str) -> Tuple[Any, int]:
    if isinstance(t, str):
        return _decode_primitive(t, mv, pos, where)
    if isinstance(t, FixedArray):
        return _decode_array_elems(t.elem, t.count, mv, pos, where)
    if isinstance(t, VarArray):
        (count,) = _U32.unpack(_take(mv, pos, 4))
        pos += 4
        return _decode_array_elems(t.elem, count, mv, pos, where)
    if isinstance(t, Struct):
        return _decode_fields(t.fields, mv, pos)
    raise InvalidEntryError(f"unsupported type at {where!r}")  # pragma: no cover


def _decode_array_elems(
    elem: TypeExpr, count: int, mv: memoryview, pos: int, where: str
) -> Tuple[List[Any], int]:
    if isinstance(elem, str) and elem in _ARRAY_CODE:
        size = _PRIM_STRUCT[elem].size
        raw = _take(mv, pos, size * count)
        arr = array.array(_ARRAY_CODE[elem])
        arr.frombytes(raw)
        if _BIG_ENDIAN:
            arr.byteswap()
        return arr.tolist(), pos + size * count
    values = []
    for _ in range(count):
        value, pos = _decode_type(elem, mv, pos, where)
        values.append(value)
    return values, pos


def _decode_primitive(t: str, mv: memoryview, pos: int, where: str) -> Tuple[Any, int]:
    if t in _PRIM_STRUCT:
        st = _PRIM_STRUCT[t]
        (value,) = st.unpack(_take(mv, pos, st.size))
        return value, pos + st.size
    if t == "bool":
        b = _take(mv, pos, 1)[0]
        if b not in (0, 1):
            raise InvalidEntryError(f"field {where!r} invalid bool byte {b}")
        return bool(b), pos + 1
    if t == "bytes":
        (n,) = _U32.unpack(_take(mv, pos, 4))
        pos += 4
        return bytes(_take(mv, pos, n)), pos + n
    if t == "utf8":
        (n,) = _U32.unpack(_take(mv, pos, 4))
        pos += 4
        try:
            return bytes(_take(mv, pos, n)).decode("utf-8"), pos + n
        except UnicodeDecodeError as exc:
            raise InvalidEntryError(f"field {where!r} invalid UTF-8: {exc}") from None
    if t == "uuid":
        return _uuid.UUID(bytes=bytes(_take(mv, pos, 16))), pos + 16
    raise InvalidEntryError(f"unknown primitive {t!r} at {where!r}")  # pragma: no cover


def _take(mv: memoryview, pos: int, n: int) -> memoryview:
    end = pos + n
    if n < 0 or end > len(mv):
        raise InvalidEntryError("row payload is truncated for the declared schema")
    return mv[pos:end]


__all__ = ["Schema", "Field", "Struct", "FixedArray", "VarArray", "TypeExpr"]
