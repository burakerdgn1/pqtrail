"""Strict JSON reading: every malformed or hostile input becomes one InputError."""
import hashlib
import json
import math

MAX_BYTES = 256 * 1024 * 1024
MAX_INT_DIGITS = 18
MAX_DEPTH = 200


class InputError(Exception):
    """A clear message about an input file; the command line prints it and exits with 2."""


def _object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate key %s" % shown(key))
        out[key] = value
    return out


def _int(text):
    if len(text.lstrip("-")) > MAX_INT_DIGITS:
        raise ValueError("number with %d digits" % len(text.lstrip("-")))
    return int(text)


def _float(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number out of range")
    return value


def _constant(text):
    raise ValueError("%s is not JSON" % text)


def _too_deep(doc):
    """Python versions differ in how deep json reads, so the limit is checked here."""
    level = [doc]
    for _ in range(MAX_DEPTH):
        level = [child for value in level if isinstance(value, (dict, list))
                 for child in (value.values() if isinstance(value, dict) else value)]
        if not level:
            return False
    return True


def load(path):
    """(document, SHA-256 of the file). The top level must be an object."""
    try:
        with open(path, "rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as err:
        raise InputError("%s: %s" % (path, err.strerror or err)) from None
    if len(data) > MAX_BYTES:
        raise InputError("%s: larger than %d bytes" % (path, MAX_BYTES))
    try:
        doc = json.loads(data.decode("utf-8-sig"), object_pairs_hook=_object, parse_int=_int,
                         parse_float=_float, parse_constant=_constant)
    except RecursionError:
        raise InputError("%s: nested too deeply" % path) from None
    except ValueError as err:  # also JSONDecodeError and UnicodeDecodeError
        raise InputError("%s: not valid JSON: %s" % (path, err)) from None
    if _too_deep(doc):
        raise InputError("%s: nested too deeply" % path)
    if not isinstance(doc, dict):
        raise InputError("%s: the top level is not an object" % path)
    return doc, hashlib.sha256(data).hexdigest()


def shown(value, limit=80):
    """A value from an input file, safe to print in one line."""
    text = ascii(value)
    return text if len(text) <= limit else text[:limit] + "..."


TYPE_NAMES = {str: "a string", int: "an integer", dict: "an object", list: "a list",
              bool: "true or false"}


def member(obj, key, kind, where):
    """obj[key] if it has the type `kind`, None if it is absent or null."""
    value = obj.get(key)
    if value is None:
        return None
    if not isinstance(value, kind) or (kind is int and isinstance(value, bool)):
        raise InputError("%s.%s: expected %s, got %s" % (where, key, TYPE_NAMES[kind],
                                                         shown(value)))
    return value


def required(obj, key, kind, where):
    value = member(obj, key, kind, where)
    if value is None:
        raise InputError("%s.%s: missing" % (where, key))
    return value


def objects(obj, key, where):
    """The list obj[key] as (object, its position), or nothing if it is absent."""
    for i, value in enumerate(member(obj, key, list, where) or []):
        at = "%s.%s[%d]" % (where, key, i)
        if not isinstance(value, dict):
            raise InputError("%s: expected an object, got %s" % (at, shown(value)))
        yield value, at


def strings(obj, key, where):
    values = member(obj, key, list, where) or []
    for i, value in enumerate(values):
        if not isinstance(value, str):
            raise InputError("%s.%s[%d]: expected a string, got %s" % (where, key, i,
                                                                      shown(value)))
    return values
