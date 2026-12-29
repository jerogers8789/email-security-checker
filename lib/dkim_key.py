#!/usr/bin/env python3
"""Validate a DKIM public key and report its type and size.

Usage: dkim_key.py <k> <p>
Prints one line:
  ok <bits>
  invalid
  short
"""
import base64
import sys


def der_length(data, index):
    if index >= len(data):
        raise ValueError("truncated")
    first = data[index]
    index += 1
    if first < 0x80:
        return first, index
    count = first & 0x7F
    if count == 0 or index + count > len(data):
        raise ValueError("bad length")
    value = int.from_bytes(data[index : index + count], "big")
    return value, index + count


def read_tlv(data, index, expected):
    if index >= len(data) or data[index] != expected:
        raise ValueError("unexpected tag")
    index += 1
    length, index = der_length(data, index)
    end = index + length
    if end > len(data):
        raise ValueError("truncated value")
    return data[index:end], end


def rsa_bits(der):
    spki, end = read_tlv(der, 0, 0x30)
    if end != len(der):
        raise ValueError("trailing data")
    alg, index = read_tlv(spki, 0, 0x30)
    # rsaEncryption OBJECT IDENTIFIER 1.2.840.113549.1.1.1
    if b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01" not in alg:
        raise ValueError("not an RSA algorithm identifier")
    bitstr, index = read_tlv(spki, index, 0x03)
    if index != len(spki) or not bitstr or bitstr[0] != 0:
        raise ValueError("bad bit string")
    rsa = bitstr[1:]
    body, end = read_tlv(rsa, 0, 0x30)
    if end != len(rsa):
        raise ValueError("trailing rsa data")
    modulus, index = read_tlv(body, 0, 0x02)
    _exponent, index = read_tlv(body, index, 0x02)
    if index != len(body) or not modulus:
        raise ValueError("bad rsa key")
    if modulus[0] == 0:
        modulus = modulus[1:]
    return len(modulus) * 8


def main():
    if len(sys.argv) != 3:
        print("invalid")
        return 0
    key_type = sys.argv[1].strip().lower() or "rsa"
    material = "".join(sys.argv[2].split())
    try:
        raw = base64.b64decode(material, validate=True)
    except Exception:
        print("invalid")
        return 0
    if key_type == "ed25519":
        print("ok 256" if len(raw) == 32 else "invalid")
        return 0
    if key_type != "rsa":
        print("invalid")
        return 0
    try:
        bits = rsa_bits(raw)
    except Exception:
        print("invalid")
        return 0
    if bits < 1024:
        print("short")
    else:
        print("ok %d" % bits)
    return 0


if __name__ == "__main__":
    sys.exit(main())
