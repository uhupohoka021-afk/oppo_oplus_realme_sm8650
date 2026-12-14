#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""打印 APK 签名证书的字节数与证书 DER 的 SHA-256。

FinaSU 内置内核用 KSU_EXPECTED_SIZE / KSU_EXPECTED_HASH 校验管理器 APK，
这两个值就是本脚本输出：证书长度（0x 十六进制）与证书 DER 的 SHA-256。

    python3 scripts/finasu-signature.py FinaSU_v2.0.4_33428-release.apk
    0x2cc 2d89b50aaf1db013c2b6738f973f48b62ea21a3a8d7216bfec3521065d448458

优先读 APK Signing Block 的 v2/v3 签名段（现代 APK 通常只有 v2/v3），
找不到时回退到 v1 的 META-INF/*.RSA|DSA|EC（需要 openssl）。
"""

import hashlib
import struct
import subprocess
import sys
import tempfile
import zipfile

V2_BLOCK_ID = 0x7109871A
V3_BLOCK_ID = 0xF05368C0


def _u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def _length_prefixed(buf, off):
    n = _u32(buf, off)
    return buf[off + 4:off + 4 + n], off + 4 + n


def _find_eocd(data):
    start = max(0, len(data) - 22 - 0xFFFF)
    for i in range(len(data) - 22, start - 1, -1):
        if data[i:i + 4] == b"PK\x05\x06":
            return i
    return -1


def signing_block(data):
    """返回 {block_id: value}；不是签名过的 APK 时返回空字典。"""
    eocd = _find_eocd(data)
    if eocd < 0:
        return {}
    cd_off = struct.unpack_from("<I", data, eocd + 16)[0]
    if cd_off < 32 or cd_off > len(data):
        return {}
    size2, magic = struct.unpack_from("<Q16s", data, cd_off - 24)
    if magic != b"APK Sig Block 42":
        return {}
    block_start = cd_off - (size2 + 8)
    if block_start < 0:
        return {}
    (size1,) = struct.unpack_from("<Q", data, block_start)
    if size1 != size2:
        return {}
    pairs, pos, end = {}, block_start + 8, block_start + 8 + size1
    while pos + 12 <= end:
        (pair_len,) = struct.unpack_from("<Q", data, pos)
        pairs[_u32(data, pos + 8)] = data[pos + 12:pos + 8 + pair_len]
        pos += 8 + pair_len
    return pairs


def certs_from_block(value):
    """v2/v3 签名段里的证书 DER 列表。"""
    signers, _ = _length_prefixed(value, 0)
    signer, _ = _length_prefixed(signers, 0)
    signed_data, _ = _length_prefixed(signer, 0)
    _, off = _length_prefixed(signed_data, 0)        # digests
    certs, off = _length_prefixed(signed_data, off)  # certificates
    out, pos = [], 0
    while pos < len(certs):
        cert, pos = _length_prefixed(certs, pos)
        out.append(cert)
    return out


def certs_from_v1(path):
    """回退：用 openssl 从 META-INF 的 PKCS#7 里取证书。"""
    with zipfile.ZipFile(path) as zf:
        names = sorted(
            n for n in zf.namelist()
            if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))
        )
        if not names:
            return []
        raw = zf.read(names[0])
    with tempfile.NamedTemporaryFile(suffix=".p7") as tmp:
        tmp.write(raw)
        tmp.flush()
        try:
            out = subprocess.run(
                ["openssl", "pkcs7", "-inform", "DER", "-in", tmp.name,
                 "-print_certs", "-outform", "PEM"],
                capture_output=True, check=True,
            ).stdout
        except Exception:
            return []
    certs, pos = [], 0
    begin, end = b"-----BEGIN CERTIFICATE-----", b"-----END CERTIFICATE-----"
    while True:
        b = out.find(begin, pos)
        if b < 0:
            break
        e = out.find(end, b)
        if e < 0:
            break
        pem = out[b:e + len(end)] + b"\n"
        pos = e + len(end)
        try:
            import ssl
            certs.append(ssl.PEM_cert_to_DER_cert(pem.decode("ascii")))
        except Exception:
            continue
    return certs


def main():
    if len(sys.argv) != 2:
        print("usage: finasu-signature.py <manager.apk>", file=sys.stderr)
        return 2
    path = sys.argv[1]
    with open(path, "rb") as fh:
        data = fh.read()

    certs, pairs = [], signing_block(data)
    for block_id in (V2_BLOCK_ID, V3_BLOCK_ID):
        if block_id in pairs:
            try:
                certs = certs_from_block(pairs[block_id])
            except Exception:
                certs = []
            if certs:
                break
    if not certs:
        certs = certs_from_v1(path)
    if not certs:
        print("error: 未找到 APK 签名证书", file=sys.stderr)
        return 1

    cert = certs[0]
    print("0x%x %s" % (len(cert), hashlib.sha256(cert).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
