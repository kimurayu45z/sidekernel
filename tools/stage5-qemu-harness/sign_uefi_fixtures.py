#!/usr/bin/env python3
"""
Offline UEFI Secure Boot fixture generator for SideKernel Stage 5B.

Uses ONLY Python 3 stdlib + `/usr/bin/openssl` (zero network, zero external packages):
  1. Generates RSA-2048 X.509 certificates for PK, KEK, and db.
  2. Emits genuine UEFI 2.10 `EFI_VARIABLE_AUTHENTICATION_2` blobs (`DB.AUTH`,
     `KEK.AUTH`, self-signed `PK.AUTH`) accepted by EDK II `AuthVariableLib`.
  3. Authenticode-signs a PE32+ EFI application (`SIGNED.EFI`) matching EDK II
     `DxeImageVerificationLib` + `CryptAuthenticode.c` bit-for-bit.
"""

import hashlib
import os
import pathlib
import struct
import subprocess
import sys


# ---- Minimal DER encoder / parser ----

def der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b

def der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + der_len(len(body)) + body

def der_seq(body: bytes) -> bytes:
    return der_tlv(0x30, body)

def der_set(body: bytes) -> bytes:
    return der_tlv(0x31, body)

def der_int(n: int) -> bytes:
    if n == 0:
        return der_tlv(0x02, b"\x00")
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return der_tlv(0x02, b)

def der_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for v in parts[2:]:
        if v == 0:
            out.append(0)
        else:
            chunks = []
            while v > 0:
                chunks.append(v & 0x7F)
                v >>= 7
            chunks.reverse()
            for i, c in enumerate(chunks):
                out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return der_tlv(0x06, bytes(out))

def der_null() -> bytes:
    return b"\x05\x00"

def der_octet(data: bytes) -> bytes:
    return der_tlv(0x04, data)

def der_ctx(num: int, body: bytes, constructed: bool = True) -> bytes:
    tag = (0xA0 if constructed else 0x80) | num
    return der_tlv(tag, body)

def der_read_tlv(buf: bytes, off: int):
    tag = buf[off]
    l0 = buf[off + 1]
    if l0 < 0x80:
        length = l0
        hdr_len = 2
    else:
        nbytes = l0 & 0x7F
        length = int.from_bytes(buf[off + 2:off + 2 + nbytes], "big")
        hdr_len = 2 + nbytes
    start = off
    val_start = off + hdr_len
    end = val_start + length
    return tag, buf[start:end], buf[val_start:end], end

def extract_issuer_and_serial(cert_der: bytes):
    """Extracts raw DER (issuer, serialNumber) from an X.509 certificate."""
    _, _, cert_body, _ = der_read_tlv(cert_der, 0)
    _, _, tbs_body, _ = der_read_tlv(cert_body, 0)
    off = 0
    tag, raw, _, next_off = der_read_tlv(tbs_body, off)
    if tag == 0xA0:  # optional [0] version
        off = next_off
    _, serial_raw, _, off = der_read_tlv(tbs_body, off)  # serialNumber
    _, _, _, off = der_read_tlv(tbs_body, off)           # signature AlgId
    _, issuer_raw, _, off = der_read_tlv(tbs_body, off)  # issuer Name
    return issuer_raw, serial_raw


# ---- GUID helpers ----

def guid_bytes(d1: int, d2: int, d3: int, d4: bytes) -> bytes:
    return struct.pack("<IHH8s", d1, d2, d3, d4)

EFI_GLOBAL_VARIABLE_GUID = guid_bytes(
    0x8BE4DF61, 0x93CA, 0x11D2, bytes([0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C])
)
EFI_IMAGE_SECURITY_DATABASE_GUID = guid_bytes(
    0xD719B2CB, 0x3D3A, 0x4596, bytes([0xA3, 0xBC, 0xDA, 0xD0, 0x0E, 0x67, 0x65, 0x6F])
)
EFI_CERT_X509_GUID = guid_bytes(
    0xA5C059A1, 0x94E4, 0x4AA7, bytes([0x87, 0xB5, 0xAB, 0x15, 0x5C, 0x2B, 0xF0, 0x72])
)
EFI_CERT_TYPE_PKCS7_GUID = guid_bytes(
    0x4AAFD29D, 0x68DF, 0x49EE, bytes([0x8A, 0xA9, 0x34, 0x7D, 0x37, 0x56, 0x65, 0xA7])
)
SIDEKERNEL_OWNER_GUID = guid_bytes(
    0x534B5342, 0x5281, 0x4F4C, bytes([0x91, 0xC8, 0xD5, 0xD5, 0x4F, 0x8B, 0x3B, 0x50])
)

VAR_ATTR_AUTH_NV_BS_RT = 0x00000027  # NV | BS | RT | TIME_BASED_AUTHENTICATED_WRITE_ACCESS
WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_TYPE_EFI_GUID = 0x0EF1

OID_DATA = "1.2.840.113549.1.7.1"
OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
OID_SHA256 = "2.16.840.1.101.3.4.2.1"
OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
OID_SPC_INDIRECT_DATA = "1.3.6.1.4.1.311.2.1.4"
OID_SPC_PE_IMAGE_DATA = "1.3.6.1.4.1.311.2.1.15"


def gen_rsa_cert(out_dir: pathlib.Path, name: str, cn: str):
    key_pem = out_dir / f"{name}.key"
    cert_pem = out_dir / f"{name}.pem"
    cert_der = out_dir / f"{name}.der"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_pem), "-out", str(cert_pem),
            "-days", "3650", "-sha256", "-subj", f"/CN={cn}",
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    subprocess.run(
        ["openssl", "x509", "-in", str(cert_pem), "-outform", "DER", "-out", str(cert_der)],
        check=True,
    )
    return key_pem, cert_pem, cert_der.read_bytes()


def make_esl_x509(cert_der: bytes) -> bytes:
    sig_size = 16 + len(cert_der)
    list_size = 28 + sig_size
    hdr = EFI_CERT_X509_GUID + struct.pack("<III", list_size, 0, sig_size)
    return hdr + SIDEKERNEL_OWNER_GUID + cert_der


def rsa_sha256_sign(key_pem: pathlib.Path, data: bytes) -> bytes:
    p = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", str(key_pem)],
        input=data, check=True, capture_output=True,
    )
    return p.stdout


def build_auth_var_blob(
    var_name: str,
    vendor_guid: bytes,
    esl_data: bytes,
    signer_key: pathlib.Path,
    signer_cert_pem: pathlib.Path,
) -> bytes:
    # EFI_TIME (16 bytes): Year(u16), Month..Pad1(6*u8), Nanosecond(u32), TimeZone(i16), Daylight(u8), Pad2(u8)
    efi_time = struct.pack("<HBBBBBBIhBB", 2026, 12, 31, 0, 0, 0, 0, 0, 0, 0, 0)
    assert len(efi_time) == 16
    to_sign = (
        var_name.encode("utf-16le")
        + vendor_guid
        + struct.pack("<I", VAR_ATTR_AUTH_NV_BS_RT)
        + efi_time
        + esl_data
    )
    # Detached PKCS#7 SignedData (ContentInfo) via OpenSSL CMS with -noattr -md sha256
    p = subprocess.run(
        [
            "openssl", "cms", "-sign", "-binary", "-outform", "DER",
            "-noattr", "-md", "sha256",
            "-signer", str(signer_cert_pem), "-inkey", str(signer_key),
        ],
        input=to_sign, check=True, capture_output=True,
    )
    pkcs7_der = p.stdout
    dw_length = 4 + 2 + 2 + 16 + len(pkcs7_der)
    win_cert = struct.pack("<IHH", dw_length, 0x0200, WIN_CERT_TYPE_EFI_GUID) + EFI_CERT_TYPE_PKCS7_GUID + pkcs7_der
    return efi_time + win_cert + esl_data


def pe32plus_authenticode_sha256(pe_bytes: bytes) -> bytes:
    """Computes Microsoft PE/COFF Authenticode SHA-256 over a PE32+ (64-bit) image."""
    assert pe_bytes[0:2] == b"MZ"
    pe_off = struct.unpack_from("<I", pe_bytes, 0x3C)[0]
    assert pe_bytes[pe_off:pe_off + 4] == b"PE\x00\x00"
    num_sections = struct.unpack_from("<H", pe_bytes, pe_off + 6)[0]
    opt_hdr_size = struct.unpack_from("<H", pe_bytes, pe_off + 20)[0]
    opt_off = pe_off + 24
    magic = struct.unpack_from("<H", pe_bytes, opt_off)[0]
    assert magic == 0x20B, f"Expected PE32+ magic 0x20b, got {magic:#x}"

    checksum_off = opt_off + 64
    size_of_headers = struct.unpack_from("<I", pe_bytes, opt_off + 60)[0]
    # DataDirectory[4] (IMAGE_DIRECTORY_ENTRY_SECURITY) in PE32+ is at opt_off + 112 + 4*8 = opt_off + 144
    sec_dir_off = opt_off + 144
    sec_rva, sec_size = struct.unpack_from("<II", pe_bytes, sec_dir_off)
    assert sec_rva == 0 and sec_size == 0, "Expected unsigned PE input"

    h = hashlib.sha256()
    h.update(pe_bytes[0:checksum_off])
    h.update(pe_bytes[checksum_off + 4:sec_dir_off])
    h.update(pe_bytes[sec_dir_off + 8:size_of_headers])

    sec_table_off = opt_off + opt_hdr_size
    sections = []
    for i in range(num_sections):
        e = sec_table_off + i * 40
        raw_size, raw_ptr = struct.unpack_from("<II", pe_bytes, e + 16)
        if raw_size > 0:
            sections.append((raw_ptr, raw_size))
    sections.sort(key=lambda x: x[0])

    sum_of_hashed = size_of_headers
    for raw_ptr, raw_size in sections:
        h.update(pe_bytes[raw_ptr:raw_ptr + raw_size])
        sum_of_hashed += raw_size

    if len(pe_bytes) > sum_of_hashed:
        h.update(pe_bytes[sum_of_hashed:])
    return h.digest()


def build_authenticode_pkcs7(pe_digest: bytes, signer_key: pathlib.Path, signer_cert_der: bytes) -> bytes:
    """
    Builds a genuine RFC 2315 / Microsoft Authenticode PKCS#7 SignedData blob
    matching EDK II `CryptAuthenticode.c::AuthenticodeVerify()` bit-for-bit.
    """
    sha256_alg = der_seq(der_oid(OID_SHA256) + der_null())
    rsa_alg = der_seq(der_oid(OID_RSA_ENCRYPTION) + der_null())

    # SpcPeImageData ::= SEQUENCE { flags BIT STRING DEFAULT {includeResources}, file [0] OPTIONAL }
    spc_pe_image_data = der_seq(der_tlv(0x03, b"\x00"))
    spc_attribute = der_seq(der_oid(OID_SPC_PE_IMAGE_DATA) + spc_pe_image_data)
    digest_info = der_seq(sha256_alg + der_octet(pe_digest))

    # SpcIndirectDataContent body (hashed as Authenticode content per CryptAuthenticode.c:184!)
    spc_body = spc_attribute + digest_info
    spc_indirect = der_seq(spc_body)

    # AuthenticatedAttributes (DER SET sorted by tag/OID bytes: contentType < messageDigest)
    attr_ct = der_seq(der_oid(OID_CONTENT_TYPE) + der_set(der_oid(OID_SPC_INDIRECT_DATA)))
    attr_md = der_seq(der_oid(OID_MESSAGE_DIGEST) + der_set(der_octet(hashlib.sha256(spc_body).digest())))
    auth_attrs_inner = attr_ct + attr_md

    # Signature is over DER SET OF AuthenticatedAttributes (tag 0x31)
    sig_bytes = rsa_sha256_sign(signer_key, der_set(auth_attrs_inner))

    issuer_raw, serial_raw = extract_issuer_and_serial(signer_cert_der)
    issuer_and_serial = der_seq(issuer_raw + serial_raw)

    signer_info = der_seq(
        der_int(1)
        + issuer_and_serial
        + sha256_alg
        + der_ctx(0, auth_attrs_inner, constructed=True)
        + rsa_alg
        + der_octet(sig_bytes)
    )

    content_info_inner = der_seq(
        der_oid(OID_SPC_INDIRECT_DATA)
        + der_ctx(0, spc_indirect, constructed=True)
    )

    signed_data = der_seq(
        der_int(1)
        + der_set(sha256_alg)
        + content_info_inner
        + der_ctx(0, signer_cert_der, constructed=True)
        + der_set(signer_info)
    )

    return der_seq(der_oid(OID_SIGNED_DATA) + der_ctx(0, signed_data, constructed=True))


def sign_pe32plus(unsigned_path: pathlib.Path, signed_path: pathlib.Path, key_pem: pathlib.Path, cert_der: bytes):
    raw = bytearray(unsigned_path.read_bytes())
    # Pad image to 8-byte boundary before computing Authenticode digest & appending WIN_CERTIFICATE
    pad = (-len(raw)) & 7
    if pad:
        raw.extend(b"\x00" * pad)

    digest = pe32plus_authenticode_sha256(bytes(raw))
    pkcs7 = build_authenticode_pkcs7(digest, key_pem, cert_der)

    win_cert = bytearray(struct.pack("<IHH", 8 + len(pkcs7), 0x0200, WIN_CERT_TYPE_PKCS_SIGNED_DATA) + pkcs7)
    cpad = (-len(win_cert)) & 7
    if cpad:
        win_cert.extend(b"\x00" * cpad)
        struct.pack_into("<I", win_cert, 0, len(win_cert))

    cert_offset = len(raw)
    raw.extend(win_cert)

    # Patch IMAGE_DIRECTORY_ENTRY_SECURITY in PE32+ OptionalHeader
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    sec_dir_off = pe_off + 24 + 144
    struct.pack_into("<II", raw, sec_dir_off, cert_offset, len(win_cert))

    signed_path.write_bytes(bytes(raw))
    print(f"[sign_uefi_fixtures] Signed {signed_path.name}: digest={digest.hex()[:16]}..., cert_off={cert_offset:#x}, cert_len={len(win_cert)}")


def main():
    if len(sys.argv) != 4:
        print(f"Usage: {sys.argv[0]} <work_dir> <unsigned_efi> <signed_efi>", file=sys.stderr)
        sys.exit(2)
    work_dir = pathlib.Path(sys.argv[1])
    unsigned_efi = pathlib.Path(sys.argv[2])
    signed_efi = pathlib.Path(sys.argv[3])
    work_dir.mkdir(parents=True, exist_ok=True)

    pk_key, pk_pem, pk_der = gen_rsa_cert(work_dir, "pk", "SideKernel Stage5B Test PK")
    kek_key, kek_pem, kek_der = gen_rsa_cert(work_dir, "kek", "SideKernel Stage5B Test KEK")
    db_key, db_pem, db_der = gen_rsa_cert(work_dir, "db", "SideKernel Stage5B Test DB")

    db_auth = build_auth_var_blob("db", EFI_IMAGE_SECURITY_DATABASE_GUID, make_esl_x509(db_der), kek_key, kek_pem)
    kek_auth = build_auth_var_blob("KEK", EFI_GLOBAL_VARIABLE_GUID, make_esl_x509(kek_der), pk_key, pk_pem)
    pk_auth = build_auth_var_blob("PK", EFI_GLOBAL_VARIABLE_GUID, make_esl_x509(pk_der), pk_key, pk_pem)

    (work_dir / "DB.AUTH").write_bytes(db_auth)
    (work_dir / "KEK.AUTH").write_bytes(kek_auth)
    (work_dir / "PK.AUTH").write_bytes(pk_auth)
    print(f"[sign_uefi_fixtures] Generated Auth2 blobs: DB={len(db_auth)}B, KEK={len(kek_auth)}B, PK={len(pk_auth)}B")

    sign_pe32plus(unsigned_efi, signed_efi, db_key, db_der)


if __name__ == "__main__":
    main()
