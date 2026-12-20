import base64
import ctypes
import ctypes.wintypes as wintypes
import json
import struct
import sys

MAX_MSG_BYTES = 1024 * 1024  # 1 MiB
CRYPTPROTECT_UI_FORBIDDEN = 0x1
APP_ENTROPY = b"SessionSeal-DPAPI-Entropy-v1"


class DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_byte)),
    ]


crypt32 = ctypes.windll.crypt32
kernel32 = ctypes.windll.kernel32


def _make_blob(data: bytes) -> tuple[DATA_BLOB, ctypes.Array]:
    buf = ctypes.create_string_buffer(data)
    blob = DATA_BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    return blob, buf


def dpapi_protect(data: bytes) -> bytes:
    blob_in, _in_buf = _make_blob(data)
    blob_ent, _ent_buf = _make_blob(APP_ENTROPY)
    blob_out = DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(blob_in),
        "SessionSeal",
        ctypes.byref(blob_ent),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    ):
        raise OSError("CryptProtectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def dpapi_unprotect(data: bytes) -> bytes:
    blob_in, _in_buf = _make_blob(data)
    blob_ent, _ent_buf = _make_blob(APP_ENTROPY)
    blob_out = DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(blob_in),
        None,
        ctypes.byref(blob_ent),
        None,
        None,
        CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(blob_out),
    ):
        raise OSError("CryptUnprotectData failed")
    try:
        return ctypes.string_at(blob_out.pbData, blob_out.cbData)
    finally:
        kernel32.LocalFree(blob_out.pbData)


def read_message():
    raw_len = sys.stdin.buffer.read(4)
    if not raw_len or len(raw_len) < 4:
        return None
    msg_len = struct.unpack("<I", raw_len)[0]
    if msg_len == 0 or msg_len > MAX_MSG_BYTES:
        raise ValueError(f"Invalid message length: {msg_len}")
    raw_msg = sys.stdin.buffer.read(msg_len)
    if len(raw_msg) != msg_len:
        raise EOFError("Truncated native message")
    return json.loads(raw_msg.decode("utf-8"))


def write_message(obj):
    encoded = json.dumps(obj).encode("utf-8")
    sys.stdout.buffer.write(struct.pack("<I", len(encoded)))
    sys.stdout.buffer.write(encoded)
    sys.stdout.buffer.flush()


def main():
    while True:
        try:
            req = read_message()
        except Exception as e:
            write_message({"ok": False, "errorCode": "SS-E009", "message": str(e)})
            break
        if req is None:
            break
        if not isinstance(req, dict):
            write_message({"ok": False, "errorCode": "SS-E009", "message": "Request must be a JSON object"})
            continue

        op = req.get("op")
        if op == "ping":
            write_message({"ok": True, "op": "ping", "hardwareBacked": False, "version": "0.2.0-py"})
        elif op == "wrap_dek":
            try:
                dek = base64.b64decode(req["dekB64"], validate=True)
                if len(dek) != 32:
                    raise ValueError("DEK must be 32 bytes")
                wrapped = dpapi_protect(dek)
                write_message({
                    "ok": True,
                    "op": "wrap_dek",
                    "wrappedDekB64": base64.b64encode(wrapped).decode("ascii"),
                    "hardwareBacked": False,
                })
            except Exception as e:
                write_message({"ok": False, "errorCode": "SS-E005", "message": str(e)})
        elif op == "unwrap_dek":
            try:
                wrapped = base64.b64decode(req["wrappedDekB64"], validate=True)
                dek = dpapi_unprotect(wrapped)
                write_message({
                    "ok": True,
                    "op": "unwrap_dek",
                    "dekB64": base64.b64encode(dek).decode("ascii"),
                    "hardwareBacked": False,
                })
            except Exception as e:
                write_message({"ok": False, "errorCode": "SS-E005", "message": str(e)})
        else:
            write_message({"ok": False, "errorCode": "SS-E009", "message": f"Unknown op: {op}"})


if __name__ == "__main__":
    main()
