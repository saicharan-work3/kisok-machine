#!/usr/bin/env python3
# Issue / clear / read ORBITA guest key cards directly through the DCRF32 encoder DLL.
# Drop-in replacement for the old pywinauto version - no ORBITA software needed.
#
#   python dolphy_encode.py encode --room 302 --nights 1 --name "X" --id BK-1 [--checkout <iso>]
#   python dolphy_encode.py checkout
#   python dolphy_encode.py read
#
# Requirements in this folder / on this PC:
#   * 32-bit Python (DCRF32.dll is 32-bit) - point the server's PYTHON env var at it
#   * DCRF32.dll from the ORBITA install (default path below, or set ORBITA_DLL_DIR)
#   * orbita_rooms.json - the captured room templates (from orbita_card.py capture)
# Prints exactly one JSON line: {"ok": true, ...} or {"ok": false, "error": ...}

import argparse, json, sys, os, ctypes, datetime
from ctypes import c_int, c_long, c_ubyte, c_char_p, create_string_buffer

DLL_DIR   = os.environ.get("ORBITA_DLL_DIR", r"C:\Program Files (x86)\ORBITA\LockingSystem5.6")
DLL_NAME  = "DCRF32.dll"
ROOMS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "orbita_rooms.json")
HOTEL_KEY = "5DFC9AE6BF8E"; SECTOR = 13; LOAD_KT = 0; AUTH_MODE = 4
INIT_PORTS = [100, 0, 1, 2, 3, 4, 5, 6, 7, 8]; INIT_BAUD = 115200

def fail(msg):
    print(json.dumps({"ok": False, "error": msg})); sys.exit(2)

def load_dll():
    if ctypes.sizeof(ctypes.c_void_p) != 4:
        fail("Run with 32-bit Python (DCRF32.dll is 32-bit). Set the server's PYTHON to the 32-bit python.exe.")
    if hasattr(os, "add_dll_directory"): os.add_dll_directory(DLL_DIR)
    os.environ["PATH"] = DLL_DIR + os.pathsep + os.environ.get("PATH", "")
    d = ctypes.WinDLL(os.path.join(DLL_DIR, DLL_NAME))
    d.dc_init.argtypes = [c_int, c_long]; d.dc_init.restype = c_int
    d.dc_exit.argtypes = [c_int]; d.dc_beep.argtypes = [c_int, c_int]
    d.dc_card_hex.argtypes = [c_int, c_ubyte, c_char_p]; d.dc_card_hex.restype = c_int
    d.dc_load_key.argtypes = [c_int, c_ubyte, c_ubyte, c_char_p]; d.dc_load_key.restype = c_int
    d.dc_authentication.argtypes = [c_int, c_ubyte, c_ubyte]; d.dc_authentication.restype = c_int
    d.dc_read_hex.argtypes = [c_int, c_ubyte, c_char_p]; d.dc_read_hex.restype = c_int
    d.dc_write_hex.argtypes = [c_int, c_ubyte, c_char_p]; d.dc_write_hex.restype = c_int
    return d

def init(d):
    for p in INIT_PORTS:
        if d.dc_init(p, INIT_BAUD) >= 0:
            return d.dc_init(p, INIT_BAUD)
    fail("Encoder not found. Plug it in and close the ORBITA LockingSystem app.")

def req(d, ic):
    b = create_string_buffer(32); d.dc_card_hex(ic, 1, b); return b.value.decode(errors="replace")

def auth(d, ic, sec):
    req(d, ic); d.dc_load_key(ic, LOAD_KT, sec, bytes.fromhex(HOTEL_KEY)); return d.dc_authentication(ic, AUTH_MODE, sec)

def rblk(d, ic, blk):
    b = create_string_buffer(64)
    return b.value.decode(errors="replace").upper() if d.dc_read_hex(ic, blk, b) == 0 else None

def bcd(n): return f"{(n//10)<<4 | (n%10):02X}"

def write_both(d, ic, a, b, c):
    if auth(d, ic, 13) != 0: fail("No card on the encoder, or it is not an initialized ORBITA card.")
    for off, x in ((0, a), (1, b), (2, c)):
        if d.dc_write_hex(ic, 52+off, x.encode()) != 0: fail(f"write block {52+off} failed")
    UN = HOTEL_KEY + "FF078069" + "FFFFFFFFFFFF"; LK = HOTEL_KEY + "8F078769" + "FFFFFFFFFFFF"
    if auth(d, ic, 12) == 0:
        if d.dc_write_hex(ic, 51, UN.encode()) == 0:
            auth(d, ic, 12)
            for off, x in ((0, a), (1, b), (2, c)): d.dc_write_hex(ic, 48+off, x.encode())
            auth(d, ic, 12); d.dc_write_hex(ic, 51, LK.encode())
    d.dc_beep(ic, 20)

def rooms():
    return json.load(open(ROOMS_FILE)) if os.path.exists(ROOMS_FILE) else {}

def expiry_dt(a):
    if a.checkout:
        iso = a.checkout.replace("Z", "")
        try: return datetime.datetime.fromisoformat(iso[:19])
        except Exception: pass
    return (datetime.datetime.now() + datetime.timedelta(days=max(1, int(a.nights)))).replace(hour=12, minute=0, second=0)

def do_encode(a):
    rm = rooms().get(str(a.room))
    if not rm or "guest" not in rm:
        fail(f"Room {a.room} has no captured template yet. Capture it once with orbita_card.py.")
    t = rm["guest"]; dt = expiry_dt(a)
    exp = f"{bcd(dt.minute)}{bcd(dt.hour)}{bcd(dt.day)}{bcd(dt.month)}{bcd(dt.year % 100)}"
    b = t["B"][:14] + exp + t["B"][24:]
    d = load_dll(); ic = init(d)
    try: write_both(d, ic, t["A"], b, t["C"])
    finally: d.dc_exit(ic)
    print(json.dumps({"ok": True, "message": f"Room {a.room}, valid to {dt.strftime('%d-%m-%Y %H:%M')}"}))

def do_checkout(a):
    d = load_dll(); ic = init(d)
    try: write_both(d, ic, "0"*32, "0"*32, "00000000000000000000000001010205")
    finally: d.dc_exit(ic)
    print(json.dumps({"ok": True, "message": "Card cleared"}))

def do_read(a):
    d = load_dll(); ic = init(d)
    try:
        if auth(d, ic, 13) != 0: fail("No card on the encoder.")
        A, B, C = rblk(d, ic, 52), rblk(d, ic, 53), rblk(d, ic, 54)
    finally: d.dc_exit(ic)
    typ = {"0D": "guest", "0A": "function"}.get(A[6:8], "blank" if A.startswith("00000000") else "unknown")
    exp = f"20{B[22:24]}-{B[20:22]}-{B[18:20]} {B[16:18]}:{B[14:16]}" if typ == "guest" else None
    room = None
    for rm, t in rooms().items():
        for k in ("guest", "function"):
            if t.get(k) and t[k]["C"][18:24] == C[18:24]: room = rm
    print(json.dumps({"ok": True, "type": typ, "room": room, "expiry": exp}))

if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("cmd", choices=["encode", "checkout", "read"])
    p.add_argument("--room"); p.add_argument("--nights", default="1")
    p.add_argument("--name", default=""); p.add_argument("--id", default=""); p.add_argument("--checkout", default="")
    a = p.parse_args()
    try:
        {"encode": do_encode, "checkout": do_checkout, "read": do_read}[a.cmd](a)
    except SystemExit:
        raise
    except Exception as e:
        print(json.dumps({"ok": False, "error": str(e)})); sys.exit(2)
