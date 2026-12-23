#!/usr/bin/env python3
# ORBITA LockingSystem - card tool (reader / encoder) for your own front-desk system.
# Talks to the Dolphy/ORBITA USB encoder through the vendor DLL (DCRF32.dll).
#
# *** Run with 32-BIT Python *** (DCRF32.dll is 32-bit).
#   check:  py -3.14-32 -c "import struct;print(struct.calcsize('P')*8)"   -> must say 32
#
# ---- One-time setup per room ----------------------------------------------
# In ORBITA, create that room's GUEST card and FUNCTION card, then capture each:
#   py -3.14-32 orbita_card.py capture 302 guest      (put the guest card on the encoder)
#   py -3.14-32 orbita_card.py capture 302 function   (put the function card on the encoder)
# This stores the room's templates in orbita_rooms.json. Do it for all 30 rooms.
#
# ---- Everyday use (no ORBITA app) -----------------------------------------
#   py -3.14-32 orbita_card.py commission 302             -> write the function card (to program/reset a lock)
#   py -3.14-32 orbita_card.py issue 302 28-12-2026 12:00 -> write a guest card expiring 28 Dec 2026 12:00
#
# ---- Utilities ------------------------------------------------------------
#   py -3.14-32 orbita_card.py read | dump | diag
#   py -3.14-32 orbita_card.py writeraw <BlockA> <BlockB> <BlockC>

import sys, os, json, ctypes
from ctypes import c_int, c_long, c_ubyte, c_char_p, create_string_buffer

# ------------------------------------------------------------------ CONFIG
DLL_DIR   = r"C:\Program Files (x86)\ORBITA\LockingSystem5.6"
DLL_NAME  = "DCRF32.dll"
ROOMS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "orbita_rooms.json")

HOTEL_KEY    = b"5DFC9AE6BF8E"   # Key A (from your card)
SECTOR       = 13               # live data sector
LOAD_KEYTYPE = 0
AUTH_MODE    = 4                # found via diag

# sector 13 -> blocks 52,53,54 ; sector 12 (locked mirror) -> blocks 48,49,50
# MIFARE sector 12 trailer: FF0780 = writable, 8F0787 = read-only (as ORBITA leaves it)
INIT_PORTS = [100, 0, 1, 2, 3, 4, 5, 6, 7, 8]
INIT_BAUD  = 115200
# -------------------------------------------------------------------------

def load_dll():
    if hasattr(os, "add_dll_directory"):
        os.add_dll_directory(DLL_DIR)
    os.environ["PATH"] = DLL_DIR + os.pathsep + os.environ.get("PATH", "")
    dll = ctypes.WinDLL(os.path.join(DLL_DIR, DLL_NAME))
    dll.dc_init.argtypes = [c_int, c_long];            dll.dc_init.restype = c_int
    dll.dc_exit.argtypes = [c_int];                    dll.dc_exit.restype = c_int
    dll.dc_beep.argtypes = [c_int, c_int];             dll.dc_beep.restype = c_int
    dll.dc_card_hex.argtypes = [c_int, c_ubyte, c_char_p]; dll.dc_card_hex.restype = c_int
    dll.dc_load_key.argtypes = [c_int, c_ubyte, c_ubyte, c_char_p]; dll.dc_load_key.restype = c_int
    dll.dc_authentication.argtypes = [c_int, c_ubyte, c_ubyte];     dll.dc_authentication.restype = c_int
    dll.dc_read_hex.argtypes  = [c_int, c_ubyte, c_char_p]; dll.dc_read_hex.restype  = c_int
    dll.dc_write_hex.argtypes = [c_int, c_ubyte, c_char_p]; dll.dc_write_hex.restype = c_int
    return dll

def init(dll):
    for port in INIT_PORTS:
        h = dll.dc_init(port, INIT_BAUD)
        if h >= 0:
            print(f"  dc_init(port={port}) -> handle {h}")
            return h
    raise SystemExit("ERROR: dc_init failed. Encoder plugged in and LockingSystem app CLOSED?")

def request_card(dll, icdev):
    buf = create_string_buffer(32)
    dll.dc_card_hex(icdev, 1, buf)                     # request ALL
    return buf.value.decode(errors="replace")

def auth_sector(dll, icdev, sec):
    key6 = bytes.fromhex(HOTEL_KEY.decode())
    request_card(dll, icdev)
    dll.dc_load_key(icdev, LOAD_KEYTYPE, sec, key6)
    return dll.dc_authentication(icdev, AUTH_MODE, sec)

def read_block(dll, icdev, blk):
    buf = create_string_buffer(64)
    if dll.dc_read_hex(icdev, blk, buf) != 0:
        return None
    return buf.value.decode(errors="replace").upper()

def bcd(n):
    return f"{(n//10)<<4 | (n%10):02X}"

def rooms_load():
    if os.path.exists(ROOMS_FILE):
        with open(ROOMS_FILE) as f:
            return json.load(f)
    return {}

def rooms_save(d):
    with open(ROOMS_FILE, "w") as f:
        json.dump(d, f, indent=2)

def write_both_sectors(dll, icdev, a, b, c):
    for x, nm in ((a,"A"),(b,"B"),(c,"C")):
        if len(x) != 32 or any(ch not in "0123456789ABCDEF" for ch in x.upper()):
            raise SystemExit(f"Block {nm} must be 32 hex chars, got: {x}")
    blocks = ((0,"A",a.upper()), (1,"B",b.upper()), (2,"C",c.upper()))
    if auth_sector(dll, icdev, 13) == 0:
        for off, nm, data in blocks:
            r = dll.dc_write_hex(icdev, 52+off, data.encode())
            print(f"  S13 write {nm} (blk {52+off}): {'OK' if r==0 else 'FAILED '+str(r)}")
    else:
        raise SystemExit("ERROR: cannot authenticate sector 13 - is a card on the encoder?")
    UNLOCK = HOTEL_KEY.decode() + "FF078069" + "FFFFFFFFFFFF"
    LOCK   = HOTEL_KEY.decode() + "8F078769" + "FFFFFFFFFFFF"
    if auth_sector(dll, icdev, 12) == 0:
        r = dll.dc_write_hex(icdev, 51, UNLOCK.encode())
        print(f"  S12 unlock trailer (blk 51): {'OK' if r==0 else 'FAILED '+str(r)}")
        if r == 0:
            auth_sector(dll, icdev, 12)
            for off, nm, data in blocks:
                r = dll.dc_write_hex(icdev, 48+off, data.encode())
                print(f"  S12 write {nm} (blk {48+off}): {'OK' if r==0 else 'FAILED '+str(r)}")
            auth_sector(dll, icdev, 12)
            rl = dll.dc_write_hex(icdev, 51, LOCK.encode())
            print(f"  S12 re-lock trailer (blk 51): {'OK' if rl==0 else 'FAILED '+str(rl)}")
    dll.dc_beep(icdev, 20)

# --------------------------------------------------------------- commands
def cmd_read(dll, icdev):
    print(f"  card serial: {request_card(dll, icdev)}")
    if auth_sector(dll, icdev, 13) != 0:
        raise SystemExit("ERROR: cannot authenticate sector 13.")
    for nm, blk in (("A",52),("B",53),("C",54)):
        print(f"  Block {nm} (blk {blk}): {read_block(dll, icdev, blk)}")

def cmd_dump(dll, icdev):
    key6 = bytes.fromhex(HOTEL_KEY.decode())
    for sec in range(16):
        request_card(dll, icdev)
        dll.dc_load_key(icdev, LOAD_KEYTYPE, sec, key6)
        if dll.dc_authentication(icdev, AUTH_MODE, sec) != 0:
            print(f"  S{sec:02d}: auth failed"); continue
        for i in range(4):
            blk = sec*4+i
            tag = "  <- trailer" if i == 3 else ""
            print(f"  S{sec:02d} b{i} blk{blk:02d}: {read_block(dll, icdev, blk)}{tag}")

def cmd_capture(dll, icdev, room, kind):
    if kind not in ("guest", "function"):
        raise SystemExit("kind must be 'guest' or 'function'")
    if auth_sector(dll, icdev, 13) != 0:
        raise SystemExit("ERROR: cannot authenticate sector 13 - card on encoder?")
    a, b, c = (read_block(dll, icdev, 52), read_block(dll, icdev, 53), read_block(dll, icdev, 54))
    if not a or a.startswith("00000000"):
        raise SystemExit("ERROR: this card looks blank. Encode it in ORBITA first.")
    d = rooms_load()
    d.setdefault(room, {})[kind] = {"A": a, "B": b, "C": c}
    rooms_save(d)
    print(f"  captured {kind} template for room {room}:")
    print(f"    A {a}\n    B {b}\n    C {c}")
    print(f"  saved to {ROOMS_FILE}")

def cmd_commission(dll, icdev, room):
    d = rooms_load()
    t = d.get(room, {}).get("function")
    if not t:
        raise SystemExit(f"No function template for room {room}. Run: capture {room} function")
    print(f"  writing FUNCTION card for room {room} (tap the lock after, then reset+tap to program)")
    input("  Put the card on the encoder and press Enter... ")
    write_both_sectors(dll, icdev, t["A"], t["B"], t["C"])
    print("  Done. Tap this card on the room's lock.")

def cmd_issue(dll, icdev, room, date_str, time_str):
    d = rooms_load()
    t = d.get(room, {}).get("guest")
    if not t:
        raise SystemExit(f"No guest template for room {room}. Run: capture {room} guest")
    dd, mm, yyyy = (int(x) for x in date_str.split("-"))
    hh, mi = (int(x) for x in time_str.split(":"))
    if not (1 <= dd <= 31 and 1 <= mm <= 12 and 0 <= hh <= 23 and 0 <= mi <= 59):
        raise SystemExit(f"Bad date/time. Use DAY-MONTH-YEAR, e.g. 28-12-2026 12:00")
    months = ["Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"]
    new_exp = f"{bcd(mi)}{bcd(hh)}{bcd(dd)}{bcd(mm)}{bcd(yyyy%100)}"
    b = t["B"][:14] + new_exp + t["B"][24:]
    print(f"  GUEST card room {room}, expiry {dd} {months[mm-1]} {yyyy} {hh:02d}:{mi:02d}")
    input("  Put the card on the encoder and press Enter... ")
    write_both_sectors(dll, icdev, t["A"], b, t["C"])
    print("  Done.")

def cmd_writeraw(dll, icdev, a, b, c):
    print(f"  will write:\n    A {a}\n    B {b}\n    C {c}")
    input("  Press Enter to write... ")
    write_both_sectors(dll, icdev, a, b, c)
    print("  Done.")

def cmd_diag(dll, icdev):
    key6 = bytes.fromhex(HOTEL_KEY.decode())
    for load_kt in (0, 1):
        for amode in (0, 1, 4, 5, 0x60, 0x61):
            for sec in range(16):
                request_card(dll, icdev)
                dll.dc_load_key(icdev, load_kt, sec, key6)
                if dll.dc_authentication(icdev, amode, sec) == 0:
                    print(f"  AUTH OK  load_keytype={load_kt} auth_mode={amode} sector={sec}")

def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd not in ("read","dump","diag","capture","commission","issue","writeraw"):
        print(__doc__); return
    print(f"Python {8*ctypes.sizeof(ctypes.c_void_p)}-bit")
    if ctypes.sizeof(ctypes.c_void_p) != 4:
        raise SystemExit("ERROR: this is 64-bit Python. Use 32-bit Python for DCRF32.dll.")
    dll = load_dll()
    icdev = init(dll)
    try:
        if   cmd == "read":       cmd_read(dll, icdev)
        elif cmd == "dump":       cmd_dump(dll, icdev)
        elif cmd == "diag":       cmd_diag(dll, icdev)
        elif cmd == "capture":    cmd_capture(dll, icdev, sys.argv[2], sys.argv[3])
        elif cmd == "commission": cmd_commission(dll, icdev, sys.argv[2])
        elif cmd == "issue":      cmd_issue(dll, icdev, sys.argv[2], sys.argv[3], sys.argv[4])
        elif cmd == "writeraw":   cmd_writeraw(dll, icdev, sys.argv[2], sys.argv[3], sys.argv[4])
    finally:
        dll.dc_exit(icdev)

if __name__ == "__main__":
    main()
