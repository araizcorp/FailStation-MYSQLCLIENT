#!/usr/bin/env python3
# Cliente MySQL/MariaDB en Python puro (sin pip, sin cliente mysql en la maquina victima).
# Implementa el handshake y mysql_native_password (SHA1). Lee sentencias por stdin.
import socket, struct, sys, os, hashlib

class C:
    R = "\033[0m"; BOLD = "\033[1m"; DIM = "\033[2m"
    RED = "\033[91m"; GREEN = "\033[92m"; YELLOW = "\033[93m"; CYAN = "\033[96m"

PLAIN = not sys.stdout.isatty() or os.environ.get("NO_COLOR")
def col(s, c): return s if PLAIN else f"{c}{s}{C.R}"

BANNER = r"""
   ___                 _         ___
  / _ \ _ __ __ _  ___(_)_______ / __|___  _ _ __ _ _
 | |_| | '__/ _` |/ _ \ |_  / _ \ (__| _ \| '_ \ '_|
 |  _  | | | (_| |  __/ |/ /  __/\___| (_) | | | |
 |_| |_|_|  \__,_|\___|_/___\___|     \___/|_| |_|
  AraizCorp Security Research | Authorized testing only
  FailStation MYSQLCLIENT - pure-python MySQL client
  Did it work for you? Star the repo: https://github.com/araizcorp
"""

def show_banner():
    lines = BANNER.splitlines()
    for line in lines[1:6]:
        print(col(line, C.CYAN))
    print(col(lines[6], C.YELLOW))
    print(col(lines[7], C.BOLD))
    print(col(lines[8], C.GREEN))

HOST, PORT = "127.0.0.1", 3306
USER = "leaderboard"
PASS = "b8ca53524131f112c03bdefc31ddb94b17cc95831cec88df"

def recv_packet(s):
    hdr = s.recv(4)
    if len(hdr) < 4: raise Exception("connection closed")
    ln = hdr[0] | hdr[1] << 8 | hdr[2] << 16
    data = b""
    while len(data) < ln:
        chunk = s.recv(ln - len(data))
        if not chunk: break
        data += chunk
    return hdr[3], data

def send_packet(s, seq, payload):
    ln = len(payload)
    s.sendall(bytes([ln & 0xFF, (ln >> 8) & 0xFF, (ln >> 16) & 0xFF, seq]) + payload)

def native_password(pw, salt):
    if not pw: return b""
    h1 = hashlib.sha1(pw.encode()).digest()
    h2 = hashlib.sha1(h1).digest()
    h3 = hashlib.sha1(h2 + salt).digest()
    return bytes(a ^ b for a, b in zip(h1, h3))

def read_lenenc(data, off):
    b = data[off]
    if b < 0xFB: return b, off + 1
    if b == 0xFC: return struct.unpack("<H", data[off+1:off+3])[0], off + 3
    if b == 0xFD: return data[off+1] | data[off+2] << 8 | data[off+3] << 16, off + 4
    return struct.unpack("<Q", data[off+1:off+9])[0], off + 9

def main():
    show_banner()
    s = socket.create_connection((HOST, PORT), timeout=10)
    seq, pkt = recv_packet(s)
    parts = pkt.split(b"\0")
    print(col(f"[*] greeting plugin: {parts[1][:30].decode(errors='replace')}  salt: ", C.DIM)
          + col(pkt[8:20].hex(), C.CYAN))
    caps = struct.unpack("<H", pkt[1:3])[0] | struct.unpack("<H", pkt[13:15])[0] << 16
    salt = pkt[8:16]
    rest = pkt[29:]
    i = rest.index(b"\0")
    salt += rest[i+5:i+5+13]

    # handshake response 41
    resp = struct.pack("<IIB23s", caps & 0xFFFFFFFF, 1 << 24, 0, b"")
    resp += USER.encode() + b"\0"
    auth = native_password(PASS, salt)
    resp += bytes([len(auth)]) + auth + b"mysql_native_password\0"
    send_packet(s, 2, resp)

    seq, r = recv_packet(s)
    if r[0] == 0xFE:
        print(col("[*] auth switch: ", C.DIM) + col(r[1:].split(b"\0")[0].decode(errors='replace'), C.CYAN))
        p = r[1:].split(b"\0")
        salt2 = p[1] if len(p) > 1 and p[1] else salt
        send_packet(s, 3, native_password(PASS, salt2))
        seq, r = recv_packet(s)
    if r[0] != 0x00:
        raise Exception(col("auth failed: %s" % r[9:].split(b"\0")[0], C.RED))
    print(col(f"[+] authenticated as {USER}", C.GREEN))
    print(col("    type SQL statements, one per line (Ctrl-D to finish)", C.DIM))

    for line in sys.stdin:
        q = line.strip()
        if not q: continue
        print(col(f"\nmysql> {q}", C.YELLOW))
        send_packet(s, 0, b"\x03" + q.encode())
        seq, r = recv_packet(s)
        if r[0] == 0xFF:
            print(col("ERROR: " + r[9:].split(b"\0")[0].decode(errors="replace"), C.RED)); continue
        if r[0] != 0x01:
            print(col("OK", C.GREEN)); continue
        ncols = r[1]
        cols = []
        for _ in range(ncols):
            _, c = recv_packet(s)
            off = 0; vals = []
            for _f in range(6):
                ln, off = read_lenenc(c, off); vals.append(c[off:off+ln]); off += ln
            cols.append(vals[4].decode(errors="replace"))
        recv_packet(s)  # EOF
        print(col(" | ".join(cols), C.BOLD + C.CYAN))
        print(col("-" * (sum(len(x) for x in cols) + 3 * (len(cols) - 1)), C.DIM))
        while True:
            _, row = recv_packet(s)
            if row[0] == 0xFE and len(row) < 9: break
            off = 0; out = []
            for _ in range(ncols):
                ln, off = read_lenenc(row, off)
                out.append(row[off:off+ln].decode(errors="replace") if ln != 0xFFFFFFFF else "NULL"); off += (0 if ln == 0xFFFFFFFF else ln)
            print(col(" | ".join(out), C.GREEN))
        print(col("---", C.DIM))

if __name__ == "__main__":
    main()
