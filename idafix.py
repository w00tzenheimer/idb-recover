#!/usr/bin/env python3
"""idafix - repair an IDA .i64/.idb that opens as "Database is empty" (error 4).

The failure mode this fixes: the `Root Node` netnode (0xFF00000000000002) has been
deleted from the id0 B-tree.  IDA resolves it at startup to learn the processor,
the input file and the image base; with it gone there is nothing to open, so IDA
reports "Database is empty" and returns 4 -- even though every other record in the
database is intact and the B-tree itself traverses perfectly.

IDA's own repair (page0[18] = 1, "Database is not closed. Do you want IDA to
repair it?") rebuilds the index but cannot resurrect a record that is not there.

Usage
    idafix.py diagnose <db>
    idafix.py repair   <db> [-o OUT] [--binary INPUT_EXE | --donor DONOR_DB]
    idafix.py inventory <db>

<db> may be a packed .i64/.idb, a bare .id0, or a directory of unpacked sections.
"""
from __future__ import annotations

import argparse
import os
import pickle
import shutil
import struct
import subprocess
import sys
import tempfile
import zlib

PAGE = 8192
ROOT_NODE_ID = 0xFF00000000000002
ROOT_NODE_NAME = b"Root Node"
SECTIONS = [("id0", 0x21), ("id1", 0x29), ("nam", 0x31), ("til", 0x41), ("id2", 0x49)]
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"


# --------------------------------------------------------------------------- #
# id0 B-tree
# --------------------------------------------------------------------------- #
class BTree:
    """Read/write access to an IDA "B-tree v2" id0 section."""

    def __init__(self, blob: bytes):
        self.d = bytearray(blob)
        (self.next_free, self.page_size, self.root,
         self.records, self.pages) = struct.unpack_from("<IHIII", self.d, 0)
        sig = bytes(self.d[19:28])
        if sig != b"B-tree v2":
            raise ValueError("not a B-tree v2 id0 (signature %r)" % sig)
        if self.page_size != PAGE:
            raise ValueError("unexpected page size %d" % self.page_size)
        self.npages = len(self.d) // PAGE

    # -- page access -------------------------------------------------------- #
    def page(self, n: int) -> memoryview:
        return memoryview(self.d)[n * PAGE:(n + 1) * PAGE]

    @staticmethod
    def _parse(p) -> tuple[int, bool, list]:
        ppointer, count = struct.unpack_from("<IH", p, 0)
        leaf = ppointer == 0
        ents, last = [], b""
        for i in range(count):
            off = 6 + i * 6
            if leaf:
                indent, _unk, rec = struct.unpack_from("<HHH", p, off)
                child = None
            else:
                child, rec = struct.unpack_from("<IH", p, off)
                indent = 0
            klen = struct.unpack_from("<H", p, rec)[0]
            ksuf = bytes(p[rec + 2:rec + 2 + klen])
            vlen = struct.unpack_from("<H", p, rec + 2 + klen)[0]
            val = bytes(p[rec + 4 + klen:rec + 4 + klen + vlen])
            key = (last[:indent] + ksuf) if leaf else ksuf
            last = key
            ents.append((child, key, val))
        return ppointer, leaf, ents

    def walk(self):
        """Yield every (key, value) in key order; raises on a structural fault."""
        seen: set[int] = set()

        def rec(n):
            if n in seen:
                raise ValueError("cycle at page %d" % n)
            if not (0 < n < self.npages):
                raise ValueError("child page %d out of range" % n)
            seen.add(n)
            pp, leaf, ents = self._parse(self.page(n))
            if leaf:
                yield from ((k, v) for _c, k, v in ents)
            else:
                yield from rec(pp)
                for c, k, v in ents:
                    yield (k, v)
                    yield from rec(c)

        yield from rec(self.root)
        self.reachable = seen

    def items(self) -> dict[bytes, bytes]:
        return dict(self.walk())

    # -- leaf encoding ------------------------------------------------------ #
    @staticmethod
    def _read_leaf(p) -> list[tuple[bytes, bytes]]:
        pp, count = struct.unpack_from("<IH", p, 0)
        assert pp == 0, "not a leaf page"
        out, last = [], b""
        for i in range(count):
            indent, _unk, rec = struct.unpack_from("<HHH", p, 6 + i * 6)
            klen = struct.unpack_from("<H", p, rec)[0]
            key = last[:indent] + bytes(p[rec + 2:rec + 2 + klen])
            vlen = struct.unpack_from("<H", p, rec + 2 + klen)[0]
            out.append((key, bytes(p[rec + 4 + klen:rec + 4 + klen + vlen])))
            last = key
        return out

    @staticmethod
    def _write_leaf(recs: list[tuple[bytes, bytes]]) -> bytes:
        """Encode a leaf page.

        Two things here are load-bearing and easy to get wrong:

        * `indent` is the byte-exact common prefix with the *previous* key.
        * `entry[count]` -- one slot past the last entry -- is a sentinel whose
          rec_ofs is the low-water mark of the record area.  It reads like
          padding.  Zero it and IDA rejects the file with
          "bTree error: index file is bad".

        Records themselves may sit in any physical order, so compacting them is
        safe as long as the sentinel is updated.
        """
        p = bytearray(PAGE)
        struct.pack_into("<IH", p, 0, 0, len(recs))

        indents, last = [], b""
        for i, (k, _v) in enumerate(recs):
            cp = 0
            if i:
                while cp < len(last) and cp < len(k) and last[cp] == k[cp]:
                    cp += 1
            indents.append(cp)
            last = k

        # `unk` counts down over runs of equal indent
        unks, i, n = [0] * len(recs), 0, len(recs)
        while i < n:
            j = i
            while j + 1 < n and indents[j + 1] == indents[i]:
                j += 1
            for k_ in range(i, j + 1):
                unks[k_] = j - k_
            i = j + 1

        end = PAGE
        floor = 6 + (len(recs) + 1) * 6          # +1 for the sentinel
        for i, (k, v) in enumerate(recs):
            suf = k[indents[i]:]
            blob = struct.pack("<H", len(suf)) + suf + struct.pack("<H", len(v)) + v
            end -= len(blob)
            if end < floor:
                raise OverflowError("leaf page full")
            p[end:end + len(blob)] = blob
            struct.pack_into("<HHH", p, 6 + i * 6, indents[i], unks[i], end)
        struct.pack_into("<HHH", p, 6 + len(recs) * 6, 0, 0, end)
        return bytes(p)

    def _leaf_for(self, key: bytes) -> int:
        n = self.root
        while True:
            pp, leaf, ents = self._parse(self.page(n))
            if leaf:
                return n
            child = pp
            for c, k, _v in ents:
                if key > k:
                    child = c
                else:
                    break
            n = child

    def insert(self, records: list[tuple[bytes, bytes]]) -> dict[int, int]:
        """Insert records into their leaf pages. No splitting: pages must have room."""
        groups: dict[int, list] = {}
        for k, v in records:
            groups.setdefault(self._leaf_for(k), []).append((k, v))
        touched = {}
        for pg, items in groups.items():
            recs = self._read_leaf(self.page(pg))
            have = {k for k, _ in recs}
            add = [(k, v) for k, v in items if k not in have]
            if not add:
                continue
            recs = sorted(recs + add)
            self.d[pg * PAGE:(pg + 1) * PAGE] = self._write_leaf(recs)
            touched[pg] = len(add)
        added = sum(touched.values())
        self.records += added
        struct.pack_into("<I", self.d, 10, self.records)
        return touched

    def check(self) -> dict:
        """Structural self-check; returns a report dict."""
        rep = {"ok": True, "error": None}
        try:
            keys = [k for k, _ in self.walk()]
        except Exception as exc:                    # noqa: BLE001
            return {"ok": False, "error": str(exc), "keys": 0,
                    "reachable_pages": 0, "sorted": False, "sentinels": "n/a"}
        rep["keys"] = len(keys)
        rep["reachable_pages"] = len(self.reachable)
        rep["file_pages"] = self.npages
        rep["header_records"] = self.records
        rep["header_pages"] = self.pages
        rep["sorted"] = all(keys[i] < keys[i + 1] for i in range(len(keys) - 1))
        good = tot = 0
        for n in range(1, self.npages):
            p = self.page(n)
            _pp, c = struct.unpack_from("<IH", p, 0)
            if c == 0 or 6 + (c + 1) * 6 > PAGE:
                continue
            minro = min(struct.unpack_from("<HHH", p, 6 + i * 6)[2] for i in range(c))
            tot += 1
            if struct.unpack_from("<HHH", p, 6 + c * 6)[2] == minro:
                good += 1
        rep["sentinels"] = "%d/%d" % (good, tot)
        rep["ok"] = (rep["sorted"] and rep["keys"] == self.records and good == tot)
        return rep


def node_prefix(nodeid: int) -> bytes:
    return b"." + struct.pack(">Q", nodeid)


# --------------------------------------------------------------------------- #
# .i64 container
# --------------------------------------------------------------------------- #
class Database:
    """A packed .i64/.idb, a bare .id0, or a directory of unpacked sections."""

    def __init__(self, path: str):
        self.path = path
        self.packed = False
        self.header = b""
        self.sections: dict[str, bytes] = {}
        if os.path.isdir(path):
            self._load_dir(path)
        elif path.endswith(".id0"):
            self._load_dir(os.path.dirname(path) or ".",
                           stem=os.path.basename(path)[:-4])
        else:
            self._load_packed(path)

    def _load_dir(self, d: str, stem: str | None = None):
        if stem is None:
            cands = [f[:-4] for f in os.listdir(d) if f.endswith(".id0")]
            if not cands:
                raise SystemExit("no .id0 in %s" % d)
            stem = cands[0]
        for ext, _off in SECTIONS:
            p = os.path.join(d, stem + "." + ext)
            if os.path.exists(p):
                self.sections[ext] = open(p, "rb").read()
        if "id0" not in self.sections:
            raise SystemExit("no id0 section found")
        self.stem = stem

    def _load_packed(self, path: str):
        d = open(path, "rb").read()
        if d[:4] not in (b"IDA2", b"IDA1"):
            raise SystemExit("%s: not an IDA database (magic %r)" % (path, d[:4]))
        i = d.find(ZSTD_MAGIC)
        if i < 0:
            raise SystemExit("%s: no zstd frame (unpacked or unsupported)" % path)
        self.header = d[:i]
        sizes = {n: struct.unpack_from("<Q", d, o)[0] for n, o in SECTIONS}
        out = subprocess.run(["zstd", "-d", "-c"], input=d[i:],
                             capture_output=True).stdout
        total = sum(sizes.values())
        if len(out) != total + 4:
            raise SystemExit("payload %d != sections %d + 4 crc" % (len(out), total))
        crc = struct.unpack("<I", out[-4:])[0]
        if zlib.crc32(out[:-4]) != crc:
            raise SystemExit("payload CRC32 mismatch")
        off = 0
        for n, _o in SECTIONS:
            self.sections[n] = out[off:off + sizes[n]]
            off += sizes[n]
        self.packed = True
        self.stem = os.path.basename(path).rsplit(".", 1)[0]

    def btree(self) -> BTree:
        return BTree(self.sections["id0"])

    def write_packed(self, out_path: str, level: int = 19):
        if not self.header:
            raise SystemExit("cannot repack: source was not a packed .i64")
        hdr = bytearray(self.header)
        for n, off in SECTIONS:
            struct.pack_into("<Q", hdr, off, len(self.sections[n]))
        body = b"".join(self.sections[n] for n, _ in SECTIONS)
        payload = body + struct.pack("<I", zlib.crc32(body))
        frame = subprocess.run(["zstd", "-%d" % level, "-c"], input=payload,
                               capture_output=True).stdout
        open(out_path, "wb").write(bytes(hdr) + frame)

    def write_unpacked(self, d: str, stem: str = "db"):
        os.makedirs(d, exist_ok=True)
        for n, _o in SECTIONS:
            if n in self.sections:
                open(os.path.join(d, "%s.%s" % (stem, n)), "wb").write(self.sections[n])
        return os.path.join(d, stem + ".id0")


# --------------------------------------------------------------------------- #
# donor acquisition
# --------------------------------------------------------------------------- #
def root_records(db: Database) -> list[tuple[bytes, bytes]]:
    kv = db.btree().items()
    pref = node_prefix(ROOT_NODE_ID)
    recs = [(k, v) for k, v in kv.items() if k.startswith(pref)]
    name_key = b"N" + ROOT_NODE_NAME
    if name_key in kv:
        recs.append((name_key, kv[name_key]))
    else:
        recs.append((name_key, struct.pack("<Q", ROOT_NODE_ID)))
    return sorted(recs)


def donor_from_binary(binary: str, python: str) -> list[tuple[bytes, bytes]]:
    """Build a throwaway database from the original input file and harvest its
    Root Node.  Needs no previous save of the broken database."""
    tmp = tempfile.mkdtemp(prefix="idafix-")
    try:
        # keep the original basename so root_filename comes out right
        copy = os.path.join(tmp, os.path.basename(binary))
        shutil.copy2(binary, copy)
        os.chmod(copy, 0o644)
        script = os.path.join(tmp, "mk.py")
        open(script, "w").write(
            "import sys, idapro\n"
            "idapro.enable_console_messages(False)\n"
            "rc = idapro.open_database(sys.argv[1], False)\n"
            "assert rc == 0, rc\n"
            "idapro.close_database(True)\n")
        subprocess.run([python, script, copy],
                       check=True, capture_output=True)
        for ext in (".i64", ".idb"):
            if os.path.exists(copy + ext):
                return root_records(Database(copy + ext))
        raise SystemExit("idalib produced no database for %s" % binary)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def live_companions(path: str) -> list[str]:
    """Unpacked section files sitting beside a packed database.

    Their presence means the database is open in IDA right now, or was not
    closed cleanly.  Either way the packed file is stale and idalib cannot
    take the lock.
    """
    if not path.endswith((".i64", ".idb")):
        return []
    stem = path.rsplit(".", 1)[0]
    return [e for e, _o in SECTIONS if os.path.exists("%s.%s" % (stem, e))]


def _has_idalib(exe: str) -> bool:
    """True if `exe` can import idalib. Uses find_spec so IDA is never started."""
    try:
        r = subprocess.run(
            [exe, "-c", "import importlib.util,sys;"
                        "sys.exit(0 if importlib.util.find_spec('idapro') else 1)"],
            capture_output=True, timeout=60)
        return r.returncode == 0
    except Exception:                                   # noqa: BLE001
        return False


def resolve_python(explicit: str | None = None) -> str | None:
    """Find an interpreter that has idalib.

    Needed because idafix may itself be running from an isolated environment
    (`uv tool install`, pipx) that has no idalib, while a usable interpreter
    exists elsewhere on the system.  Order: --python, $IDAFIX_PYTHON, the
    current interpreter, then python3/python on PATH.
    """
    cands = [explicit, os.environ.get("IDAFIX_PYTHON"), sys.executable]
    cands += [shutil.which(n) for n in ("python3", "python")]
    seen: set[str] = set()
    for c in cands:
        if not c or c in seen:
            continue
        seen.add(c)
        if _has_idalib(c):
            return c
    return None


IDALIB_HELP = (
    "No interpreter with idalib found.\n"
    "Pass --python /path/to/python, or set IDAFIX_PYTHON.\n"
    "idalib ships with IDA: <IDA>/idalib/python/idapro-*.whl")


def guess_binary(db_path: str) -> str | None:
    """<stem>.exe.i64 -> <stem>.exe, if it is sitting right there."""
    for suf in (".i64", ".idb"):
        if db_path.endswith(suf):
            cand = db_path[: -len(suf)]
            if os.path.exists(cand) and os.path.isfile(cand):
                return cand
    return None


# --------------------------------------------------------------------------- #
# commands
# --------------------------------------------------------------------------- #
def cmd_diagnose(args) -> int:
    db = Database(args.db)
    bt = db.btree()
    rep = bt.check()
    live = live_companions(args.db)
    if live:
        print("WARNING     : unpacked sections are present beside this file (%s)."
              % ", ".join(live))
        print("              The database is open in IDA, or was not closed cleanly,")
        print("              so this packed file is stale. Diagnose the .id0 instead.")
    print("container   : %s" % ("packed .i64" if db.packed else "unpacked sections"))
    print("sections    : %s" % ", ".join(
        "%s=%d" % (n, len(db.sections[n])) for n, _ in SECTIONS if n in db.sections))
    print("id0         : root page %d, %d file pages, header says %d pages / %d records"
          % (bt.root, bt.npages, bt.pages, bt.records))
    if rep["error"]:
        print("b-tree      : BROKEN - %s" % rep["error"])
        return 2
    print("b-tree      : %d keys reachable over %d pages, sorted=%s, sentinels %s"
          % (rep["keys"], rep["reachable_pages"], rep["sorted"], rep["sentinels"]))
    print("structure   : %s" % ("OK" if rep["ok"] else "SUSPECT"))
    kv = bt.items()
    missing = [n for n, nid in (("Root Node", ROOT_NODE_ID),) 
               if not any(k.startswith(node_prefix(nid)) for k in kv)]
    if missing:
        print("system nodes: MISSING %s  <-- this is why IDA says \"Database is empty\""
              % ", ".join(missing))
        return 1
    print("system nodes: Root Node present")
    print("\nNo known defect found. This tool only repairs a deleted Root Node.")
    return 0


def cmd_repair(args) -> int:
    db = Database(args.db)
    bt = db.btree()
    rep = bt.check()
    if rep["error"]:
        print("id0 B-tree does not traverse (%s); this tool cannot help." % rep["error"])
        return 2
    kv = bt.items()
    if any(k.startswith(node_prefix(ROOT_NODE_ID)) for k in kv):
        print("Root Node is already present - nothing to repair.")
        return 0
    print("Root Node (0x%X) is missing: %d records in the tree, all reachable."
          % (ROOT_NODE_ID, rep["keys"]))

    if args.donor:
        print("donor       : %s (exact - same database lineage)" % args.donor)
        recs = root_records(Database(args.donor))
    else:
        binary = args.binary or guess_binary(args.db)
        if not binary:
            print("\nNo donor available. Pass one of:\n"
                  "  --donor  <db.i64>     an older save/snapshot of THIS database (exact)\n"
                  "  --binary <input.exe>  the original input file (a fresh database is\n"
                  "                        built from it and its Root Node harvested)\n"
                  "A database from an unrelated binary also works, but leaves the image\n"
                  "base and file type wrong; pass it via --donor only as a last resort.")
            return 2
        py = resolve_python(args.python)
        if py is None:
            print(IDALIB_HELP)
            return 2
        print("donor       : fresh analysis of %s" % binary)
        print("             (via %s)" % py)
        recs = donor_from_binary(binary, py)

    print("transplant  : %d records" % len(recs))
    touched = bt.insert(recs)
    for pg, n in sorted(touched.items()):
        print("   page %-4d += %d entries" % (pg, n))
    post = bt.check()
    if not post["ok"]:
        print("post-check FAILED: %s" % post)
        return 3
    print("verify      : %d keys, sorted=%s, sentinels %s"
          % (post["keys"], post["sorted"], post["sentinels"]))

    db.sections["id0"] = bytes(bt.d)
    out = args.out or (os.path.splitext(args.db)[0] + "_RECOVERED" +
                       (os.path.splitext(args.db)[1] or ".i64"))
    if db.packed:
        db.write_packed(out)
    else:
        out = db.write_unpacked(out)
    print("wrote       : %s" % out)
    if args.verify_open:
        py = resolve_python(args.python)
        if py is None:
            print("\nWrote the file, but cannot verify it: " + IDALIB_HELP)
            return 0
        return subprocess.run([py, os.path.abspath(__file__), "inventory", out]).returncode
    print("\nOpen it, or re-run with --verify-open to check it headlessly.")
    return 0


def cmd_inventory(args) -> int:
    try:
        import idapro
    except ImportError:
        py = resolve_python(getattr(args, "python", None))
        if py is None:
            print(IDALIB_HELP)
            return 2
        return subprocess.run(
            [py, os.path.abspath(__file__), "inventory", args.db]).returncode
    idapro.enable_console_messages(False)
    rc = idapro.open_database(args.db, False)
    if rc != 0:
        print("open failed, rc=%d" % rc)
        live = live_companions(args.db)
        if live:
            print("Unpacked sections are present beside it (%s), so the database is"
                  % ", ".join(live))
            print("open in IDA or was not closed cleanly. Close it, or work on a copy.")
        else:
            print("Run `idafix diagnose` on it to see whether Root Node is missing.")
        return rc
    import ida_funcs, ida_bytes, ida_typeinf, ida_segment, ida_nalt, ida_ida, idautils
    n = ida_funcs.get_func_qty()
    cmts = 0
    for i in range(ida_segment.get_segm_qty()):
        s = ida_segment.getnseg(i)
        ea = s.start_ea
        while ea < s.end_ea:
            cmts += sum(1 for r in (0, 1) if ida_bytes.get_cmt(ea, r))
            ea = ida_bytes.next_head(ea, s.end_ea)
    print("open        : OK (rc=0)")
    print("input file  : %s" % ida_nalt.get_root_filename())
    print("image base  : 0x%X" % ida_ida.inf_get_min_ea())
    print("segments    : %d" % ida_segment.get_segm_qty())
    print("functions   : %d" % n)
    print("names       : %d" % sum(1 for _ in idautils.Names()))
    print("comments    : %d" % cmts)
    print("local types : %d" % ida_typeinf.get_ordinal_count(ida_typeinf.get_idati()))
    idapro.close_database(False)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="idafix", description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("diagnose", help="report id0 health and missing system netnodes")
    d.add_argument("db")
    d.set_defaults(fn=cmd_diagnose)

    r = sub.add_parser("repair", help="reinstate a deleted Root Node netnode")
    r.add_argument("db")
    r.add_argument("-o", "--out", help="output path (default <db>_RECOVERED.i64)")
    g = r.add_mutually_exclusive_group()
    g.add_argument("--donor", help="another .i64 to take the Root Node from")
    g.add_argument("--binary", help="original input file; a fresh db is built from it")
    r.add_argument("--python", help="interpreter with idalib installed "
                                "(default: $IDAFIX_PYTHON, then whatever has it)")
    r.add_argument("--verify-open", action="store_true",
                   help="open the result headlessly and print an inventory")
    r.set_defaults(fn=cmd_repair)

    i = sub.add_parser("inventory", help="open a database with idalib and summarise it")
    i.add_argument("db")
    i.add_argument("--python", help="interpreter with idalib installed")
    i.set_defaults(fn=cmd_inventory)

    args = ap.parse_args()
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
