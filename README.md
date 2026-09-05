# idafix

Repairs an IDA Pro database that opens as **"Database is empty"** (error 4) even though
all of your work is still in the file.

## Contents

- [The symptom](#the-symptom)
- [Install](#install)
  - [Getting idalib](#getting-idalib)
- [Usage](#usage)
- [The fix](#the-fix)
- [What is actually wrong](#what-is-actually-wrong)
  - [Two things it is not](#two-things-it-is-not)
- [Where the replacement Root Node comes from](#where-the-replacement-root-node-comes-from)
- [Format notes](#format-notes)
  - [Container](#container)
  - [id0 B-tree ("B-tree v2")](#id0-b-tree-b-tree-v2)
- [Limitations](#limitations)

## The symptom

You open a `.i64`/`.idb` you have been working in for days and IDA says:

```
Database is empty -> OK
```

`open_database()` returns 4. The load never gets as far as
`Loading processor module ... metapc`. Nothing is obviously wrong with the file: it is the
expected size, it is not truncated, and it was not overwritten.

## Install

```
uv tool install /path/to/idb-recover      # then: idafix diagnose <db>
```

Or just run `idafix.py` directly; it has no dependencies of its own.

`diagnose` is pure Python and needs nothing. `inventory`, `repair --binary` and
`--verify-open` drive IDA through **idalib**.

### Getting idalib

idalib ships with IDA as `<IDA>/idalib/python/idapro-*.whl`. Activate it into an
interpreter with the script Hex-Rays ships beside it:

```
# macOS
uv run "/Applications/IDA Professional 9.4.app/Contents/MacOS/idalib/python/py-activate-idalib.py"
# Windows
uv run "C:\Program Files\IDA Professional 9.4\idalib\python\py-activate-idalib.py"
# Linux
uv run "/path/to/idapro-9.4/idalib/python/py-activate-idalib.py"
```

That pip-installs the wheel into whichever interpreter runs it, and points it at your
IDA install.

idafix finds an interpreter that has idalib on its own, so `uv tool install` works for
every subcommand. Use `--python` or `$IDAFIX_PYTHON` to force a particular one.

## Usage

```
idafix diagnose  <db>
idafix repair    <db> [-o OUT] [--donor D | --binary INPUT] [--verify-open]
idafix inventory <db>
```

`<db>` may be a packed `.i64`/`.idb`, a bare `.id0`, or a directory of unpacked sections.

```
$ idafix.py diagnose broken.i64
container   : packed .i64
sections    : id0=2818048, id1=327680, nam=16384, til=169963, id2=5999
id0         : root page 61, 344 file pages, header says 342 pages / 18348 records
b-tree      : 18348 keys reachable over 342 pages, sorted=True, sentinels 342/342
structure   : OK
system nodes: MISSING Root Node  <-- this is why IDA says "Database is empty"
```

`diagnose` separates "the tree is broken" from "a record is missing", which is the
distinction that matters here. It exits 0 on a healthy database, 1 on a missing
`Root Node`, 2 on a tree that will not traverse.

Note that error 4 is a generic "database initialization failed", not a code for this
specific fault. The other common way to get it is a database that is **already open in
IDA**: the unpacked `.id0`/`.id1`/`.nam`/`.til`/`.id2` sections are live beside the
packed file, so the lock is held and the packed file is stale. idafix notices those
companions and says so rather than leaving you with a bare `rc=4`.

```
$ idafix.py repair broken.i64 --verify-open
Root Node (0xFF00000000000002) is missing: 18348 records in the tree, all reachable.
donor       : fresh analysis of target.exe
transplant  : 22 records
   page 13   += 21 entries
   page 199  += 1 entries
verify      : 18370 keys, sorted=True, sentinels 342/342
wrote       : broken_RECOVERED.i64
open        : OK (rc=0)
```

## The fix

Reinsert the `Root Node` records and the `NRoot Node` key into their leaf pages, bump
`record_count`, repack. The database then opens with RC=0 and everything intact.

## What is actually wrong

A packed database is a header plus one compressed frame holding five sections:
`id0` (the B-tree netnode store), `id1` (flags), `nam` (names), `til` (types),
`id2` (segments/strings). In this failure mode:

* decompression is completely clean, and the payload CRC matches;
* `id1`, `nam`, `til` and `id2` are healthy -- swap any of them into a working database
  and it still opens;
* the problem is isolated to `id0`.

But `id0` is **not structurally corrupt**. Walking the B-tree from its root page:

* every page is reachable,
* it yields exactly as many keys as page 0's `record_count` field claims,
* the key order is globally sorted, with no parse errors.

So there is no broken traversal path, no bad rebalance, no lost split.

**What is gone is data, not structure.** The `Root Node` netnode -- `0xFF00000000000002` --
has been deleted from `id0`: all 21 of its records, plus its name key `NRoot Node`.

`Root Node` is where IDA keeps the processor (`"Portable executable for AMD64 (PE)"`),
the input filename, the image base and the database params. With it missing there is
nothing to open, so IDA reports "Database is empty" and returns 4.

Diffing nodeid sets against an older save of the same database shows only a handful of
absent nodeids, and the rest are present or have grown -- consistent with a targeted
logical deletion during the last write rather than corruption.

### Two things it is not

**It is not the `$ NET DESC` / `$ MAX NODE` guard.** Neither string appears anywhere in a
broken `id0` -- or in a *working* one either (zero raw byte matches in both). Whatever
those are for, they are not what is rejecting the file.

**IDA's own repair does not fix it.** Setting the dirty flag at `page0[18] = 1` triggers
"Database is not closed. Do you want IDA to repair it?". It runs, reports success, and
genuinely does work -- on one real case it moved the root page, grew the page count by 31
and the file by ~250 KB, and preserved every one of the 18,348 records -- and then still
fails with "Database is empty". It is a faithful *index rebuild*; it cannot re-create a
record that is not there.

That is also independent confirmation of the diagnosis: IDA's own repair read every record
out of the tree, so the tree was never unreadable. Trying it first on a copy is harmless,
and worth doing for any "won't open" database, since it does fix genuine index damage.

## Where the replacement Root Node comes from

Three sources. All three produce a database that opens and whose *content* is identical --
same functions, names, comments and types -- because those live in their own netnodes keyed
by absolute address. They differ only in the global metadata `Root Node` itself carries:

| source | input filename | image base | file type | verdict |
|---|---|---|---|---|
| `--donor` an older save of the same database | correct | correct | correct | exact |
| `--binary` the original input file | correct | correct | correct | **no prior save needed** |
| `--donor` a database of an *unrelated* binary | wrong | **0x0** | **wrong** | last resort |

The middle row is the useful one, and it is the default: with no donor flag, `repair` looks
for the input file next to the database (`foo.exe.i64` -> `foo.exe`), asks IDA to analyse it
into a throwaway database, and harvests its 21 fresh `Root Node` records. Measured against a
real snapshot of the same database, 14 of the 21 come out byte-identical; the 7 that differ
are counters, timestamps and the `V` (idainfo) blob, none of which the recovered content
depends on.

The third row still reads every function, name and comment correctly, but `min_ea` comes
back `0` and the file type is whatever the donor was. Do not ship that.

## Format notes

### Container

A packed database is `header || zstd frame`, the frame running to EOF. It decompresses to

```
id0 | id1 | nam | til | id2 | uint32 crc32(all five, little-endian)
```

Section sizes are `uint64` in the header at `0x21 id0`, `0x29 id1`, `0x31 nam`,
`0x41 til`, `0x49 id2`. Their sum plus the 4 CRC bytes equals the decompressed size
exactly. Repacking is therefore: keep the header bytes up to the frame, append a fresh
frame. No length field needs fixing if the section sizes have not changed.

### id0 B-tree ("B-tree v2")

Page 0:

```
uint32 next_free | uint16 page_size | uint32 root_page
uint32 record_count | uint32 page_count | uint8 flag | "B-tree v2"
```

`flag` at offset `0x12` is the dirty bit -- set it to 1 to make IDA offer its own repair.

Every other page:

```
uint32 ppointer (0 => leaf) | uint16 count | entry[]
```

Entries are 6 bytes each, starting at offset 6:

* branch: `uint32 child_page, uint16 rec_ofs`
* leaf: `uint16 indent, uint16 unk, uint16 rec_ofs`

At `rec_ofs`: `uint16 klen, key_suffix, uint16 vlen, value`.

`indent` is the byte-exact common prefix with the **previous** key -- verified on every
entry of a real database. Keys are stored as suffixes and rebuilt in entry order.

`unk` counts down over runs of equal `indent`. This holds for 99.7% of entries; the
exceptions are identical across different saves of the same lineage, so they look like
stale values IDA never rewrote.

**The trap:** `entry[count]` -- one slot *past* the last entry -- is a sentinel whose
`rec_ofs` is the low-water mark of the record area. It looks exactly like padding. Zero it
and IDA rejects the file with:

```
bTree error: index file is bad
```

Records themselves sit in **arbitrary physical order** within a page and may be freely
relocated or compacted, as long as the sentinel is updated to match.

## Limitations

* Only repairs a deleted `Root Node`. `diagnose` will tell you if that is not your problem.
* Insertion does not split pages -- the target leaves must have room. In practice a
  21-record netnode fits, but a full leaf will raise rather than corrupt anything.
* Repacking needs the `zstd` binary on `PATH`.
* Close the database in IDA first. A live database holds a lock and its packed file is
  out of date; work on the `.id0` or on a copy.
* Writes a new file; never modifies the input.
