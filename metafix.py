#!/usr/bin/env python3
"""Snapshot-gated ZFS metadata migration. Read docs/SAFETY.md and docs/FIX.md first.
Run from a trusted root-owned directory beside the reviewed metaaudit.py.
Hold the audited snapshot. Stop writers for apply except explicit live-touch mode.
"""
import argparse
import ctypes as C
import errno
import fcntl
import hashlib
import itertools
import json
import os
import re
import secrets
import signal
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager, ExitStack
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import metaaudit as ma
from metaaudit import check

BSD = sys.platform.startswith('freebsd')
READ = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
DIR = ma.DIR | getattr(os, 'O_NOATIME', 0)
DEFAULT_CLASSES = ('DIR_TOUCH', 'SPILL_TOUCH', 'REWRITE')
CLASSES = ('DNODE_TOUCH',) + DEFAULT_CLASSES
UF_ARCHIVE = 0x0800
PREFIX = b'.metafix-'
LIMIT = 4 << 20
MAX_LINKS = 256
STOP = threading.Event()


class Skip(Exception):
    pass


def preview(value):
    # Never put raw controls or unbounded ACLs/streams in evidence. Hash
    # long values too so a difference beyond the prefix remains visible.
    if isinstance(value, bytes):
        prefix = ascii(value[:320])
        if len(value) > 320 or len(prefix) > 420:
            return '%s... len=%d sha256=%s' % (prefix[:420], len(value), digest(value))
        return prefix
    return ascii(value)[:420]


def difference(field, expected, actual):
    if isinstance(expected, dict) and isinstance(actual, dict):
        # Show the first changed key, not arbitrary unchanged attributes.
        key = next(k for k in sorted(expected.keys() | actual.keys()) if expected.get(k) != actual.get(k))
        field += '[' + preview(key) + ']'
        def summary(values):
            if key not in values:
                return 'missing'
            value = values[key]
            return 'len=%d sha256=%s' % (len(value), digest(value))
        return '%s expected=%s actual=%s' % (field, summary(expected), summary(actual))
    return '%s expected=%s actual=%s' % (field, preview(expected), preview(actual))


class Mismatch(ValueError):
    def __init__(self, label, diffs):
        self.fields = ','.join(diffs)
        super().__init__(label + ' at ' + self.fields + ': ' + '; '.join(
            difference(k, *v) for k, v in diffs.items()))


def verify(label, *, error=Mismatch, **pairs):
    diffs = {k: (a,b) for k,(a,b) in pairs.items() if a != b}
    if diffs:
        raise error(label, diffs)


def verify_meta(label, before, after, links=None, observed=None, *, error=Mismatch, **extra):
    fields = ('size','mode','uid','gid','atime','mtime','birth','flags','attrs','acl')
    def flat(m):
        return m[:4] + m[4] + m[5:]
    a, b = flat(before), flat(after)
    check(len(a) == len(b) == len(fields), 'invalid metadata layout')
    verify(label, error=error, **dict(zip(fields, zip(a,b))), nlink=(links,observed), **extra)


def stat_pairs(a, b, names):
    return {k:(getattr(a, 'st_'+k), getattr(b, 'st_'+k)) for k in names.split()}


def verify_skip(reason, label, **pairs):
    try:
        verify(label, **pairs)
    except Mismatch as exc:
        raise Skip(reason) from exc


class StatABI(ValueError):
    pass


def abi_check(ok, message):
    if not ok:
        raise StatABI(message)


SYSTEM_ERRORS = {errno.EIO, errno.ENXIO, errno.ENOSPC, errno.EDQUOT, errno.EROFS,
                 errno.ENODEV, errno.ENFILE, errno.EMFILE, errno.ENOMEM, errno.ETIMEDOUT,
                 errno.ENOSYS, errno.ENOBUFS, errno.EFAULT, errno.EBADF}


class Reconcile(RuntimeError):
    """Do not downgrade an uncertain cleanup or restoration to a refusal."""


@contextmanager
def refusal(reason):
    # Only for checks and reversible preparation. Never wrap publication.
    try:
        yield
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        if isinstance(exc, Mismatch):
            raise Skip(reason + ':' + exc.fields) from exc
        code = errno.errorcode.get(getattr(exc, 'errno', None))
        if isinstance(exc, StatABI):
            code = 'STAT_ABI'
        raise Skip(reason + ('_' + code if code else '')) from exc


def stable(expected, actual):
    verify_skip('CHANGED', 'identity changed', **stat_pairs(expected, actual, 'dev ino size mtime_ns ctime_ns'))


_DUMP_ENCODE = json.JSONEncoder(sort_keys=True, separators=(',', ':'), allow_nan=False).encode
_JSON_DECODE = json.JSONDecoder().decode


def dump(data):
    return (_DUMP_ENCODE(data) + '\n').encode('ascii')


def _loads_canonical(raw):
    try:
        return _JSON_DECODE(raw.decode('ascii'))
    except UnicodeDecodeError:
        return json.loads(raw)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target(name):
    ds, snap = name.split('@')
    check(ds and ds[0].isalpha() and not set('#\x00\t\r\n') & set(name) and
          '/' not in snap and not {'', '.', '..', '.zfs'}.intersection(ds.split('/') + [snap]),
          'bad snapshot')
    return ds, snap


_ESCAPES = {b'\\': b'\\', b't': b'\t', b'n': b'\n', b'r': b'\r'}
_ESCAPE_RE = re.compile(rb'\\(x[0-9a-f]{2}|.)')


def _decode_escape(m):
    k = m[1]
    if len(k) == 3:
        return bytes([int(k[1:], 16)])
    check(k in _ESCAPES, 'invalid escape')
    return _ESCAPES[k]


def path(field):
    raw = field.encode('utf8')
    if b'\\' in raw:
        raw = _ESCAPE_RE.sub(_decode_escape, raw)
        check(ma.esc(raw) == field and b'\0' not in raw, 'noncanonical path')
    elif b'\0' in raw or b'\t' in raw or b'\n' in raw or b'\r' in raw:
        raise ValueError('noncanonical path')
    if raw != b'.':
        for part in raw.split(b'/'):
            if not part or (part[0] == 46 and (part == b'.' or part == b'..' or part.lower() == b'.zfs')):
                raise ValueError('unsafe path')
    return raw


@contextmanager
def opened(parent, name, flags, mode=0o600):
    fd = os.open(name, flags, mode, dir_fd=parent)
    try:
        yield fd
    finally:
        os.close(fd)


def identity(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


@contextmanager
def regular(parent, name):
    with opened(parent, name, READ) as fd:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
              st.st_dev == os.fstat(parent).st_dev, 'unsafe input ' + name)
        with open(fd, 'rb', closefd=False, buffering=1 << 20) as f:
            yield f
        check(identity(st) == identity(os.fstat(fd)) == identity(os.lstat(name, dir_fd=parent)),
              'input changed: ' + name)


def _line_parts(f, h=None):
    read = f.read
    update = h.update if h is not None else None
    carry = b''
    while True:
        chunk = read(262144)
        if not chunk:
            if carry:
                raise ValueError('oversize/truncated record')
            return
        if update is not None:
            update(chunk)
        if carry:
            chunk = carry + chunk
            carry = b''
        nl = chunk.rfind(b'\n')
        if nl < 0:
            if len(chunk) >= LIMIT:
                raise ValueError('oversize/truncated record')
            carry = chunk
            continue
        if nl + 1 < len(chunk):
            carry = chunk[nl + 1:]
            if len(carry) >= LIMIT:
                raise ValueError('oversize/truncated record')
            chunk = chunk[:nl]
        else:
            chunk = chunk[:-1]
        parts = chunk.split(b'\n')
        if len(chunk) >= LIMIT:
            for part in parts:
                if len(part) >= LIMIT:
                    raise ValueError('oversize/truncated record')
        yield parts


def lines(f, h=None):
    for parts in _line_parts(f, h):
        for part in parts:
            yield part + b'\n'


def _rows(root, name, hashes, header):
    cols = header.split()
    expected = '\t'.join(cols).encode()
    ncols = len(cols)
    h = hashlib.sha256()
    with regular(root, name) as f:
        first = True
        for parts in _line_parts(f, h):
            for raw in parts:
                if first:
                    first = False
                    check(raw == expected, 'bad ' + name + ' header')
                    continue
                row = raw.decode('utf8')
                if '\r' in row:
                    raise ValueError('unexpected CR')
                values = row.split('\t')
                if len(values) != ncols:
                    raise ValueError('malformed ' + name)
                yield values
        check(not first, 'bad ' + name + ' header')
    hashes[name] = h.hexdigest()


def records(root, name, hashes, header=None):
    if header:
        cols = header.split()
        for values in _rows(root, name, hashes, header):
            yield dict(zip(cols, values))
        return
    h = hashlib.sha256()
    with regular(root, name) as f:
        for parts in _line_parts(f, h):
            for raw in parts:
                row = raw.decode('utf8')
                if '\r' in row:
                    raise ValueError('unexpected CR')
                yield row
    hashes[name] = h.hexdigest()


def audit_summary(root, hashes):
    stats, guids = {}, {}
    cols = None
    complete = False
    for line in records(root, 'summary.txt', hashes):
        check(not complete, 'data after COMPLETE')
        match = re.fullmatch(r'# (.+) guid=(\d+) names=\d+ skipped_other_dev=\d+', line)
        if match:
            key, guid = match.groups()
            check(key not in guids and guid.isdecimal(), 'bad snapshot GUID')
            guids[key] = guid
        elif line.startswith('#'):
            continue
        elif line == 'COMPLETE':
            complete = True
        elif cols is None:
            cols = line.split('\t')
            check(cols in [['snapshot', 'scope', 'top'] + keys for keys in (ma.METRICS, ma.METRICS[:-1])],
                  'unknown summary header')
        else:
            values = line.split('\t')
            check(len(values) == len(cols), 'malformed summary')
            item = dict(zip(cols, values))
            name = item['snapshot']
            if item['scope'] == 'dataset':
                target(name)
                check(name not in stats, 'duplicate dataset')
                stats[name] = {k: int(item[k]) for k in ('objects', 'selected_paths', 'rewrite_bytes')}
            else:
                check(name in stats and item['scope'] == 'top', 'unexpected summary scope')
    check(complete and stats and guids.keys() == stats.keys(), 'incomplete audit')
    return stats, guids


_TCH = {k: i for i, k in enumerate(ma.TOUCHES.split())}
_T_SNAP, _T_OID, _T_PATH, _T_TYPE, _T_REASON, _T_DOFF, _T_ZAPK, _T_ZAPR = (
    _TCH[k] for k in ('snapshot', 'object', 'path', 'type', 'reason', 'dnode_offset', 'zap_kind', 'zap_raidz_blocks'))

_OBJ = {k: i for i, k in enumerate(ma.OBJECTS.split())}
(_O_SNAP, _O_OID, _O_PATH, _O_TYPE, _O_SIZE, _O_DNCLS, _O_ZAPR, _O_ZAPS,
 _O_INDR, _O_CLS, _O_DOFF, _O_LINKS, _O_EXCL, _O_ZAPK) = (
    _OBJ[k] for k in ('snapshot', 'object', 'path', 'type', 'size', 'dnode_block_vdev_class',
                      'zap_raidz_blocks', 'zap_special_blocks', 'indirect_raidz_blocks',
                      'class', 'dnode_offset', 'links', 'excluded', 'zap_kind'))
_REP_SHARED = (
    (_T_PATH, _O_PATH), (_T_TYPE, _O_TYPE), (_T_DOFF, _O_DOFF),
    (_T_ZAPK, _O_ZAPK), (_T_ZAPR, _O_ZAPR),
)
check(_O_PATH < _O_EXCL, 'unexpected OBJECTS column order')


def representatives(root, hashes, remaining):
    # metaaudit emits at most one DNODE marker per 16 KiB block, in
    # block order. Standalone DNODE may be delayed until the block ends.
    last = {}
    for row in _rows(root, 'touchset.tsv', hashes, ma.TOUCHES):
        path(row[_T_PATH])
        name = row[_T_SNAP]
        remaining[name]['selected_paths'] -= 1
        reason = row[_T_REASON]
        if reason == 'ZAP' or reason == 'SPILL_TOUCH':
            continue
        oid, offset = int(row[_T_OID]), int(row[_T_DOFF])
        check(reason in ('DNODE', 'ZAP+DNODE', 'SPILL_TOUCH+DNODE') and
              oid > 0 and offset == (oid >> 5) << 14 and offset > last.get(name, -1),
              'invalid or duplicate dnode representative')
        last[name] = offset
        yield name, oid, row


def candidates(root, hashes, stats, args, omitted):
    remaining = {k: v.copy() for k, v in stats.items()}
    reps = representatives(root, hashes, remaining)
    rep = next(reps, None)
    stream = _rows(root, 'objects.tsv', hashes, ma.OBJECTS)
    prev = Counter()
    classes_set = set(args.classes)
    datasets_set = set(args.dataset) if args.dataset else None
    top_bytes = os.fsencode(args.top) if args.top is not None else None
    want_dnode = 'DNODE_TOUCH' in classes_set
    micro_only = args.micro_only
    for (name, oid), group in itertools.groupby(stream, lambda r: (r[_O_SNAP], int(r[_O_OID]))):
        if oid <= prev[name]:
            raise ValueError('repeated or unordered object')
        prev[name] = oid
        first = next(group)
        kind = first[_O_TYPE]
        raw_cls = first[_O_CLS]
        if raw_cls == 'DNODE_TOUCH' or raw_cls == 'DIR_TOUCH':
            raise ValueError('fixer class in audit inventory')
        op = raw_cls
        size = int(first[_O_SIZE])
        if size < 0:
            raise ValueError('negative size')
        zap_kind = first[_O_ZAPK]
        if kind == 'directory' and (op == 'TOUCH' or op == 'DIRSPILL'):
            op = 'DIR_TOUCH'
            if micro_only and zap_kind != 'micro':
                op = None
        if rep is not None and name == rep[0] and oid == rep[1]:
            rep_row = rep[2]
            reason = ('SPILL_TOUCH+DNODE' if raw_cls == 'SPILL_TOUCH' else
                      'ZAP+DNODE' if kind == 'directory' and
                      (int(first[_O_ZAPR]) or int(first[_O_INDR])) else 'DNODE')
            check(rep_row[_T_REASON] == reason and all(rep_row[ti] == first[oi] for ti, oi in _REP_SHARED) and
                  first[_O_DNCLS] == 'raidz' and
                  ((kind == 'directory' and zap_kind in ('micro', 'fat') and
                    raw_cls in ('TOUCH', 'DIRSPILL')) or
                   (kind == 'file' and zap_kind == '-' and raw_cls in ('TOUCH', 'SPILL_TOUCH'))),
                  'dnode representative disagrees with inventory')
            rep = next(reps, None)
            # One job per object. A selected ZAP/spill operation already
            # dirties this dnode; never invalidate its ctime check first.
            if want_dnode and op not in classes_set:
                op = 'DNODE_TOUCH'
        rem = remaining[name]
        rem['objects'] -= 1
        if op == 'REWRITE':
            rem['rewrite_bytes'] -= size
        selected = (op in classes_set and (datasets_set is None or name.partition('@')[0] in datasets_set))
        names = []
        last = None
        count = stored = 0
        row = first
        while True:
            count += 1
            if count > 1:
                check(kind != 'directory' and row[:_O_PATH] == first[:_O_PATH] and
                      row[_O_PATH + 1:_O_EXCL] == first[_O_PATH + 1:_O_EXCL] and
                      row[_O_EXCL + 1:] == first[_O_EXCL + 1:], 'link disagreement')
            excl = row[_O_EXCL]
            if excl != '0' and excl != '1':
                raise ValueError('bad exclusion')
            if selected:
                raw_path = row[_O_PATH]
                p = path(raw_path)
                if last is not None and last >= p:
                    raise ValueError('duplicate/unordered link')
                last = p
                slash = p.find(b'/')
                top = p[:slash] if slash >= 0 else (p if kind == 'directory' else b'.')
                if (excl == '1' or (top_bytes is not None and top != top_bytes)
                        or (b'.' in p and any(c[0] == 46 and c.lower().startswith(PREFIX) for c in p.split(b'/')))):
                    omitted['excluded_or_outside_top'] += 1
                    selected = False
                elif count > MAX_LINKS:
                    selected = False
                    omitted['too_many_links'] += 1
                else:
                    stored += len(p)
                    if stored > LIMIT:
                        raise ValueError('oversize hardlink group')
                    names.append(raw_path)
            row = next(group, None)
            if row is None:
                break
        if not selected:
            continue
        if op == 'DNODE_TOUCH':
            if kind == 'file' and (count != 1 or int(first[_O_LINKS]) != 1):
                omitted['hardlinked_dnode'] += 1
                continue
        else:
            check(kind == ('directory' if op == 'DIR_TOUCH' else 'file'), 'bad candidate type')
        if kind == 'file' and count != int(first[_O_LINKS]):
            omitted['incomplete_links'] += 1
            continue
        yield dict(snapshot=name, oid=oid, paths=names, op=op, size=size,
                   zap=zap_kind, blocks=int(first[_O_ZAPR]) + int(first[_O_ZAPS]))
    check(rep is None, 'unmatched dnode representative')
    check(not any(any(s.values()) for s in remaining.values()), 'audit counts disagree')


def directory_op(op):
    return op['op'] == 'DIR_TOUCH' or (op['op'] == 'DNODE_TOUCH' and op['zap'] != '-')


def live_allowed(op):
    return op['op'] == 'DNODE_TOUCH' or (op['op'] == 'DIR_TOUCH' and op['zap'] == 'micro')


_CLASSES_SET = frozenset(CLASSES)


def validate(op, targets):
    kind = op['op']
    check(op['snapshot'] in targets and kind in _CLASSES_SET and op['oid'] > 0 and
          op['size'] >= 0 and op['blocks'] >= 0, 'bad op')
    raw_paths = op['paths']
    n = len(raw_paths)
    if n == 1:
        names = [path(raw_paths[0])]
    else:
        check(0 < n <= MAX_LINKS, 'bad links')
        names = [path(p) for p in raw_paths]
        for i in range(1, n):
            if names[i - 1] >= names[i]:
                raise ValueError('bad links')
    if kind == 'DNODE_TOUCH':
        check(n == 1, 'dnode touch requires a single name')
    if kind == 'DIR_TOUCH' or (kind == 'DNODE_TOUCH' and op['zap'] != '-'):
        check(n == 1 and op['zap'] in ('micro', 'fat'), 'bad directory')
    else:
        check(b'.' not in names and op['zap'] == '-', 'bad file')
    return names


def plan(args):
    hashes, counts, omitted = {}, Counter(), Counter()
    out = os.path.abspath(args.out)
    parent, base = os.path.split(out)
    with ma.directory(args.audit) as src, ma.directory(parent) as par:
        stats, guids = audit_summary(src, hashes)
        check(not args.dataset or set(args.dataset) <= {target(k)[0] for k in stats}, 'dataset not audited')
        os.mkdir(base, 0o700, dir_fd=par)
        with opened(par, base, ma.DIR) as dst:
            fresh = os.fstat(dst)
            check(fresh.st_uid == os.geteuid() and fresh.st_dev == os.fstat(par).st_dev and
                  os.path.samestat(fresh, os.lstat(base, dir_fd=par)), 'unowned plan directory')
            check(not os.listdir(dst), 'nonempty plan directory')
            private_copy(dst, directory=True)
            st = os.fstat(dst)
            check(st.st_uid == os.geteuid() and st.st_dev == os.fstat(par).st_dev and
                  not st.st_mode & 0o077 and not os.listdir(dst), 'unsafe plan directory')
            h = hashlib.sha256()
            used = n = 0
            with ma.create(dst, 'ops.jsonl') as f:
                for op in candidates(src, hashes, stats, args, omitted):
                    cost = op['size'] if op['op'] == 'REWRITE' else 0
                    if n >= args.max_ops or used + cost > args.max_bytes:
                        omitted['budget'] += 1
                        continue
                    validate(op, stats)
                    raw = dump(op)
                    check(len(raw) <= LIMIT, 'op too large')
                    h.update(raw)
                    f.buffer.write(raw)
                    n += 1
                    used += cost
                    counts[op['op']] += 1
                f.flush()
                os.fsync(f.fileno())
            selected = [k for k in stats if not args.dataset or target(k)[0] in args.dataset]
            manifest = dump(dict(version=1, sha256=h.hexdigest(), audit=hashes, ops=n,
                                 counts=counts, omitted=omitted, rewrite_bytes=used,
                                 guids={k:guids[k] for k in selected}, snapshots=selected, classes=args.classes,
                                 dataset=args.dataset, top=args.top, micro_only=args.micro_only,
                                 max_bytes=args.max_bytes, max_ops=args.max_ops))
            check(len(manifest) <= LIMIT, 'manifest too large')
            with ma.create(dst, 'manifest.json') as f:
                f.buffer.write(manifest)
                f.flush()
                os.fsync(f.fileno())
            os.fsync(dst)
    print(manifest.decode().strip())
    print('manifest SHA256', digest(manifest))


# libc owns acl_t and acl_to_text buffers. Never truncate pointers to int.
lib = C.CDLL(None, use_errno=True)
PTR = C.c_void_p
NFS4 = 4
ACL_TEXT_NUMERIC_IDS = 0x02  # FreeBSD sys/acl.h
USER = 1
SYSTEM = 2
UF_READONLY = 0x1000  # FreeBSD 13 sys/stat.h, absent from Python stat
if BSD:
    lib.acl_get_fd_np.restype = lib.acl_to_text_np.restype = lib.acl_from_text.restype = PTR
    for fn in (lib.extattr_list_fd, lib.extattr_get_fd, lib.extattr_set_fd):
        fn.restype = C.c_ssize_t


def checked(value, null=False):
    if value is None or value == -1 or (null and not value):
        err = C.get_errno()
        raise OSError(err, os.strerror(err))
    return value


@contextmanager
def acl_pointer(fd):
    ptr = PTR(checked(lib.acl_get_fd_np(fd, NFS4), True))
    try:
        yield ptr
    finally:
        checked(lib.acl_free(ptr))


def acl(fd):
    if not BSD:
        return None  # Linux POSIX ACLs are part of the xattr map.
    with acl_pointer(fd) as ptr:
        # CDLL releases the GIL. FreeBSD 13's name formatter calls
        # getgrgid/getpwuid with shared storage. Compare the complete ACE
        # text with numeric principals; no NSS lookups, aliases or retries.
        buf = PTR(checked(lib.acl_to_text_np(ptr, None, ACL_TEXT_NUMERIC_IDS), True))
        try:
            return C.string_at(buf)
        finally:
            checked(lib.acl_free(buf))


def set_acl(src, dst):
    with acl_pointer(src) as ptr:
        checked(lib.acl_set_fd_np(dst, ptr, NFS4))


def extread(fn, *args):
    size = checked(fn(*args, None, C.c_size_t(0)))
    check(size <= 16 << 20, 'oversize extattr')
    buf = C.create_string_buffer(size + 1)
    got = checked(fn(*args, buf, C.c_size_t(size + 1)))
    verify('extattr length changed', attr_size=(size, got))
    return buf.raw[:size]


def extnames(fd, namespace):
    names = extread(lib.extattr_list_fd, fd, namespace)
    keys = set()
    i = 0
    while i < len(names):
        length = names[i]
        i += 1
        key = names[i:i + length]
        check(length and len(key) == length and b'\0' not in key and key not in keys, 'bad extattr list')
        keys.add(key)
        i += length
    return keys


def attrs(fd):
    if not BSD:
        return {os.fsencode(n): os.getxattr(fd, n) for n in os.listxattr(fd)}
    return {k: extread(lib.extattr_get_fd, fd, USER, k) for k in sorted(extnames(fd, USER))}


def set_attr(fd, key, value, replace=False):
    if BSD:
        n = checked(lib.extattr_set_fd(fd, USER, key, value, C.c_size_t(len(value))))
        verify('short extattr set', attr_size=(len(value), n))
    else:
        os.setxattr(fd, key, value, os.XATTR_REPLACE if replace else 0)


def birth(fd, st):
    if not BSD:
        return None
    # CORE 13 amd64: Python 3.9 exposes only a rounded double. Read the
    # native timespec and validate the ABI against the other three times.
    abi_check(os.uname().machine == 'amd64' and os.uname().release.startswith('13.'),
              'unqualified FreeBSD stat ABI')
    buf = C.create_string_buffer(512)
    checked(lib.fstat(fd, buf))
    def ns(offset):
        sec, nano = struct.unpack_from('=qq', buf, offset)
        abi_check(0 <= nano < 10**9, 'invalid stat timespec')
        return sec * 10**9 + nano
    x = ns(96)
    try:
        verify('unverified stat layout or concurrent change', atime=(st.st_atime_ns, ns(48)),
               mtime=(st.st_mtime_ns, ns(64)), ctime=(st.st_ctime_ns, ns(80)))
        if not abs(x / 1e9 - st.st_birthtime) < 1e-6:
            raise Mismatch('unverified stat layout', {'birth':(st.st_birthtime, x / 1e9)})
    except Mismatch as exc:
        raise StatABI(str(exc)) from exc
    return x


def flags(st):
    return getattr(st, 'st_flags', 0)


def safe_flags(st):
    # Reject all SF_*, immutable, append-only, nounlink and unknown flags.
    if flags(st) & ~(0x8000 | 0x1000 | 0x0800 | 0x0080 | 1):
        raise Skip('FLAGS') from Mismatch('unsafe flags', {'flags':(flags(st) & 0x9881, flags(st))})


def linux_flags(fd):
    # Linux ZFS FS_IOC_GETFLAGS. Don't silently lose chattr metadata.
    abi_check(struct.calcsize('l') == 8, 'Linux flags ABI requires 64 bits')
    return struct.unpack_from('=I', fcntl.ioctl(fd, 0x80086601, bytes(8)))[0]


def safe_linux(fd):
    if not BSD:
        verify_skip('LINUX_FLAGS', 'unsupported Linux flags', flags=(0, linux_flags(fd)))


def private_copy(fd, directory=False):
    # A 0600 open alone cannot suppress named inherited NFSv4 ACEs.
    # Install a trivial ACL on the *new* inode before writing any bytes.
    mode = 0o700 if directory else 0o600
    if BSD:
        spec = (b'owner@:rw-p--aARWcCos:-------:allow\n'
                b'group@:------a-R-c--s:-------:allow\n'
                b'everyone@:------a-R-c--s:-------:allow\n')
        if directory:
            spec = spec.replace(b'rw-p', b'rwxp')
        ptr = PTR(checked(lib.acl_from_text(spec), True))
        try:
            checked(lib.acl_set_fd_np(fd, ptr, NFS4))
        finally:
            checked(lib.acl_free(ptr))
        verify('cannot restrict copy ACL', acl=(b' '.join(spec.split()), b' '.join(acl(fd).split())))
    else:
        os.fchmod(fd, mode)
    verify('non-private copy stage', mode=(mode, stat.S_IMODE(os.fstat(fd).st_mode)))


def set_flags(fd, want):
    if BSD and flags(os.fstat(fd)) != want:
        verify('unexpected protected flags', protected_flags=(0, flags(os.fstat(fd)) & ~0x9881))
        checked(lib.fchflags(fd, C.c_ulong(want)))
        verify('flag readback', flags=(want, flags(os.fstat(fd))))


def times(st):
    return st.st_atime_ns, st.st_mtime_ns


def restore(fd, st):
    current = os.fstat(fd)
    if times(current) != times(st):
        if BSD:
            born = birth(fd, current)
            if born > st.st_mtime_ns:
                raise Mismatch('restore would lower birthtime', {'birth': (born, st.st_mtime_ns)})
        os.utime(fd, ns=times(st))
        verify('time readback', **stat_pairs(st, os.fstat(fd), 'atime_ns mtime_ns'))
    set_flags(fd, flags(st))


def restore_live(fd, st, samples):
    # Only after our exclusive name was successfully removed. Never fchflags
    # on a live share. ZFS stamps both mtime and ctime on entry changes.
    created, staged, removed = samples
    verify_skip('RACED', 'directory changed', **stat_pairs(created, staged, 'dev ino size mtime_ns ctime_ns'),
                restored_size=(st.st_size, removed.st_size), created_mtime=(created.st_ctime_ns, created.st_mtime_ns),
                removed_mtime=(removed.st_ctime_ns, removed.st_mtime_ns), created_flags=(flags(st), flags(created)),
                staged_flags=(flags(st), flags(staged)), removed_flags=(flags(st), flags(removed)))
    def guard():
        now = os.fstat(fd)
        verify_skip('RACED', 'directory changed', flags=(flags(st), flags(now)),
                    **stat_pairs(removed, now, 'dev ino size atime_ns mtime_ns ctime_ns'))
    if BSD:
        try:
            born = birth(fd, removed)
            if born > st.st_mtime_ns:
                raise Mismatch('restore would lower birthtime', {'birth': (born, st.st_mtime_ns)})
        except ValueError:
            guard()  # distinguish a concurrent change from a bad stat layout
            raise
    guard()
    if times(removed) != times(st):
        os.utime(fd, ns=times(st))
        after = os.fstat(fd)
        verify_skip('RACED', 'directory restore mismatch', flags=(flags(st), flags(after)),
                    **stat_pairs(st, after, 'atime_ns mtime_ns'))


def restore_dir(fd, st, live=None):
    pending = sys.exc_info()[1]
    try:
        if live is None:
            restore(fd, st)
        elif len(live) == 3:
            restore_live(fd, st, live)
        else:
            return  # Incomplete live staging: nothing was restored.
        # The journal must not record DONE ahead of restored times and flags.
        os.fsync(fd)
    except Skip:
        # A race must not mask an earlier failure during staging/close.
        if pending is None:
            raise
    except (OSError, ValueError) as exc:
        raise Reconcile('directory metadata restoration failed: %s' % exc) from exc


@contextmanager
def saved_dirs(fds, dry=False, live=None):
    saved = {}
    with refusal('PARENT_CHECK'):
        for fd in fds:
            st = os.fstat(fd)
            if st.st_ino in saved:
                continue
            safe_flags(st)
            if BSD and birth(fd, st) > st.st_mtime_ns:
                raise Skip('DIR_BIRTHTIME')
            if BSD and live is not None and not flags(st) & UF_ARCHIVE:
                raise Skip('DIR_ARCHIVE_CLEAR')
            saved[st.st_ino] = fd, st
    with ExitStack() as stack:
        if not dry:
            for fd, st in saved.values():
                stack.callback(restore_dir, fd, st, live)
        yield


def metadata(fd):
    st = os.fstat(fd)
    return (st.st_size, st.st_mode, st.st_uid, st.st_gid, times(st), birth(fd, st),
            flags(st), attrs(fd), acl(fd))


def touch_dnode(fd, st, dry, live):
    # CORE futimens lowers a later birth even for an identical mtime,
    # and sets UF_ARCHIVE if clear. Neither change is safe to repair.
    with refusal('DNODE_CHECK'):
        try:
            born, bits = birth(fd, st), flags(st)
        except StatABI:
            # A concurrent stat change is not evidence of an unsupported ABI.
            current = os.fstat(fd)
            verify_skip('CHANGED', 'dnode changed', **stat_pairs(st, current, 'dev ino size atime_ns mtime_ns ctime_ns'))
            raise
        if BSD and born > st.st_mtime_ns:
            raise Skip('BIRTHTIME')
        if BSD and not bits & UF_ARCHIVE:
            raise Skip('ARCHIVE_CLEAR')
        now = os.fstat(fd)
        verify_skip('CHANGED', 'dnode changed', flags=(bits,flags(now)),
                    **stat_pairs(st, now, 'dev ino size atime_ns mtime_ns ctime_ns nlink'))
    if dry:
        return
    try:
        with refusal('DNODE_SET'):
            os.utime(fd, ns=times(st))
    finally:
        # Verify even a failed syscall. Never write flags or retry utime.
        after = os.fstat(fd)
        can_race = live and sys.exc_info()[0] is None
        try:
            after_birth = birth(fd, after)
        except StatABI:
            if can_race:
                current = os.fstat(fd)
                verify_skip('RACED', 'dnode changed during readback',
                            **stat_pairs(after, current, 'dev ino size atime_ns mtime_ns ctime_ns'))
            raise
        try:
            safe_linux(fd)
        except Skip as exc:
            raise Reconcile('dnode Linux flags changed: %s' % exc.__cause__) from exc
        changes = stat_pairs(st, after, 'size mode uid gid nlink atime_ns mtime_ns')
        changes.update(flags=(bits, flags(after)), birth=(born, after_birth))
        if can_race and after_birth == born:
            verify_skip('RACED', 'dnode metadata changed', **changes)
        else:
            verify('dnode metadata changed', **changes)
    with refusal('DNODE_SYNC'):
        os.fsync(fd)


def reset(fd, dry):
    with refusal('SPILL_CHECK'):
        st = os.fstat(fd)
        before = metadata(fd)
        values = before[7]
        keys = sorted(k for k in values if BSD or k.startswith(b'user.'))
        if not keys and not BSD:
            raise Skip('NO_USER_XATTR_OR_NFS4_ACL')
        stable(st, os.fstat(fd))
    if dry:
        return
    # Even a failed syscall may have changed metadata. A skip is safe only
    # after independent readback. ctime alone is expected to advance.
    try:
        with refusal('SPILL_SET'):
            if keys:
                key = min(keys, key=lambda k: len(values[k]))
                set_attr(fd, key, values[key], replace=True)
            else:
                set_acl(fd, fd)
    finally:
        restore(fd, st)
        verify_meta('spill reset altered metadata', before, metadata(fd))
    with refusal('SPILL_SYNC'):
        os.fsync(fd)


def full_hash(fd, size, meter=None):
    h = hashlib.blake2b()
    off = 0
    while off < size:
        data = os.pread(fd, min(1 << 20, size - off), off)
        check(data, 'short hash read')
        h.update(data)
        off += len(data)
        if meter is not None:
            meter[0] += len(data)
            if STOP.is_set():
                raise KeyboardInterrupt
    check(not os.pread(fd, 1, size), 'file grew')
    return h.digest()


def extents(fd, size):
    pos = 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, os.SEEK_DATA)
        except OSError as e:
            if e.errno == errno.ENXIO:
                return
            raise
        end = min(size, os.lseek(fd, start, os.SEEK_HOLE))
        check(pos <= start < end, 'bad extent map')
        yield start, end
        pos = end


def copy_data(src, dst, size):
    os.ftruncate(dst, size)
    for offset, end in extents(src, size):
        while offset < end:
            buf = os.pread(src, min(1 << 20, end - offset), offset)
            check(buf, 'short sparse read')
            n = os.pwrite(dst, buf, offset)
            check(n == len(buf), 'short sparse write')
            offset += n
    os.fsync(dst)
    verify('BLAKE2b mismatch', blake2b=(full_hash(src, size).hex(), full_hash(dst, size).hex()))


def copy_meta(src, dst, info):
    _, mode, uid, gid, timestamp, born, bits, values, _ = info
    os.fchown(dst, uid, gid)
    if BSD:
        # aclmode=restricted rejects chmod on a nontrivial inherited ACL.
        # Install the source ACL directly. Any unmapped mode bit fails below.
        set_acl(src, dst)
        if stat.S_IMODE(os.fstat(dst).st_mode) != stat.S_IMODE(mode):
            os.fchmod(dst, stat.S_IMODE(mode))
    else:
        os.fchmod(dst, stat.S_IMODE(mode))
        for k in attrs(dst).keys() - values.keys():
            if k != b'system.posix_acl_access':
                raise Mismatch('unexpected inherited attribute', {'attrs':(None,k)})
            os.removexattr(dst, k)
    for key, value in values.items():
        set_attr(dst, key, value)
    if BSD:
        os.utime(dst, ns=(timestamp[0], born))
    os.utime(dst, ns=timestamp)
    set_flags(dst, bits)
    os.fsync(dst)
    after = metadata(dst)
    verify_meta('copy metadata mismatch', info, after)


def temp():
    return PREFIX + secrets.token_hex(16).encode()


def remove_owned(parent, name, st):
    try:
        verify('refusing foreign temp', **stat_pairs(st, os.lstat(name, dir_fd=parent), 'dev ino'))
        os.unlink(name, dir_fd=parent)
    except (ValueError, OSError) as exc:
        raise Reconcile('stage cleanup failed: %s' % error_reason(exc)) from exc


@contextmanager
def stage(parent, live=None):
    name = temp()
    with opened(parent, name, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_RDWR) as fd:
        try:
            st = os.fstat(fd)
        except OSError as exc:
            raise Reconcile('cannot identify new stage') from exc
        token = [name]
        try:
            if live is not None:
                live.append(os.fstat(parent))
            with refusal('STAGE_PRIVATE'):
                verify('unsafe temp', uid=(os.geteuid(), st.st_uid), regular=(True, stat.S_ISREG(st.st_mode)),
                       nlink=(1, st.st_nlink), dev=(os.fstat(parent).st_dev, st.st_dev))
                private_copy(fd)
                now = os.fstat(fd)
                verify('stage identity changed', **stat_pairs(st, now, 'dev ino nlink uid'))
            yield fd, token
        finally:
            if token:
                if live is None:
                    remove_owned(parent, name, st)
                else:
                    try:
                        live.append(os.fstat(parent))
                    finally:
                        remove_owned(parent, name, st)
                    live.append(os.fstat(parent))


def link_stage(srcdir, src, parent, st, stack):
    name = temp()
    os.link(src, name, src_dir_fd=srcdir, dst_dir_fd=parent, follow_symlinks=False)
    token = [name]
    def cleanup():
        if token:
            remove_owned(parent, name, st)
    stack.callback(cleanup)
    verify('link stage mismatch', **stat_pairs(st, os.lstat(name, dir_fd=parent), 'dev ino'))
    return token


def publish(parent, token, name, expected):
    verify('stage changed', **stat_pairs(expected, os.lstat(token[0], dir_fd=parent), 'dev ino'))
    os.replace(token[0], name, src_dir_fd=parent, dst_dir_fd=parent)
    token.clear()


def recheck(pairs, original):
    for parent, name in pairs:
        stable(original, os.lstat(name, dir_fd=parent))


def replace_file(src, pairs, original, info):
    parent = pairs[0][0]
    with saved_dirs(p for p, _ in pairs), ExitStack() as links:
        with refusal('PREPARE'):
            dst, first = links.enter_context(stage(parent))
            try:
                copy_data(src, dst, original.st_size)
            except ValueError:
                # A writer can change the input during the sparse walk or hash.
                # Classify as CHANGED only with independent stat evidence.
                stable(original, os.fstat(src))
                raise
            stable(original, os.fstat(src))
            with refusal('COPY_METADATA'):
                copy_meta(src, dst, info)
            new = os.fstat(dst)
            # Reserve all links before changing any original directory entry.
            stages = [first] + [link_stage(parent, first[0], p, new, links) for p, _ in pairs[1:]]
            verify_meta('staged links changed metadata', info, metadata(dst), len(pairs), os.fstat(dst).st_nlink)
            recheck(pairs, original)
            stable(original, os.fstat(src))
        for i, ((p, name), token) in enumerate(zip(pairs, stages)):
            try:
                # Replacing a link changes old inode ctime and link count.
                now = os.fstat(src)
                verify('lost original link', nlink=(len(pairs)-i, now.st_nlink),
                       **stat_pairs(original, now, 'size mtime_ns'),
                       **stat_pairs(original, os.lstat(name, dir_fd=p), 'dev ino'))
                if i == 0:
                    stable(original, os.fstat(src))
                publish(p, token, name, new)
            except BaseException:
                # A failed rename leaves this original link as a rollback anchor.
                verify('rollback anchor changed', **stat_pairs(original, os.lstat(name, dir_fd=p), 'dev ino'))
                for prior, oldname in reversed(pairs[:i]):
                    backup = link_stage(p, name, prior, original, links)
                    verify('rollback target changed', **stat_pairs(new, os.lstat(oldname, dir_fd=prior), 'dev ino'))
                    publish(prior, backup, oldname, original)
                raise
        for p, name in pairs:
            verify('published link mismatch', **stat_pairs(new, os.lstat(name, dir_fd=p), 'dev ino'))
            os.fsync(p)
        verify_meta('post-rename mismatch', info, metadata(dst), len(pairs), os.fstat(dst).st_nlink)


def rewrite(src, pairs, original, native, dry, allow_lower=False):
    lower = False
    with refusal('REWRITE_CHECK'):
        info = metadata(src)
        if BSD:
            if len(pairs) > 1 and info[6] & UF_READONLY:
                raise Skip('READONLY_LINKS')
            # ZFS stores its NFSv4 ACL separately, not as a system EA.
            with refusal('SYSTEM_EXTATTR_CHECK'):
                if extnames(src, SYSTEM):
                    raise Skip('SYSTEM_EXTATTR')
            if not native:
                # CORE link and rename set the archive bit on the staged inode.
                if not info[6] & UF_ARCHIVE:
                    raise Skip('ARCHIVE_CLEAR')
                lower = info[5] > original.st_mtime_ns
                if lower and not allow_lower:
                    raise Skip('BIRTHTIME')
                if lower:
                    info = info[:5] + (original.st_mtime_ns,) + info[6:]
                if info[5] > time.time_ns():
                    raise Skip('FUTURE_BIRTHTIME')
                if info[1] & 0o7000:
                    raise Skip('SPECIAL_MODE')
        recheck(pairs, original)
    if not native:
        if dry:
            with saved_dirs((p for p, _ in pairs), dry=True):
                pass
        else:
            replace_file(src, pairs, original, info)
        return lower
    if dry:
        return False
    with refusal('NATIVE_CHECK'):
        before = full_hash(src, original.st_size)
        recheck(pairs, original)
    # A relative filename from the pinned parent, never an untrusted absolute path.
    parent, name = pairs[0]
    subprocess.run(['zfs', 'rewrite', b'./' + name], env=ma.ENV, stdin=subprocess.DEVNULL,
                   cwd='/dev/fd/%d' % parent if BSD else '/proc/self/fd/%d' % parent,
                   pass_fds=(parent,), check=True, start_new_session=True)
    verify_meta('in-place rewrite mismatch', info, metadata(src),
                blake2b=(before.hex(), full_hash(src, original.st_size).hex()))
    for p, n in pairs:
        verify('rewrite link changed', **stat_pairs(original, os.lstat(n, dir_fd=p), 'dev ino'))


def zap_object(it, oid, classes):
    """Consume exactly one object through its pointer-list terminator."""
    fields = next(it).split(None, 8)
    check(int(fields[0]) == oid and fields[8].strip() == b'ZFS directory', 'wrong zdb object')
    obj = ma.Object(oid, 'directory', int(fields[5]), int(fields[6]))
    tree = ma.BlockTree(obj, int(fields[1]), int(fields[2]), int(fields[3]), float(fields[7]))
    limit = False
    for line in it:
        check(line.split() != ma.HEADER and not line.startswith(b'Dataset '), 'ambiguous ZAP detail')
        m = ma.MAXBLKID_RE.fullmatch(line)
        if m:
            check(not limit, 'duplicate maxblkid')
            tree.set_limit(int(m[1]))
            limit = True
        if line == b'Indirect blocks:\n':
            break
    else:
        raise ValueError('missing ZAP pointer list')
    check(limit, 'missing maxblkid')
    physical = Counter()
    for line in it:
        if not line.strip():
            break
        m = ma.BLOCK.fullmatch(line.rstrip(b'\n'))
        check(m, 'invalid ZAP pointer')
        level = int(m[2])
        if tree.add(int(m[1], 16), level, m[3]):
            primary, extra, _ = ma.pointers(m[3], level, oid)
            check(all(v in classes for v in (primary,) + extra), 'unknown ZAP vdev')
            cls = classes[primary]
            check(cls in ('raidz', 'special'), 'unexpected ZAP class')
            physical[cls + ('_indirect' if level else '_l0')] += 1
    else:
        raise ValueError('truncated ZAP')
    tree.finish(None)
    return physical, tree.leaf_fill


def zap_trees(lines, ds, oids, classes):
    def bounded():
        for line in lines:
            check(len(line) <= LIMIT and line.endswith(b'\n'), 'truncated or oversize ZAP record')
            yield line
    it = bounded()
    check(next(it).startswith(b'Dataset ' + os.fsencode(ds) + b' [ZPL],'), 'unexpected zdb dataset')
    result = {}
    for line in it:
        if not line.strip() or (result and re.fullmatch(
                rb'\s*segment \[[a-fA-F0-9]+, [a-fA-F0-9]+\) size\s+[0-9]+\s*', line)):
            continue
        check(line.split() == ma.HEADER and len(result) < len(oids), 'unexpected ZAP framing')
        oid = oids[len(result)]
        check(oid not in result, 'duplicate ZAP request')
        result[oid] = zap_object(it, oid, classes)
    check(result and len(result) == len(oids), 'missing ZAP object')
    return result


def zap_tree(lines, ds, oid, classes):
    return zap_trees(lines, ds, [oid], classes)[oid]


def live_zaps(fs, oids):
    isolated = dict(env=ma.ENV, stdin=subprocess.DEVNULL, start_new_session=True)
    subprocess.run(['zpool', 'sync', fs.pool], check=True, **isolated)
    cmd = ['zdb', '-Pdddddbbbbbb', *fs.zflags, fs.ds, *map(str, oids)]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, **isolated) as child:
        try:
            result = zap_trees(iter(lambda: child.stdout.readline(LIMIT + 1), b''), fs.ds, oids, fs.classes)
            check(child.wait() == 0, 'ZAP verification zdb failed')
        finally:
            if child.poll() is None:
                child.kill()
    return result


def live_zap(fs, op):
    return live_zaps(fs, [op['oid']])[op['oid']]


ZDB_ERRORS = (OSError, ValueError, subprocess.SubprocessError, StopIteration, IndexError, KeyError, OverflowError)
FACTORS = (16, 32, 64)


def sample_fat(fd, count):
    with refusal('DIR_STAGE'):
        for _ in range(count):
            with stage(fd):
                pass
        os.fsync(fd)


def relocated(fs, oid, placement, leaves):
    print('ZAP', fs.ds, oid, 'leaves', leaves, dict(placement), flush=True)
    return not (placement['raidz_l0'] or placement['raidz_indirect'])


def touch_dir(fd, op, fs, args):
    fat = op['zap'] == 'fat'
    if fat and args.fat_zap != 'random':
        raise Skip('FAT_DISABLED')
    live = [] if not fat and getattr(args, 'allow_live_micro', False) else None
    with saved_dirs([fd], dry=not args.apply, live=live):
        if not args.apply:
            return
        if not fat:
            with refusal('DIR_STAGE'), stage(fd, live):
                pass
            return
        leaves = max(2, op['blocks'])
        for factor in FACTORS:
            sample_fat(fd, factor * leaves)
            try:
                placement, leaves = live_zap(fs, op)
            except ZDB_ERRORS as exc:
                raise Skip('ZDB_UNVERIFIED') from exc
            if relocated(fs, op['oid'], placement, leaves):
                return
        raise Skip('FAT_EXHAUSTED')


class Filesystem:
    def __init__(self, stack, key, guid, cache, pools):
        self.ds, snap = target(key)
        self.pool = self.ds.partition('/')[0]
        mount, (found, actual, snapshot) = ma.snapshot(self.ds, snap)
        check(found == key and actual == guid, 'snapshot identity mismatch')
        self.live = stack.enter_context(ma.directory(mount))
        self.snap = stack.enter_context(ma.directory(snapshot))
        fcntl.flock(self.live, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.dev = os.fstat(self.live).st_dev
        self.sdev = os.fstat(self.snap).st_dev
        check(ma.source(mount, self.live) == self.ds and ma.source(snapshot, self.snap) == key and
              self.dev != self.sdev and os.fstatvfs(self.snap).f_flag & os.ST_RDONLY,
              'mount source mismatch')
        check(prop(key, 'guid') == guid, 'snapshot changed during mount validation')
        if self.pool not in pools:
            flags, config = ma.configuration(self.pool, cache)
            pools[self.pool] = (flags, ma.vdevs(config, ma.capture('zpool', 'status', '-g', self.pool)))
        self.zflags, self.classes = pools[self.pool]
        check(prop(self.pool, 'health', 'zpool') == 'ONLINE', 'pool not ONLINE')
        check(prop(self.ds, 'atime') == 'off', 'require atime=off (even scanning can change times)')
        check(prop(self.ds, 'xattr') == 'sa', 'require xattr=sa')
        if BSD:
            check(prop(self.ds, 'acltype') == 'nfsv4', 'require NFSv4 ACLs')


def prop(ds, name, tool='zfs'):
    return ma.capture(tool, 'get', '-Hp', '-o', 'value', name, ds)


def space(fs, costs, limit):
    total = sum(costs.values())
    print('Pending rewrite bytes:', total, 'estimated replication resend bytes:', total,
          'old blocks can remain ~4 weeks in daily snapshots; run cap:', limit, flush=True)
    pools = Counter()
    blocked = {}
    for name, amount in costs.items():
        ds = fs[name].ds
        pools[fs[name].pool] += amount
        available = int(prop(ds, 'available'))
        print(ds, 'available', available, 'pending', amount)
        if available < (min(limit, amount) * 12 + 9) // 10:
            blocked[name] = 'DATASET_SPACE'
    for pool, amount in pools.items():
        available = min(int(prop(pool, 'available')), int(prop(pool, 'free', 'zpool')))
        print(pool, 'available', available, 'pending', amount)
        if available < (min(limit, amount) * 12 + 9) // 10:
            for name in costs:
                if fs[name].pool == pool:
                    blocked.setdefault(name, 'POOL_SPACE')
    return blocked


@contextmanager
def descend(root, rel, dev):
    fd = os.dup(root)
    try:
        if rel and rel != b'.':
            for part in rel.split(b'/'):
                child = os.open(part, DIR, dir_fd=fd)
                os.close(fd)
                fd = child
                verify_skip('CHANGED', 'mount changed', dev=(dev, os.fstat(fd).st_dev))
        yield fd
    finally:
        os.close(fd)


def scan_directory(fs, rel):
    found = False
    with descend(fs.live, rel, fs.dev) as parent, os.scandir(parent) as entries:
        for e in entries:
            ename = e.name
            if ename.startswith('.') and os.fsencode(ename).lower().startswith(PREFIX):
                print('STRAY', fs.ds, repr(rel), repr(ename), file=sys.stderr, flush=True)
                found = True
    return found


def compare(a, b, fs, op, root=False):
    is_dir = directory_op(op)
    kind = stat.S_ISDIR if is_dir else stat.S_ISREG
    extra = {} if is_dir else dict(nlink=(len(op['paths']), a.st_nlink),
                                   snapshot_nlink=(len(op['paths']), b.st_nlink))
    if not root:
        extra['snapshot_ino'] = op['oid'], b.st_ino
    verify_skip('CHANGED', 'audit identity mismatch', dev=(fs.dev, a.st_dev), snapshot_dev=(fs.sdev, b.st_dev),
                kind=(True, kind(a.st_mode)), snapshot_kind=(True, kind(b.st_mode)), ino=(op['oid'], a.st_ino),
                size=(op['size'], a.st_size), snapshot_size=(op['size'], b.st_size),
                **stat_pairs(b, a, 'mtime_ns ctime_ns'), **extra)
    safe_flags(a)


LOCKS = [threading.RLock() for _ in range(257)]
MISSING = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EXDEV, errno.ESTALE)


@contextmanager
def pinned(op, fs, native):
    names = validate(op, [op['snapshot']])
    folder = directory_op(op)
    pairs = []
    with ExitStack() as stack:
        try:
            old = []
            for raw in names:
                rel, _, leaf = raw.rpartition(b'/')
                p = stack.enter_context(descend(fs.live, rel, fs.dev))
                s = stack.enter_context(descend(fs.snap, rel, fs.sdev))
                st = os.lstat(leaf, dir_fd=p)
                snap = os.lstat(leaf, dir_fd=s)
                compare(st, snap, fs, op, raw == b'.')
                pairs.append((p, leaf))
                old.append(st)
            fd = stack.enter_context(opened(pairs[0][0], pairs[0][1], DIR if folder else READ))
            # Stripe by actual directory, not spelling (case folding / aliases).
            ids = {os.fstat(p).st_ino % len(LOCKS) for p, _ in pairs}
            if folder:
                ids.add(os.fstat(fd).st_ino % len(LOCKS))
            for key in sorted(ids):
                stack.enter_context(LOCKS[key])
            safe_linux(fd)
            if not BSD and not native and op['op'] == 'REWRITE':
                for parent, _ in pairs:
                    safe_linux(parent)
            stable(old[0], os.fstat(fd))
            recheck(pairs, old[0])
        except StatABI as exc:
            raise Skip('OPEN_STAT_ABI') from exc
        except OSError as exc:
            if exc.errno in MISSING:
                raise Skip('CHANGED') from exc
            raise Skip('OPEN_' + errno.errorcode.get(exc.errno, 'ERROR')) from exc
        yield fd, pairs, old[0]


def execute(op, fs, native, args):
    with pinned(op, fs, native) as (fd, pairs, original):
        if op['op'] == 'DNODE_TOUCH':
            touch_dnode(fd, original, not args.apply, args.allow_live_micro)
        elif op['op'] == 'DIR_TOUCH':
            touch_dir(fd, op, fs, args)
        elif op['op'] == 'SPILL_TOUCH':
            reset(fd, not args.apply)
        else:
            if not BSD and not native and not args.allow_linux_new_birthtime:
                raise Skip('LINUX_NEW_BIRTHTIME_NOT_ACKNOWLEDGED')
            if op['snapshot'] in args.blocked:
                raise Skip(args.blocked[op['snapshot']])
            return rewrite(fd, pairs, original, native, not args.apply, args.allow_birthtime_to_mtime)
        if args.apply and op['op'] == 'DIR_TOUCH':
            with refusal('DIR_SYNC'):
                os.fsync(fd)


def load(root, args):
    with regular(root, 'manifest.json') as f:
        raw = f.read(LIMIT + 1)
        check(len(raw) <= LIMIT, 'manifest too large')
    key = digest(raw)
    check((not args.apply and args.expect_sha256 is None) or args.expect_sha256 == key,
          'supply matching --expect-sha256')
    manifest = json.loads(raw)
    check(dump(manifest) == raw and manifest['version'] == 1, 'unrecognized manifest')
    for name in manifest['snapshots']:
        target(name)
    check(set(manifest['snapshots']) == manifest['guids'].keys(), 'missing snapshot GUID')
    return key, manifest


_CLASS_INDEX = {c: i for i, c in enumerate(CLASSES)}
_REWRITE_PHASE = _CLASS_INDEX['REWRITE']


def spool(db, root, manifest, live_micro=False, select=None):
    # Work from a private copy of precisely the hashed bytes, not a second
    # open of the operator's potentially shared plan. No external sorts.
    db.executescript('''
        PRAGMA cache_size=-32768;
        CREATE TABLE jobs(id INTEGER PRIMARY KEY, raw BLOB, phase INTEGER, cost INTEGER,
                          target TEXT, result TEXT, oid INTEGER, fat INTEGER, UNIQUE(target,oid));
        CREATE TABLE dirs(target TEXT, rel BLOB, PRIMARY KEY(target,rel)) WITHOUT ROWID;
    ''')
    counts = Counter()
    h = hashlib.sha256()
    total = n = 0
    last_dnode = {}
    targets = set(manifest['snapshots'])
    cur = db.cursor()
    batch = []
    insert_sql = 'INSERT INTO jobs VALUES(?,?,?,?,?,NULL,?,?)'
    with regular(root, 'ops.jsonl') as f:
        for n, raw in enumerate(lines(f, h), 1):
            if STOP.is_set():
                raise KeyboardInterrupt
            op = _loads_canonical(raw)
            if dump(op) != raw:
                raise ValueError('noncanonical op')
            validate(op, targets)
            kind = op['op']
            snap = op['snapshot']
            oid = op['oid']
            if kind == 'DNODE_TOUCH':
                block = oid >> 5
                check(block > last_dnode.get(snap, -1), 'duplicate or unordered DNODE_TOUCH')
                last_dnode[snap] = block
            if live_micro and not live_allowed(op):
                raise ValueError('--allow-live-micro requires exclusively micro DIR_TOUCH and/or DNODE_TOUCH')
            phase = _CLASS_INDEX[kind]
            cost = op['size'] if kind == 'REWRITE' else 0
            stored = raw if (select is None or select(kind, n)) else None
            batch.append((n, stored, phase, cost, snap, oid, op['zap'] == 'fat'))
            if len(batch) >= 4096:
                cur.executemany(insert_sql, batch)
                batch.clear()
            counts[kind] += 1
            total += cost
    if batch:
        cur.executemany(insert_sql, batch)
        batch.clear()
    check(h.hexdigest() == manifest['sha256'] and n == manifest['ops'] and
          dict(counts) == manifest['counts'] and total == manifest['rewrite_bytes'], 'plan mismatch')
    db.commit()


COMPLETE = ('DONE', 'RECONCILED_DONE')
_J_NONE, _J_BEGIN, _J_DONE, _J_ERROR, _J_RECONCILED, _J_SKIP, _J_OTHER = range(7)


def _journal_code(res):
    if res is None:
        return _J_NONE
    if res == 'BEGIN':
        return _J_BEGIN
    if res == 'DONE':
        return _J_DONE
    if res == 'ERROR':
        return _J_ERROR
    if res == 'RECONCILED_DONE':
        return _J_RECONCILED
    return _J_SKIP if res.startswith('SKIP:') else _J_OTHER


def journal(stack, root, key, db, act, existing=False):
    try:
        fd = stack.enter_context(opened(root, 'journal.jsonl', READ if not act else
                                       os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK))
    except FileNotFoundError:
        check(not existing, 'no journal to reconcile')
        if not act:
            return None
        fd = stack.enter_context(opened(root, 'journal.jsonl', os.O_CREAT | os.O_EXCL |
                                       os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW))
        os.fsync(root)
    st = os.fstat(fd)
    check(st.st_uid == os.geteuid() and stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and
          not st.st_mode & 0o027 and st.st_dev == os.fstat(root).st_dev, 'unsafe journal')
    cur = db.cursor()
    states = None
    dense = False
    max_id = 0
    updates = {}
    update_sql = 'UPDATE jobs SET result=? WHERE id=?'
    with open(fd, 'rb', closefd=False, buffering=1 << 20) as f:
        for raw in lines(f):
            if states is None:
                max_id, total_jobs = cur.execute('SELECT COALESCE(MAX(id), 0), COUNT(*) FROM jobs').fetchone()
                dense = 0 <= max_id <= total_jobs * 2 + 1024
                if dense:
                    states = bytearray([0xFF]) * (max_id + 1)
                    for jid, res, phase in cur.execute('SELECT id,result,phase FROM jobs'):
                        states[jid] = (_journal_code(res) << 2) | phase
                else:
                    states = {jid: (_journal_code(res) << 2) | phase
                              for jid, res, phase in cur.execute('SELECT id,result,phase FROM jobs')}
            rec = _loads_canonical(raw)
            check(dump(rec) == raw and rec['manifest'] == key and isinstance(rec['events'], list)
                  and rec['events'], 'wrong journal')
            for event in rec['events']:
                if not isinstance(event, list) or len(event) != 2:
                    raise ValueError('invalid event')
                n, result = event
                if type(n) is not int or not isinstance(result, str):
                    raise ValueError('invalid event')
                if dense:
                    if n < 0 or n > max_id:
                        raise TypeError('cannot unpack non-iterable NoneType object')
                    packed = states[n]
                    if packed == 0xFF:
                        raise TypeError('cannot unpack non-iterable NoneType object')
                else:
                    packed = states.get(n)
                    if packed is None:
                        raise TypeError('cannot unpack non-iterable NoneType object')
                old_s = packed >> 2
                phase = packed & 3
                if result == 'BEGIN':
                    if old_s != _J_NONE and old_s != _J_SKIP:
                        raise ValueError('invalid journal transition')
                    new_s = _J_BEGIN
                elif old_s == _J_BEGIN:
                    if result == 'DONE':
                        new_s = _J_DONE
                    elif result == 'ERROR':
                        new_s = _J_ERROR
                    elif result.startswith('SKIP:'):
                        new_s = _J_SKIP
                    elif result == 'RECONCILED_DONE' and phase == _REWRITE_PHASE:
                        new_s = _J_RECONCILED
                    else:
                        raise ValueError('invalid journal transition')
                elif result == 'RECONCILED_DONE' and old_s == _J_ERROR and phase == _REWRITE_PHASE:
                    new_s = _J_RECONCILED
                else:
                    raise ValueError('invalid journal transition')
                states[n] = (new_s << 2) | phase
                updates[n] = result
                if len(updates) >= 16384:
                    cur.executemany(update_sql, ((r, i) for i, r in updates.items()))
                    updates.clear()
    if updates:
        cur.executemany(update_sql, ((r, i) for i, r in updates.items()))
        updates.clear()
    db.commit()
    def append(events, reasons=None):
        record = dict(manifest=key, events=events)
        if reasons:
            record['reasons'] = reasons
        raw = dump(record)
        check(len(raw) <= LIMIT, 'oversize journal batch')
        check(os.write(fd, raw) == len(raw), 'short journal write')
        os.fsync(fd)
    return append if act else None


def preflight(db, filesystems, args):
    recovering = getattr(args, 'mode', None) == 'reconcile'
    costs = Counter()
    ins = db.cursor()
    seen = set()
    for name, raw, cost, result in db.execute('SELECT target,raw,cost,result FROM jobs ORDER BY id'):
        if STOP.is_set():
            raise KeyboardInterrupt
        op = _loads_canonical(raw)
        if cost and result not in COMPLETE:
            costs[name] += cost
        is_dir = directory_op(op)
        for rawname in op['paths']:
            p = path(rawname)
            rel = p if is_dir else (p.rpartition(b'/')[0] or b'.')
            key_dir = (name, rel)
            if key_dir in seen:
                continue
            if len(seen) >= 16384:
                seen.clear()
            seen.add(key_dir)
            if ins.execute('INSERT OR IGNORE INTO dirs VALUES(?,?)', key_dir).rowcount:
                try:
                    if scan_directory(filesystems[name], rel) and (recovering or getattr(args, 'apply', False)):
                        raise ValueError('stray .metafix-* entry; reconcile before apply')
                except Skip:
                    if recovering:
                        raise
                    continue
                except OSError as exc:
                    if recovering or exc.errno not in MISSING:
                        raise
    db.commit()
    if recovering:
        return {}
    check(not db.execute("SELECT id FROM jobs WHERE result IN ('BEGIN','ERROR') LIMIT 1").fetchone(),
          'incomplete or failed op; inspect journal and reconcile before resuming')
    return space(filesystems, costs, args.max_bytes)


def error_reason(exc):
    if isinstance(exc, Skip) and isinstance(exc.__cause__, Mismatch):
        return str(exc.__cause__)
    if isinstance(exc, Mismatch):
        return str(exc)
    return ascii(exc)[:6000]


def skip_slot(slot, exc):
    slot[1] = 'SKIP:' + str(exc)
    cause = exc.__cause__
    if isinstance(cause, (Mismatch, StatABI)):
        slot.append(str(cause))
    if (str(exc) == 'ZDB_UNVERIFIED' or isinstance(cause, StatABI) or
            getattr(cause, 'errno', None) in SYSTEM_ERRORS):
        slot.append('STOP')


def fat_batch(items, fs, exhausted=0):
    # The worker queue is drained. A single thread pins the directories and
    # samples serially; reentrant stripes allow siblings and hash collisions.
    check(1 <= len(items) <= 64 and len({op['snapshot'] for _, op in items}) == 1 and
          len({op['oid'] for _, op in items}) == len(items) and
          all(op['op'] == 'DIR_TOUCH' and op['zap'] == 'fat' for _, op in items), 'unsafe fat batch')
    slots = [[op, None] for _, op in items]
    state = {}

    def abort():
        for slot in slots:
            if not slot[1]:
                slot[1] = 'SKIP:FAT_ABORTED'
        return slots

    def verify(pending, final):
        if STOP.is_set():
            return False
        try:
            results = live_zaps(fs, [slot[0]['oid'] for slot in pending])
        except ZDB_ERRORS as exc:
            for slot in pending:
                slot[1:] = ['SKIP:ZDB_UNVERIFIED', 'STOP']
            print('ZAP verification failed:', repr(exc), file=sys.stderr)
            return False
        for slot in pending:
            oid = slot[0]['oid']
            placement, leaves = results[oid]
            if relocated(fs, oid, placement, leaves):
                slot[1] = 'DONE'
            elif final:
                slot[1] = 'SKIP:FAT_EXHAUSTED'
            else:
                state[oid] = (*state[oid][:3], leaves)
        return True

    with ExitStack() as held:
        for factor in FACTORS:
            final = factor == FACTORS[-1]
            pending = []
            for slot in slots:
                if STOP.is_set():
                    return abort()
                if slot[1]:
                    if final:
                        exhausted = 0
                    continue
                op = slot[0]
                oid = op['oid']
                try:
                    if oid not in state:
                        fd, pairs, st = held.enter_context(pinned(op, fs, False))
                        leaves = max(2, op['blocks'])
                    else:
                        fd, pairs, st, leaves = state[oid]
                        with refusal('DIR_CHECK'):
                            recheck(pairs, st)
                            stable(st, os.fstat(fd))
                            safe_linux(fd)
                    # Restore before touching the next directory, even on
                    # failure. Growth must not compound the attempt budget.
                    with saved_dirs([fd]):
                        sample_fat(fd, factor * min(leaves, max(2, op['blocks'])))
                    state[oid] = fd, pairs, os.fstat(fd), leaves
                    if not final:
                        pending.append(slot)
                except Skip as exc:
                    skip_slot(slot, exc)
                except BaseException as exc:
                    slot[1:] = ['ERROR', error_reason(exc)]
                if slot[1] == 'ERROR' or 'STOP' in slot[2:]:
                    return abort()
                # Only the last round can exhaust a tree. Verify it before
                # sampling the next one, carrying the preceding batch's run.
                if final:
                    if not slot[1] and not verify([slot], True):
                        return abort()
                    exhausted = exhausted + 1 if slot[1] == 'SKIP:FAT_EXHAUSTED' else 0
                    if exhausted >= 3:
                        return abort()
            if not pending:
                break
            if not verify(pending, False):
                return abort()
    return slots


class Workers:
    """At most one bounded batch in flight. SIGINT only sets a stop flag."""
    def __init__(self, jobs, fn):
        import queue
        self.q = queue.Queue(maxsize=jobs)
        self.threads = []
        self.fn = fn
        self.shutdown = threading.Event()
        self.fatal = []
        self.empty = queue.Empty
        try:
            for _ in range(jobs):
                t = threading.Thread(target=self.loop, daemon=True)
                self.threads.append(t)
                t.start()
        except BaseException:
            self.close()
            raise

    def loop(self):
        try:
            while not self.shutdown.is_set():
                try:
                    slot = self.q.get(timeout=0.1)
                except self.empty:
                    continue
                try:
                    if self.fn(slot[0]):
                        slot.append('birthtime_to_mtime')
                    slot[1] = 'DONE'
                except Skip as exc:
                    skip_slot(slot, exc)
                except BaseException as exc:
                    slot[1:] = ['ERROR', error_reason(exc)]
                finally:
                    self.q.task_done()
        except BaseException as exc:
            self.fatal.append(exc)

    def batch(self, items):
        slots = [[op, None] for _, op in items]
        for slot in slots:
            self.q.put_nowait(slot)
        # A dead worker must not hang join() or produce false completion.
        with self.q.all_tasks_done:
            while self.q.unfinished_tasks:
                check(not self.fatal and all(t.is_alive() for t in self.threads), 'worker exited')
                self.q.all_tasks_done.wait(0.25)
        check(not self.fatal and all(s[1] for s in slots), 'missing worker result')
        return slots

    def close(self):
        self.shutdown.set()
        for t in self.threads:
            if t.ident is not None:
                t.join()
        check(not self.fatal, 'worker infrastructure failure')


def job_groups(db, batch_size):
    query = 'SELECT id,raw,cost,result,target FROM jobs WHERE phase=?'
    for phase, kind in enumerate(CLASSES):
        if batch_size > 1 and kind == 'DIR_TOUCH':
            yield phase, False, db.execute(query + ' AND fat=0 ORDER BY id', (phase,))
            rows = db.execute(query + ' AND fat=1 ORDER BY id', (phase,))
            for _, group in itertools.groupby(rows, lambda row: row[4]):
                yield phase, True, group
        else:
            yield phase, False, db.execute(query + ' ORDER BY id', (phase,))


def perform(db, fs, args, append, native, counts):
    used = exhausted = 0
    impact = Counter()
    impact_sql = 'INSERT INTO impact VALUES(?,?,?,?) ON CONFLICT(ds,top,result) DO UPDATE SET n=n+excluded.n'
    if not append:
        db.execute('CREATE TABLE impact(ds TEXT,top TEXT,result TEXT,n INTEGER, '
                   'PRIMARY KEY(ds,top,result)) WITHOUT ROWID')

    def flush_impact():
        if impact:
            db.executemany(impact_sql, ((ds, top, res, n) for (ds, top, res), n in impact.items()))
            impact.clear()

    def record(op, result):
        counts[result] += 1
        if not append:
            raw = path(op['paths'][0])
            slash = raw.find(b'/')
            top = raw[:slash] if slash >= 0 else (raw if directory_op(op) else b'.')
            impact[(target(op['snapshot'])[0], ma.esc(top), result)] += 1
            if len(impact) >= 4096:
                flush_impact()

    workers = Workers(args.jobs, lambda op: execute(op, fs[op['snapshot']], native, args))
    try:
        # Directory ctimes change when replacing files. Drain directories first.
        batch_size = getattr(args, 'fat_batch', 1) if append else 1
        check(batch_size == 1 or (args.fat_zap == 'random' and not getattr(args, 'allow_live_micro', False)),
              'grouped fat sampling not enabled')
        for phase, grouped, rows in job_groups(db, batch_size):
            if STOP.is_set():
                break
            while not STOP.is_set():
                batch = []
                for n, raw, cost, previous, _ in rows:
                    if previous in COMPLETE:
                        record(_loads_canonical(raw), CLASSES[phase] + ':RESUMED')
                    elif cost + used > args.max_bytes:
                        record(_loads_canonical(raw), 'REWRITE:BUDGET')
                    else:
                        batch.append((n, _loads_canonical(raw)))
                        used += cost
                        if (not grouped and append and batch[-1][1]['op'] == 'DIR_TOUCH' and
                                batch[-1][1]['zap'] == 'fat' and args.fat_zap == 'random'):
                            break
                    if len(batch) == (batch_size if grouped else args.jobs) or STOP.is_set():
                        break
                if not batch or STOP.is_set():
                    break
                if append:
                    append([[n, 'BEGIN'] for n, op in batch])
                slots = fat_batch(batch, fs[batch[0][1]['snapshot']], exhausted) if grouped else workers.batch(batch)
                tripped = False
                if append:
                    outcomes = [[n, slot[1]] for (n, _), slot in zip(batch, slots)]
                    reasons = {str(n):slot[2] for (n, _), slot in zip(batch, slots)
                               if slot[1] != 'DONE' and len(slot) > 2 and slot[2] != 'STOP'}
                    if reasons:
                        append(outcomes, reasons)
                    else:
                        append(outcomes)
                for (n, op), slot in zip(batch, slots):
                    result = slot[1]
                    exhausted = exhausted + 1 if result == 'SKIP:FAT_EXHAUSTED' else 0
                    tripped |= exhausted >= 3
                    if not append and result.startswith('SKIP:'):
                        result = 'WOULD_' + result
                    if result != 'DONE':
                        print('op', n, op['snapshot'], op['oid'], result, *slot[2:], file=sys.stderr)
                        if append and str(n) in reasons and hasattr(args, 'diagnose'):
                            args.diagnose(n, result, reasons[str(n)])
                    else:
                        if op['op'] == 'REWRITE':
                            counts['rewrite_bytes'] += op['size']
                        for metric in slot[2:]:
                            record(op, metric)
                        if not append:
                            result = 'WOULD_DO'
                    record(op, op['op'] + ':' + result)
                check(not any(s[1] == 'ERROR' for s in slots), 'operation failed')
                check(not tripped and not any('STOP' in s[2:] for s in slots),
                      'circuit breaker: inspect skips and pool health before resuming')
    finally:
        workers.close()
    if not append:
        flush_impact()
        for ds, top, result, n in db.execute('SELECT * FROM impact ORDER BY ds,top,result'):
            print('PRECHECK', dump(dict(dataset=ds, top=top, result=result, count=n)).decode().strip())


def proof_birth(fd, info):
    if BSD:
        check(type(info[5]) is int, 'birth unavailable')
        return info[5]
    # Linux statx UAPI: AT_EMPTY_PATH, STATX_INO | STATX_BTIME. Never
    # infer equality from the two None placeholders in metadata().
    if not hasattr(lib, 'statx'):
        raise ValueError('birth unavailable: no statx')
    buf = C.create_string_buffer(256)
    checked(lib.statx(fd, b'', 0x1000, 0x900, buf))
    mask, = struct.unpack_from('=I', buf)
    ino, = struct.unpack_from('=Q', buf, 32)
    sec, ns = struct.unpack_from('=qI', buf, 80)
    check(mask & 0x900 == 0x900 and ino == os.fstat(fd).st_ino and ns < 10**9,
          'birth unavailable or invalid statx')
    return sec * 10**9 + ns


class ChangedSince(Mismatch):
    """Live name or identity has diverged, not evidence of who changed it."""


@contextmanager
def exact_parent(root, raw, dev, live, spot=False):
    try:
        with name_parent(root, raw, dev, live, spot) as pair:
            yield pair
    except OSError as exc:
        if spot and live and exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.ELOOP):
            raise ChangedSince('live lookup', {'path':(raw, errno.errorcode[exc.errno])}) from exc
        raise


@contextmanager
def name_parent(root, raw, dev, live, spot):
    # A case-folding lookup alone does not prove the audited spelling.
    parts = raw.split(b'/')
    with ExitStack() as stack:
        parent = stack.enter_context(opened(root, b'.', DIR))
        if raw == b'.':
            yield parent, raw
            return
        last_i = len(parts) - 1
        for i, part in enumerate(parts):
            error = ChangedSince if live and spot else Mismatch
            verify('parent mount', error=error, dev=(dev, os.fstat(parent).st_dev))
            last = i == last_i
            check_stray = live and last
            want = os.fsdecode(part)
            found = False
            with os.scandir(parent) as entries:
                for entry in entries:
                    ename = entry.name
                    if check_stray and ename.startswith('.'):
                        bname = os.fsencode(ename)
                        if bname.lower().startswith(PREFIX):
                            raise Mismatch('stray stage', {'stage':(None, bname)})
                    if ename == want:
                        found = True
                        if not check_stray:
                            break
            if not found:
                raise error('missing exact name', {'path':(raw, None)})
            if not last:
                parent = stack.enter_context(opened(parent, part, DIR))
        yield parent, parts[-1]


def proof_names(root, names, dev, op, live, pinned_stat=None, spot=False, open_stack=None, fd_out=None):
    first = pinned_stat
    changed = None
    for raw in names:
        try:
            with exact_parent(root, raw, dev, live, spot) as (parent, leaf):
                st = os.lstat(leaf, dir_fd=parent)
                if live and op['op'] == 'REWRITE' and st.st_ino == op['oid']:
                    raise Mismatch('original inode', {'ino':('different from %d' % op['oid'], st.st_ino)})
                if first is None:
                    first = st
                expected = first.st_ino if live and op['op'] == 'REWRITE' else op['oid']
                verify('live link' if live else 'snapshot link', error=ChangedSince if live and spot else Mismatch,
                       dev=(dev, st.st_dev), ino=(expected, st.st_ino),
                       regular=(True, stat.S_ISREG(st.st_mode)), nlink=(len(names), st.st_nlink),
                       size=(op['size'], st.st_size), **stat_pairs(first, st, 'mtime_ns ctime_ns'))
                if open_stack is not None:
                    fd_out.append(open_stack.enter_context(opened(parent, leaf, READ | getattr(os, 'O_NOATIME', 0))))
        except ChangedSince as exc:
            # A later link's parent may still contain a stray stage.
            changed = changed or exc
    if changed:
        raise changed
    return first


def prove_published(op, fs, meter=None):
    check(op['op'] == 'REWRITE', 'only published copy REWRITE can be reconciled')
    return prove_file(op, fs, meter)


def edit_mismatch(label, diffs):
    # An apparent edit cannot explain independent metadata differences.
    error = ChangedSince if diffs.keys() <= {'mtime', 'blake2b'} else Mismatch
    return error(label, diffs)


def prove_file(op, fs, meter):
    spot = meter is not None
    names = validate(op, [op['snapshot']])
    check(not any(part.lower().startswith(PREFIX) for raw in names for part in raw.split(b'/')),
          'reserved stage name')
    sides = [(fs.snap, fs.sdev, False), (fs.live, fs.dev, True)]
    with ExitStack() as stack:
        pinned = []
        evidence = []
        for root, dev, live in sides:
            if len(names) == 1:
                fd_box = []
                st = proof_names(root, names, dev, op, live, spot=spot, open_stack=stack, fd_out=fd_box)
                fd = fd_box[0]
            else:
                st = proof_names(root, names, dev, op, live, spot=spot)
                with exact_parent(root, names[0], dev, live, spot) as (parent, leaf):
                    fd = stack.enter_context(opened(parent, leaf, READ | getattr(os, 'O_NOATIME', 0)))
            verify('file changed on open', **stat_pairs(st, os.fstat(fd), 'dev ino size mtime_ns ctime_ns nlink'))
            safe_flags(st)
            safe_linux(fd)
            if BSD:
                keys = extnames(fd, SYSTEM)
                if keys:
                    raise Mismatch('unsupported system extattr', {'system_attr':(None, min(keys))})
            info = metadata(fd)
            info = info[:5] + (proof_birth(fd, info),) + info[6:]
            evidence.append((info, full_hash(fd, op['size'], meter).hex()))
            pinned.append((fd, st))
        (before, old_hash), (after, new_hash) = evidence
        # DONE did not record a replacement inode. A content edit with a
        # new mtime is distinguishable from a digest-only proof failure.
        edited = spot and old_hash != new_hash and before[4][1] != after[4][1]
        verify_meta('published copy mismatch' if op['op'] == 'REWRITE' else 'touched file mismatch',
                    before, after, error=edit_mismatch if edited else Mismatch, blake2b=(old_hash, new_hash))
        for (root, dev, live), (fd, st) in zip(sides, pinned):
            proof_names(root, names, dev, op, live, st, spot)
            verify('changed during proof', **stat_pairs(st, os.fstat(fd),
                   'dev ino mode uid gid size nlink atime_ns mtime_ns ctime_ns'))
        return pinned[1][1].st_ino, new_hash


def prove_parents(op, fs):
    for rel in sorted({path(p).rpartition(b'/')[0] or b'.' for p in op['paths']}):
        with descend(fs.snap, rel, fs.sdev) as old, descend(fs.live, rel, fs.dev) as new:
            a, b = os.fstat(old), os.fstat(new)
            bits = (flags(a), flags(b)) if BSD else (linux_flags(old), linux_flags(new))
            verify('parent metadata ' + preview(rel), **stat_pairs(a, b, 'atime_ns mtime_ns'),
                   flags=bits, birth=(birth(old, a), birth(new, b)))


def entry_type(entry):
    # Use d_type where available, falling back to lstat for special files
    # and DT_UNKNOWN. Never follow a child or compare child inode numbers.
    if entry.is_file(follow_symlinks=False):
        return stat.S_IFREG
    if entry.is_dir(follow_symlinks=False):
        return stat.S_IFDIR
    if entry.is_symlink():
        return stat.S_IFLNK
    return stat.S_IFMT(entry.stat(follow_symlinks=False).st_mode)


def entry_pairs(old, new):
    # Exact byte names even on case-insensitive datasets. Hashes only split
    # large directories into bounded partitions; they never decide equality.
    def entries(fd, mask, bucket):
        with os.scandir(fd) as stream:
            for entry in stream:
                if STOP.is_set():
                    raise KeyboardInterrupt
                name = entry.name
                if not mask or hash(name) & mask == bucket:
                    yield name, entry_type(entry)

    before = after = 0
    diffs = {}
    pending = [(0, 0)]
    while pending:
        mask, bucket = pending.pop()
        with closing(entries(old, mask, bucket)) as it:
            expected = dict(itertools.islice(it, 65537))
        if len(expected) > 65536:
            check(mask < 2**63-1, 'too many directory hash collisions')
            pending.extend(((2*mask+1, bucket), (2*mask+1, bucket+mask+1)))
            continue
        before += len(expected)
        for name, kind in entries(new, mask, bucket):
            after += 1
            if name.startswith('.'):
                bname = os.fsencode(name)
                if bname.lower().startswith(PREFIX):
                    diffs.setdefault('stage', (None, bname))
            prior = expected.pop(name, None)
            if prior is None:
                if 'entry_name' not in diffs:
                    diffs['entry_name'] = (None, os.fsencode(name))
            elif prior != kind:
                if 'd_type' not in diffs:
                    bname = os.fsencode(name)
                    diffs['d_type'] = ((bname, prior), (bname, kind))
        if expected and 'entry_name' not in diffs:
            diffs['entry_name'] = (os.fsencode(next(iter(expected))), None)
    return dict(diffs, entry_count=(before, after))


def prove_directory(op, fs):
    raw, = validate(op, [op['snapshot']])
    sides = [(fs.snap, fs.sdev, False), (fs.live, fs.dev, True)]
    with ExitStack() as stack:
        pinned = []
        for root, dev, live in sides:
            with exact_parent(root, raw, dev, live, spot=True) as (parent, leaf):
                st = os.lstat(leaf, dir_fd=parent)
                if live:
                    verify('live directory', error=ChangedSince, dev=(dev, st.st_dev),
                           ino=(op['oid'], st.st_ino), directory=(True, stat.S_ISDIR(st.st_mode)))
                else:
                    # A snapshot mount root can have a synthetic inode.
                    verify('snapshot directory', dev=(dev, st.st_dev), size=(op['size'], st.st_size),
                           ino=(op['oid'] if raw != b'.' else st.st_ino, st.st_ino))
                fd = stack.enter_context(opened(parent, leaf, DIR))
                verify('directory changed on open', **stat_pairs(st, os.fstat(fd), 'dev ino ctime_ns'))
                pinned.append((fd, st))
        (old, _), (new, _) = pinned
        extra = entry_pairs(old, new)
        if not BSD:
            extra['linux_flags'] = linux_flags(old), linux_flags(new)
        verify_meta('directory mismatch', metadata(old), metadata(new), **extra)
        for (root, dev, live), (fd, st) in zip(sides, pinned):
            with exact_parent(root, raw, dev, live, spot=True) as (parent, leaf):
                verify('directory name changed', **stat_pairs(st, os.lstat(leaf, dir_fd=parent), 'dev ino'))
            verify('directory changed during proof', **stat_pairs(st, os.fstat(fd),
                   'dev ino mode uid gid size atime_ns mtime_ns ctime_ns'))
        return op['oid']


def _sample_threshold(percent):
    if percent >= 100:
        return None
    numerator, denominator = percent.as_integer_ratio()
    den = 100 * denominator
    threshold = ((numerator << 256) + den - 1) // den
    if threshold >= (1 << 256):
        return None
    if threshold <= 0:
        return b''
    return threshold.to_bytes(32, 'big')


def _make_sampler(seed, percent):
    limit = _sample_threshold(percent)
    if limit is None:
        return lambda kind, n: True
    if not limit:
        return lambda kind, n: False
    bases = {kind: hashlib.sha256(dump([seed, kind, 0])[:-3]) for kind in CLASSES}

    def select(kind, n):
        h = bases[kind].copy()
        h.update(b'%d]\n' % n)
        return h.digest() < limit

    return select


def sample_hash(seed, kind, n):
    return digest(dump([seed, kind, n]))


def sampled(seed, kind, n, percent):
    limit = _sample_threshold(percent)
    if limit is None:
        return True
    if not limit:
        return False
    return hashlib.sha256(dump([seed, kind, n])).digest() < limit


def cover_done(db, root, manifest, seed):
    # Only journal replay tells us which classes missed every DONE row.
    missing = db.execute("SELECT phase FROM jobs WHERE result='DONE' GROUP BY phase HAVING COUNT(raw)=0")
    extra = set()
    for phase, in missing:
        base = hashlib.sha256(dump([seed, CLASSES[phase], 0])[:-3])
        rows = db.execute("SELECT id FROM jobs WHERE result='DONE' AND phase=?", (phase,))
        best = None
        for n, in rows:
            if STOP.is_set():
                raise KeyboardInterrupt
            h = base.copy()
            h.update(b'%d]\n' % n)
            rank = (h.digest(), n)
            if best is None or rank < best:
                best = rank
        if best is not None:
            extra.add(best[1])
    if extra:
        # Recover at most one discarded payload per class. Authenticate
        # the entire stream again before using any of these bytes.
        h = hashlib.sha256()
        with regular(root, 'ops.jsonl') as f:
            for n, raw in enumerate(lines(f, h), 1):
                if STOP.is_set():
                    raise KeyboardInterrupt
                if n in extra:
                    db.execute('UPDATE jobs SET raw=? WHERE id=?', (raw, n))
        check(h.hexdigest() == manifest['sha256'], 'plan mismatch')
        db.commit()


def verify_one(op, fs):
    meter = [0]
    try:
        if directory_op(op):
            detail = ('ino', prove_directory(op, fs))
        else:
            if op['op'] == 'REWRITE':
                ino, value = prove_published(op, fs, meter)
                prove_parents(op, fs)
            else:
                ino, value = prove_file(op, fs, meter)
            detail = ('ino', ino, 'blake2b', value)
        return 'VERIFIED_DONE', detail, meter[0], None
    except (ValueError, OSError, Skip) as exc:
        result = 'CHANGED_SINCE' if isinstance(exc, ChangedSince) else 'UNRESOLVED'
        fatal = isinstance(exc, StatABI) or getattr(exc, 'errno', None) in SYSTEM_ERRORS
        return result, (error_reason(exc)[:6000],), meter[0], exc if fatal else None


def verify_completed(db, fs, args, counts, summary, progress):
    # Never submit the entire cursor to Executor.map (eager in Python 3.9).
    pending = deque()
    def collect():
        n, op, future = pending.popleft()
        result, detail, hashed, fatal = future.result()
        stats = summary[op['op']]
        stats[result] += 1
        stats['checked'] += 1
        stats['bytes_hashed'] += hashed
        counts[result] += 1
        name = op['snapshot']
        if not name.isprintable() or len(name) > 420:
            name = preview(name)
        print('op', n, name, op['oid'], result, *detail,
              file=sys.stdout if result == 'VERIFIED_DONE' else sys.stderr, flush=True)
        if fatal:
            raise fatal

    with ThreadPoolExecutor(max_workers=args.jobs) as workers:
        rows = db.execute("SELECT id,phase,raw FROM jobs WHERE result='DONE' ORDER BY id")
        for n, phase, raw in rows:
            if STOP.is_set():
                raise KeyboardInterrupt
            if raw is None:
                summary[CLASSES[phase]]['SKIPPED'] += 1
                counts['SKIPPED'] += 1
                continue
            op = json.loads(raw)
            pending.append((n, op, workers.submit(verify_one, op, fs[op['snapshot']])))
            if len(pending) >= args.jobs * 2:
                collect()
            progress.message = 'verify-done op %d: %s' % (n, dict(counts))
        while pending:
            collect()
    for phase, in db.execute("SELECT DISTINCT phase FROM jobs WHERE result='DONE'"):
        check(summary[CLASSES[phase]]['checked'], 'no DONE rows checked for ' + CLASSES[phase])
    check(not counts['UNRESOLVED'] and not counts['CHANGED_SINCE'], 'not all sampled operations verified')


def reconcile(db, fs, append, counts, diagnose):
    rows = db.execute("SELECT id,raw FROM jobs WHERE result IN ('BEGIN','ERROR') ORDER BY id")
    for n, raw in rows:
        if STOP.is_set():
            raise KeyboardInterrupt
        op = json.loads(raw)
        try:
            ino, value = prove_published(op, fs[op['snapshot']])
            prove_parents(op, fs[op['snapshot']])
        except (ValueError, OSError, Skip) as exc:
            reason = error_reason(exc)
            print('op', n, op['snapshot'], op['oid'], 'UNRESOLVED', reason, file=sys.stderr, flush=True)
            counts['UNRESOLVED'] += 1
            if append:
                diagnose(n, 'UNRESOLVED', reason)
            if isinstance(exc, StatABI) or getattr(exc, 'errno', None) in SYSTEM_ERRORS:
                raise
            continue
        if STOP.is_set():
            raise KeyboardInterrupt
        result = 'RECONCILED_DONE' if append else 'WOULD_RECONCILE'
        if append:
            append([[n, result]], {str(n): 'ino=%d blake2b=%s' % (ino, value)})
        counts[result] += 1
        print('op', n, op['snapshot'], op['oid'], result, 'ino', ino, 'blake2b', value, flush=True)
    check(not counts['UNRESOLVED'], 'unresolved operations remain; do not resume')


def require_root():
    check(os.geteuid() == 0, 'apply/reconcile requires root')


def apply(args):
    recovering = args.mode == 'reconcile'
    verify_done = recovering and args.verify_done
    check(not (verify_done and args.apply), '--verify-done is dry-run only')
    require_root()
    check(sys.platform.startswith(('freebsd', 'linux')), 'unsupported OS')
    check(recovering or not args.apply or args.quiesced or args.allow_live_micro, 'stop writers and supply --quiesced')
    loc = os.path.abspath(args.plan)
    counts = Counter()
    with ExitStack() as stack:
        root = stack.enter_context(ma.directory(loc))
        st = os.fstat(root)
        check(st.st_uid == os.geteuid() and not st.st_mode & 7, 'unsafe plan owner/mode')
        fcntl.flock(root, fcntl.LOCK_EX | fcntl.LOCK_NB)
        key, manifest = load(root, args)
        select = None
        if verify_done:
            seed = key if args.seed is None else args.seed
            percent = args.sample_percent if args.sample_percent is not None else 100
            summary = {kind:dict(VERIFIED_DONE=0, CHANGED_SINCE=0, UNRESOLVED=0, SKIPPED=0, checked=0, bytes_hashed=0)
                       for kind in CLASSES}
            select = _make_sampler(seed, percent)
            print('verify-done seed', ascii(seed), 'sample_percent', percent, flush=True)
            progress = ma.Progress()
            done = threading.Event()
            reporter = threading.Thread(target=progress.log, args=(done,), daemon=True)
            reporter.start()
            stack.callback(reporter.join)
            stack.callback(done.set)
        pools = {}
        fs = {k: Filesystem(stack, k, manifest['guids'].get(k), args.cachefile, pools)
              for k in manifest['snapshots']}
        protected = {f.ds: f.dev for f in fs.values()}
        ma.check_destination(protected, loc, root)
        native = not recovering and ma.rewrite_available() == 'yes'
        print('manifest', key, 'reconcile' if recovering else 'rewrite: ' + ('zfs' if native else 'copy'), flush=True)
        # index temporarily pins cwd to its secure scratch directory.
        # Stream diagnostics instead of making a counter key per file or
        # keeping a dataset-sized list in memory. The journal is authoritative.
        out = None
        def diagnose(n, result, reason):
            nonlocal out
            if out is None:
                out = stack.enter_context(ma.create(root, 'receipt-' + secrets.token_hex(10) + '.json'))
                out.buffer.write(b'{"diagnostics":[')
            else:
                out.buffer.write(b',')
            out.buffer.write(dump(dict(op=n, result=result, reason=reason)).rstrip())
        args.diagnose = diagnose
        status = 'FAILED'
        try:
            index = closing(sqlite3.connect(':memory:')) if verify_done else ma.index(protected, loc)
            with index as db, ExitStack() as resources:
                if verify_done:
                    # Limit the private index to 2 GiB. Fail closed rather than spill to disk.
                    db.execute('PRAGMA temp_store=MEMORY')
                    pages = (2 << 30) // db.execute('PRAGMA page_size').fetchone()[0]
                    db.execute('PRAGMA max_page_count=%d' % pages)
                    progress.message = 'verify-done validating ops'
                spool(db, root, manifest, args.allow_live_micro, select)
                if verify_done:
                    progress.message = 'verify-done replaying journal'
                append = journal(resources, root, key, db, args.apply, existing=recovering)
                if verify_done:
                    # Recovery's global stage walk would abort on the first missing
                    # live path. Spot checks inspect only sampled DONE rows instead.
                    if percent < 100:
                        cover_done(db, root, manifest, seed)
                    verify_completed(db, fs, args, counts, summary, progress)
                else:
                    args.blocked = preflight(db, fs, args)
                    if recovering:
                        reconcile(db, fs, append, counts, diagnose)
                    else:
                        perform(db, fs, args, append, native, counts)
                        check(STOP.is_set() or sum(v for k, v in counts.items() if ':' in k) == manifest['ops'],
                              'incomplete result census')
            status = 'FINISHED' if args.apply else 'DRY_RUN'
        finally:
            if STOP.is_set() and sys.exc_info()[0] in (None, KeyboardInterrupt):
                status = 'INTERRUPTED'
            receipt = dict(status=status, mode=args.mode, manifest=key, counts=counts, apply=args.apply,
                           allow_birthtime_to_mtime=args.allow_birthtime_to_mtime,
                           allow_live_micro=args.allow_live_micro, fat_batch=args.fat_batch)
            if verify_done:
                receipt.update(seed=seed, sample_percent=percent, verification=summary,
                               bytes_hashed=sum(v['bytes_hashed'] for v in summary.values()))
            print(dump(receipt).decode(), end='', flush=True)
            if args.apply:
                if out is None:
                    out = stack.enter_context(ma.create(root, 'receipt-' + secrets.token_hex(10) + '.json'))
                    out.buffer.write(dump(receipt))
                else:
                    out.buffer.write(b'],' + dump(receipt)[1:])
                out.flush()
                os.fsync(out.fileno())
                os.fsync(root)
    return 130 if STOP.is_set() else 0


def amount(s):
    if not re.fullmatch('[0-9]+', s):
        raise argparse.ArgumentTypeError('expected nonnegative decimal integer')
    return int(s)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument('--version', action='version', version='%(prog)s 0.1.0')
    sub = p.add_subparsers(required=True, dest='mode')
    a = sub.add_parser('plan', allow_abbrev=False)
    a.add_argument('audit')
    a.add_argument('--out', required=True)
    a.add_argument('--dataset', action='append')
    a.add_argument('--top')
    a.add_argument('--micro-only', action='store_true', help='select only micro DIR_TOUCH operations')
    a.add_argument('--class', dest='classes', choices=CLASSES, action='append')
    a.add_argument('--max-ops', type=amount, default=2**63-1)
    a.add_argument('--max-bytes', type=amount, default=2**63-1)
    b = sub.add_parser('apply', allow_abbrev=False)
    b.add_argument('plan')
    b.add_argument('--apply', action='store_true')
    b.add_argument('--allow-live-micro', action='store_true',
                   help='micro DIR_TOUCH and/or DNODE_TOUCH only: accept concurrent mtime rollback risk')
    b.add_argument('--allow-birthtime-to-mtime', action='store_true',
                   help='CORE copy only: allow lowering later birthtime to mtime')
    b.add_argument('--quiesced', action='store_true', help='confirm exclusive maintenance window')
    b.add_argument('--allow-linux-new-birthtime', action='store_true',
                   help='Linux only: acknowledge copy replacement gets a new statx btime')
    b.add_argument('--expect-sha256')
    b.add_argument('--fat-zap', choices=('skip', 'random'), default='skip')
    b.add_argument('--fat-batch', type=int, default=1, choices=range(1, 65), metavar='K',
                   help='verify up to K fat directories per sync/zdb (1-64, default 1; random only)')
    b.add_argument('--cachefile')
    b.add_argument('--jobs', type=int, choices=range(1, 19), default=1)
    b.add_argument('--max-bytes', type=amount, default=2**63-1)
    c = sub.add_parser('reconcile', allow_abbrev=False,
                       help='verify unresolved published copies with writers stopped; no dataset writes')
    c.add_argument('plan')
    c.add_argument('--expect-sha256', required=True)
    c.add_argument('--cachefile')
    action = c.add_mutually_exclusive_group()
    action.add_argument('--apply', action='store_true', help='record verified copies in the journal')
    action.add_argument('--verify-done', action='store_true', help='read-only proof of DONE rows')
    c.add_argument('--sample-percent', type=float, metavar='P', help='verify-done only: 0 < P <= 100 (default 100)')
    c.add_argument('--seed', help='verify-done only: deterministic seed (default manifest SHA256)')
    c.add_argument('--jobs', type=int, choices=range(1, 19), help='verify-done only: parallel proofs (default 1)')
    c.set_defaults(allow_live_micro=False, allow_birthtime_to_mtime=False, fat_batch=1)
    args = p.parse_args(argv)
    if args.mode == 'reconcile':
        if not args.verify_done and any(x is not None for x in (args.sample_percent, args.seed, args.jobs)):
            c.error('--sample-percent, --seed and --jobs require --verify-done')
        if args.sample_percent is not None and not 0 < args.sample_percent <= 100:
            c.error('require 0 < --sample-percent <= 100')
        args.jobs = args.jobs or 1
    try:
        if args.mode == 'plan':
            check(not args.micro_only or set(args.classes or ()) <= {'DIR_TOUCH', 'DNODE_TOUCH'},
                  '--micro-only supports DIR_TOUCH and DNODE_TOUCH only')
            args.classes = args.classes or (['DIR_TOUCH'] if args.micro_only else DEFAULT_CLASSES)
            plan(args)
            return 0
        check(args.fat_batch == 1 or (args.fat_zap == 'random' and not args.allow_live_micro),
              '--fat-batch requires --fat-zap random and no live mode')
        signal.signal(signal.SIGINT, lambda *_: STOP.set())
        signal.signal(signal.SIGTERM, lambda *_: STOP.set())
        return apply(args)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print('ERROR', repr(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())