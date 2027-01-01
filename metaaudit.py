#!/usr/bin/env python3
"""Read-only snapshot metadata census for OpenZFS 2.1-2.4 (CORE / Linux).

Run as root: python3 -IB metaaudit.py POOL POOL/FS ... --out /mnt/POOL/evidence/new
Use trusted, existing ZFS parents outside the audited filesystems. A separate
dataset on the same pool is fine. Allow space for both TSVs and a disposable
SQLite inode index. Only trust COMPLETE reports.
No file contents, live-tree walk, snapshot management, key handling or fixes.
"""
import argparse
import errno
from collections import Counter, deque
from contextlib import closing, contextmanager
import os
import queue
import re
import resource
import secrets
import sqlite3
import stat
import subprocess
import sys
import threading


DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
NEW = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
ENV = dict(PATH='/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin', LC_ALL='C')
MAX_RECORD = 4 * 1024 * 1024
MAX_JOBS = 18
SPECIAL_MARGIN = 1000
DEFAULT_JOBS = max(1, min(4, os.cpu_count() or 1))


def check(ok, why):
    if not ok:
        raise ValueError(why)


def capture(*cmd):
    return os.fsdecode(subprocess.check_output(cmd, env=ENV, stdin=subprocess.DEVNULL)).rstrip('\n')


@contextmanager
def pipe(*cmd):
    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          bufsize=1024 * 1024, env=ENV) as child:
        try:
            yield child.stdout
            if child.wait():
                raise subprocess.CalledProcessError(child.returncode, cmd)
        finally:
            if child.poll() is None:
                child.kill()


class Topology(dict):
    def __init__(self):
        super().__init__()
        self.births = {}
        self.newest_special = 0
        self.gen_window = None
        self.foreign = False


def vdevs(config, status):
    """Use only root children. CORE sometimes omits allocation_bias in both
    cache and MOS. Join the live class headings by GUID, never by row order.
    """
    live = {}
    group = 'normal'
    for line in status.expandtabs().splitlines():
        if line.strip() in ('special', 'dedup', 'logs', 'cache', 'spares'):
            group = {'logs': 'log'}.get(line.strip(), line.strip())
        elif re.match(r'^\s+\d+\s+', line):
            live[line.split()[0]] = group

    tree = config.split('vdev_tree:', 1)
    check(len(tree) == 2, 'no zdb vdev_tree')
    children = []
    depth = None
    for line in tree[1].splitlines():
        text = line.strip()
        if not text:
            continue
        indent = len(line) - len(line.lstrip())
        if depth is not None and indent < depth:
            break
        if re.fullmatch(r'children\[\d+\]:', text) and depth in (None, indent):
            children.append({})
            depth = indent
        elif depth is not None and indent == depth + 4:
            key, _, val = text.partition(':')
            check(key != 'create_txg' or key not in children[-1], 'duplicate create_txg')
            children[-1][key] = val.strip(" '")

    declared = re.search(r'(?m)^\s*vdev_children: (\d+)$', tree[0])
    check(not declared or int(declared[1]) == len(children), 'incomplete zdb vdev tree')
    classes = Topology()
    for dev in children:
        check({'id', 'guid', 'type'} <= dev.keys(), 'unknown zdb top-level vdev format')
        check(dev['type'] not in ('missing', 'indirect'), 'unresolved vdev in zdb configuration')
        if dev['type'] == 'hole':
            continue
        index = int(dev['id'])
        bias = 'log' if dev.get('is_log') == '1' else dev.get('allocation_bias', dev.get('alloc_bias'))
        cls = live.get(dev['guid'])
        check(cls and (not bias or bias == cls) and index not in classes,
              'inconsistent zdb / zpool status for vdev %s' % index)
        if cls == 'normal':
            cls = dev['type']
        check(cls in ('raidz', 'special', 'log', 'dedup'), 'unsupported vdev class: ' + cls)
        birth = dev.get('create_txg', '')
        check(re.fullmatch('[0-9]+', birth) and 0 < int(birth) < 2**64,
              'invalid or absent top-level create_txg: %s' % index)
        classes.births[index] = (dev['guid'], int(birth))
        if cls == 'special':
            classes.newest_special = max(classes.newest_special, int(birth))
        classes[index] = cls
    check('raidz' in classes.values() and 'special' in classes.values(),
          'expected both raidz and special top-level vdevs')
    return classes


class Object:
    __slots__ = ('oid', 'kind', 'dnsize', 'lsize', 'spill', 'l0', 'indirect',
                 'extras', 'gangs', 'root_id', 'zap_kind', 'spill_devs', 'spill_embedded', 'gen', 'nblkptr')

    def __init__(self, oid, kind, dnsize, lsize, spill=False, l0=None, indirect=None,
                 extras=None, gangs=0, root_id=0, zap_kind='-', spill_devs=(),
                 spill_embedded=False):
        self.gen = None
        self.oid = oid
        self.kind = kind
        self.dnsize = dnsize
        self.nblkptr = 3  # DN_MAX_NBLKPTR without a bonus
        self.lsize = lsize
        self.spill = spill
        self.l0 = {} if l0 is None else l0
        self.indirect = {} if indirect is None else indirect
        self.extras = {} if extras is None else extras
        self.gangs = gangs
        self.root_id = root_id
        self.zap_kind = zap_kind
        self.spill_devs = spill_devs
        self.spill_embedded = spill_embedded


# In compact zdb output the leading offset is hexadecimal, the vdev decimal.
# -P keeps dnsize, dblk and lsize exact even for multi-terabyte files.
BLOCK = re.compile(rb'^\s*([0-9a-fA-F]+)\s+L(\d+)\s+(.+)$')
DVA = re.compile(rb'DVA\[([012])\]=<(\d+):[0-9a-fA-F]+:[0-9a-fA-F]+> ')
CRYPTO = re.compile(rb'salt=[0-9a-f]+ iv=[0-9a-f]+:[0-9a-f]+ ')
FAST_SINGLE_DVA = re.compile(
    rb'DVA\[0\]=<(\d+):[0-9a-fA-F]+:[0-9a-fA-F]+> '
    rb'(?:salt=[0-9a-f]+ iv=[0-9a-f]+:[0-9a-f]+ )?\[L(\d+) ')
FAST_L0_BLOCK = re.compile(
    rb'^\s*([0-9a-fA-F]+)\s+L0\s+DVA\[0\]=<(\d+):[0-9a-fA-F]+:[0-9a-fA-F]+> '
    rb'(?:salt=[0-9a-f]+ iv=[0-9a-f]+:[0-9a-f]+ )?'
    rb'\[L0 [^\n=]* size=\S+ birth=\S+ fill=1(?:\s|$)')
COMPACT = re.compile(rb'(\d+):[0-9a-fA-F]+:[0-9a-fA-F]+(?:G)?\s+[0-9a-fA-F]+L/[0-9a-fA-F]+P\s')
FILL = re.compile(rb' (?:F|fill)=(\d+)(?=\s|$)')
OBJ_COUNT = re.compile(rb', (\d+) objects?(?:,|$)')
MAXBLKID_RE = re.compile(rb'\s*dnode maxblkid:\s+(\d+)\s*')
ROOT_RE = re.compile(rb'\s*ROOT\s*=\s*(\d+)\s*')
TAIL_HOLE = re.compile(rb'HOLE \[L(\d+) [^\[\]=]+\] size=[0-9a-fA-F]+L birth=\d+L\s*')
EMBEDDED_SPILL = re.compile(
    rb'EMBEDDED \[L0 System attributes\] et=0 [\w-]+ size=[0-9a-f]+L/[0-9a-f]+P birth=\d+L\s*')
HEX_BYTES = b'0123456789abcdefABCDEF'
LEVEL_PREFIX = tuple(b'[L%d ' % i for i in range(33))
LEVEL_BYTES = tuple(b'%d' % i for i in range(33))
FLAGS = frozenset({
    b'USED_BYTES', b'USERUSED_ACCOUNTED', b'USEROBJUSED_ACCOUNTED', b'SPILL_BLKPTR',
    b'DNODE_FLAG_USED_BYTES', b'DNODE_FLAG_USERUSED_ACCOUNTED',
    b'DNODE_FLAG_USEROBJUSED_ACCOUNTED', b'DNODE_FLAG_SPILL_BLKPTR',
})
SPILL_FLAGS = frozenset({b'SPILL_BLKPTR', b'DNODE_FLAG_SPILL_BLKPTR'})
HEADER = b'Object lvl iblk dblk dsize dnsize lsize %full type'.split()


def pointers(payload, level, oid):
    if payload.startswith(b'DVA['):
        m = FAST_SINGLE_DVA.match(payload)
        if m:
            if (m[2] != (LEVEL_BYTES[level] if level < 33 else b'%d' % level)
                    or b' size=' not in payload):
                raise ValueError('unexpected verbose pointer/level in object %d' % oid)
            return int(m[1]), (), b' gang ' in payload
        devices = []
        pos = 0
        while payload.startswith(b'DVA[', pos):
            m = DVA.match(payload, pos)
            if not m or int(m[1]) != len(devices):
                raise ValueError('bad DVA sequence at object %d' % oid)
            devices.append(int(m[2]))
            pos = m.end()
        if payload.startswith(b'salt=', pos):
            crypto = CRYPTO.match(payload, pos)
            if not crypto:
                raise ValueError('unrecognized encrypted DVA framing')
            pos = crypto.end()
        lpref = LEVEL_PREFIX[level] if level < 33 else (b'[L%d ' % level)
        if not (payload.startswith(lpref, pos) and b' size=' in payload):
            raise ValueError('unexpected verbose pointer/level in object %d' % oid)
        return devices[0], tuple(devices[1:]), b' gang ' in payload
    m = COMPACT.match(payload)
    if not m:
        raise ValueError('unknown zdb DVA format at object %d' % oid)
    return int(m[1]), (), b'G' in m[0]


class BlockTree:
    """Reconcile zdb's depth-first traversal without retaining the block list.

    visit_indirect can silently omit children on an I/O error. Track only
    open ancestors, charging each child to its immediate parent. Offsets are
    logical bytes; holes need not be printed and maxblkid can trail the data.
    """
    __slots__ = ('obj', 'spans', 'nlevels', 'previous', 'percent', 'stack',
                 'top_fill', 'leaf_fill', 'limit')

    def __init__(self, obj, levels, iblk, dblk, percent):
        if not (1 <= levels <= 32 and iblk >= 128 and iblk % 128 == 0 and dblk > 0):
            raise ValueError('invalid block geometry')
        self.obj = obj
        self.nlevels = levels
        if levels == 1:
            self.spans = (dblk,)
            self.previous = [-1]
        else:
            fanout = iblk // 128
            spans = [dblk]
            cur = dblk
            for _ in range(1, levels):
                cur *= fanout
                spans.append(cur)
            self.spans = tuple(spans)
            self.previous = [-1] * levels
        self.percent = percent
        self.stack = []
        self.top_fill = 0
        self.leaf_fill = 0

    def set_limit(self, maxblkid):
        limit = maxblkid + 1
        self.limit = limit
        if limit * self.spans[0] != self.obj.lsize:
            raise ValueError('maxblkid/lsize mismatch in object %d' % self.obj.oid)

    def close(self, level):
        stack = self.stack
        while stack and stack[-1][0] <= level:
            parent, offset, remaining = stack.pop()
            if remaining:
                raise ValueError('incomplete object %d L%d offset %x: fill mismatch (%d)' %
                                 (self.obj.oid, parent, offset, remaining))

    def add(self, offset, level, payload):
        stack = self.stack
        if stack:
            while stack and stack[-1][0] <= level:
                parent, poff, remaining = stack.pop()
                if remaining:
                    raise ValueError('incomplete object %d L%d offset %x: fill mismatch (%d)' %
                                     (self.obj.oid, parent, poff, remaining))
        spans = self.spans
        oid = self.obj.oid
        if (not 0 <= level < self.nlevels or offset % spans[level] or
                offset <= self.previous[level]):
            raise ValueError('bad block level/offset in object %d' % oid)
        if offset >= self.obj.lsize:
            # visit_indirect prints born holes after truncation, even above
            # L0. They still occupy ordered slots under a real parent below.
            match = TAIL_HOLE.fullmatch(payload)
            roots = 1 if self.obj.spill else self.obj.nblkptr
            if (not match or match[1] != LEVEL_BYTES[level] or
                    offset >= roots * spans[-1] or offset >= 1 << 64):
                raise ValueError('bad block level/offset in object %d' % oid)
        self.previous[level] = offset
        b0 = payload[0]
        hole = b0 == 72 and payload.startswith(b'HOLE ')
        embedded = b0 == 69 and payload.startswith(b'EMBEDDED ')
        if hole or embedded:
            if embedded and (level or oid == 0):
                raise ValueError('unexpected embedded pointer')
            fill = 1 if embedded else 0
        else:
            field = FILL.search(payload)
            if not field:
                raise ValueError('missing fill in object %d' % oid)
            fill = int(field[1])
            if not level:
                if oid == 0:
                    if fill > spans[0] // 512:
                        raise ValueError('impossible dnode fill')
                elif fill != 1:
                    raise ValueError('invalid L0 fill in object %d' % oid)
        if stack:
            parent = stack[-1]
            if parent[0] != level + 1 or not (parent[1] <= offset < parent[1] + spans[level + 1]):
                raise ValueError('invalid block ancestry in object %d' % oid)
            parent[2] -= fill
        elif level == self.nlevels - 1:
            self.top_fill += fill
        else:
            raise ValueError('missing parent in object %d' % oid)
        if level and not hole:
            stack.append([level, offset, fill])
        elif not level:
            self.leaf_fill += fill
        return not (embedded or hole)

    def finish(self, expected):
        if self.stack:
            self.close(self.nlevels)
        capacity = self.limit
        oid = self.obj.oid
        if oid == 0:
            capacity *= self.spans[0] // 512
            if self.top_fill != expected:
                raise ValueError('meta-dnode fill differs from dataset object count')
        # zdb prints %full rounded to two decimal places, not an exact fill.
        top_fill = self.top_fill
        if not (top_fill == self.leaf_fill and top_fill <= capacity and
                abs(self.percent - 100 * top_fill / capacity) <= 0.00500001):
            raise ValueError('inconsistent total fill in object %d' % oid)
        if self.obj.kind == 'directory':
            if self.leaf_fill <= 0:
                raise ValueError('directory has no ZAP blocks')
            self.obj.zap_kind = 'fat' if self.leaf_fill > 1 else 'micro'


def _line_batches(lines):
    """Yield (list_of_lines, had_newline), rejecting any record >= 4 MiB
    without letting BufferedReader allocate an unbounded line.
    """
    if hasattr(lines, 'read'):
        read = getattr(lines, 'read1', lines.read)
        carry = b''
        while True:
            chunk = read(262144)
            if not chunk:
                if carry:
                    if len(carry) >= MAX_RECORD:
                        raise ValueError('oversize zdb record')
                    yield [carry], False
                break
            if carry:
                chunk = carry + chunk
                carry = b''
            nl = chunk.rfind(b'\n')
            if nl < 0:
                if len(chunk) >= MAX_RECORD:
                    raise ValueError('oversize zdb record')
                carry = chunk
                continue
            if nl + 1 < len(chunk):
                carry = chunk[nl + 1:]
                if len(carry) >= MAX_RECORD:
                    raise ValueError('oversize zdb record')
            chunk = chunk[:nl]
            parts = chunk.split(b'\n')
            if len(chunk) >= MAX_RECORD - 1:
                for p in parts:
                    if len(p) >= MAX_RECORD - 1:
                        raise ValueError('oversize zdb record')
            yield parts, True
    else:
        for line in lines:
            if len(line) >= MAX_RECORD:
                raise ValueError('oversize zdb record')
            if line.endswith(b'\n'):
                yield [line[:-1]], True
            else:
                yield [line], False


P_START, P_HEADER, P_FLAGS, P_MAXBLKID, P_DETAILS, P_SPILL, P_BLOCKS, P_TRAILER = range(8)


def parse_zdb(lines, target, put_block, classes=None, cancel=None):
    """Consume zdb -Pddddd (optionally -bbbbbb) one line at a time. No path/bonus data is trusted.
    Deliver object 0's L0 mapping directly to disk and aggregate other blocks
    by vdev, not by record. Require both the header and the slot trailer.
    """
    expected = slots = None
    used = count = last = 0
    meta = False
    obj = tree = None
    name = b''
    iblk = dblk = dblk_meta = 0
    simple = False
    s_prev = -1
    s_fill = s_limit = 0
    s_pct = 0.0
    phase = P_START
    need_obj_row = False
    header_line = None
    flags_cache = {}
    dataset_prefix = b'Dataset ' + os.fsencode(target) + b' [ZPL],'
    _pointers = pointers
    _fast_l0 = FAST_L0_BLOCK.match
    _block_match = BLOCK.match
    _hex = HEX_BYTES
    _kind_map = {b'ZFS plain file': 'file', b'ZFS directory': 'directory'}

    for batch, has_nl in _line_batches(lines):
        if cancel is not None and cancel.is_set():
            raise ValueError('zdb parsing cancelled')
        i = 0
        n = len(batch)
        while i < n:
            if need_obj_row:
                need_obj_row = False
                fields = batch[i].split(None, 8)
                i += 1
                if len(fields) != 9:
                    raise ValueError('bad object row')
                oid = int(fields[0])
                levels = int(fields[1])
                iblk = int(fields[2])
                dblk = int(fields[3])
                dnsize = int(fields[5])
                lsize = int(fields[6])
                s_pct = float(fields[7])
                name = fields[8].strip()
                if not meta:
                    if not (oid == 0 and name == b'DMU dnode' and dblk == 16384):
                        raise ValueError('expected 16 KiB meta-dnode blocks')
                    meta = True
                    dblk_meta = dblk
                elif oid > 0:
                    if not (oid > last and 512 <= dnsize <= dblk_meta and dnsize % 512 == 0):
                        raise ValueError('unordered or invalid dnode')
                    last = oid
                    used += dnsize // 512
                    count += 1
                elif not (oid < 0 and not last):
                    raise ValueError('unexpected internal object')
                obj = Object(oid, _kind_map.get(name, 'other'), dnsize, lsize)
                if oid > 0 and levels == 1:
                    if not (iblk >= 128 and iblk % 128 == 0 and dblk > 0):
                        raise ValueError('invalid block geometry')
                    simple = True
                    tree = None
                    s_prev = -1
                    s_fill = 0
                else:
                    simple = False
                    tree = BlockTree(obj, levels, iblk, dblk, s_pct)
                phase = P_FLAGS
                continue

            if phase == P_DETAILS:
                if obj.oid != 1 or name != b'ZFS master node':
                    while i < n:
                        line = batch[i]
                        if has_nl and line == b'Indirect blocks:':
                            i += 1
                            phase = P_BLOCKS
                            break
                        if len(line) > 1 and line[0] == 9:
                            b1 = line[1]
                            if b1 == 9:
                                if len(line) > 2:
                                    b2 = line[2]
                                    if b2 > 32 and b2 != 68 and b2 != 79 and b2 != 100:
                                        i += 1
                                        continue
                            elif b1 > 32 and b1 != 68 and b1 != 79 and b1 != 100 and b1 != 103:
                                i += 1
                                continue
                        if not line:
                            i += 1
                            continue
                        break
                    if phase == P_BLOCKS or i >= n:
                        continue
                line = batch[i]
                i += 1
                if has_nl and line == b'Indirect blocks:':
                    phase = P_BLOCKS
                    continue
                if not line:
                    continue
                if line[0] == 83 and line.startswith(b'Spill block: '):
                    if not obj.spill:
                        raise ValueError('spill block without flag')
                    spill = line[13:]
                    if spill.startswith(b'EMBEDDED '):
                        if not EMBEDDED_SPILL.fullmatch(spill):
                            raise ValueError('unknown embedded spill format')
                        obj.spill_embedded = True
                    else:
                        primary, extra, _ = _pointers(spill, 0, obj.oid)
                        obj.spill_devs = (primary,) + extra
                        if classes is None or not all(dev in classes for dev in obj.spill_devs):
                            raise ValueError('unknown spill DVA vdev in object %d' % obj.oid)
                    phase = P_SPILL
                    continue
                s = line.lstrip()
                if not s:
                    continue
                sb0 = s[0]
                if sb0 == 79 and s.startswith(b'Object ') and s.split() == HEADER:
                    raise ValueError('incomplete zdb object')
                if sb0 == 100 and s.startswith(b'dnode flags:'):
                    raise ValueError('unexpected dnode flags')
                if sb0 == 103 and line.startswith(b'\tgen\t') and obj.kind != 'other':
                    raw = line[5:]
                    if obj.gen is not None or not raw.isdigit() or not 0 < int(raw) < 2**64:
                        raise ValueError('invalid or duplicate ZPL gen')
                    obj.gen = int(raw)
                if sb0 == 82 and obj.oid == 1 and name == b'ZFS master node' and s.startswith(b'ROOT'):
                    root = ROOT_RE.fullmatch(line)
                    if not root or obj.root_id:
                        raise ValueError('invalid or duplicate ZPL root entry')
                    obj.root_id = int(root[1])
                elif sb0 == 68 and s.rstrip() == b'Dnode slots:':
                    raise ValueError('incomplete object before trailer')
                continue

            if phase == P_BLOCKS:
                if simple:
                    l0 = obj.l0
                    lsize = obj.lsize
                    while i < n:
                        line = batch[i]
                        i += 1
                        if not line or not line.strip():
                            if not (s_fill <= s_limit and
                                    abs(s_pct - 100 * s_fill / s_limit) <= 0.00500001):
                                raise ValueError('inconsistent total fill in object %d' % obj.oid)
                            if obj.kind == 'directory':
                                if s_fill <= 0:
                                    raise ValueError('directory has no ZAP blocks')
                                obj.zap_kind = 'fat' if s_fill > 1 else 'micro'
                            yield obj
                            if cancel is not None and cancel.is_set():
                                raise ValueError('zdb parsing cancelled')
                            phase = P_HEADER
                            break
                        fm = _fast_l0(line)
                        if fm:
                            off = int(fm[1], 16)
                            if off % dblk or off <= s_prev or off >= lsize:
                                raise ValueError('bad block level/offset in object %d' % obj.oid)
                            s_prev = off
                            s_fill += 1
                            dev = int(fm[2])
                            l0[dev] = l0.get(dev, 0) + 1
                            if b' gang ' in line:
                                obj.gangs += 1
                            continue
                        # Materialize BlockTree for compact, multi-DVA, hole, embedded or malformed lines.
                        tree = BlockTree(obj, 1, iblk, dblk, s_pct)
                        tree.limit = s_limit
                        tree.previous[0] = s_prev
                        tree.top_fill = tree.leaf_fill = s_fill
                        simple = False
                        i -= 1
                        break
                    continue
                stack = tree.stack
                if obj.oid > 0 and stack and stack[-1][0] == 1:
                    parent = stack[-1]
                    p_off = parent[1]
                    p_end = p_off + tree.spans[1]
                    lsize = obj.lsize
                    if p_end > lsize:
                        p_end = lsize
                    prev0 = tree.previous[0]
                    rem = parent[2]
                    lfill = tree.leaf_fill
                    l0 = obj.l0
                    while i < n:
                        line = batch[i]
                        fm = _fast_l0(line)
                        if not fm:
                            break
                        off = int(fm[1], 16)
                        if off % dblk or off <= prev0 or off < p_off or off >= p_end:
                            break
                        prev0 = off
                        rem -= 1
                        lfill += 1
                        dev = int(fm[2])
                        l0[dev] = l0.get(dev, 0) + 1
                        if b' gang ' in line:
                            obj.gangs += 1
                        i += 1
                    tree.previous[0] = prev0
                    parent[2] = rem
                    tree.leaf_fill = lfill
                    if i >= n:
                        continue
                line = batch[i]
                i += 1
                parts = line.split(None, 2)
                if not parts:
                    tree.finish(expected)
                    if obj.oid > 0:
                        yield obj
                        if cancel is not None and cancel.is_set():
                            raise ValueError('zdb parsing cancelled')
                    phase = P_HEADER
                    continue
                if len(parts) != 3:
                    raise ValueError('malformed block in object %d' % obj.oid)
                off_b, lvl_b, payload = parts
                if off_b.lstrip(_hex) or not lvl_b.startswith(b'L') or not lvl_b[1:].isdigit():
                    raise ValueError('malformed block in object %d' % obj.oid)
                level = int(lvl_b[1:])
                offset = int(off_b, 16)
                if not tree.add(offset, level, payload):
                    continue
                primary, extra, gang = _pointers(payload, level, obj.oid)
                dst = obj.indirect if level else obj.l0
                dst[primary] = dst.get(primary, 0) + 1
                if extra:
                    ex = obj.extras
                    for d in extra:
                        ex[d] = ex.get(d, 0) + 1
                if gang:
                    obj.gangs += 1
                if obj.oid == 0 and not level:
                    if offset % dblk != 0:
                        raise ValueError('unaligned meta-dnode L0')
                    put_block(offset, (primary,) + extra)
                continue

            if phase == P_HEADER:
                while i < n:
                    line = batch[i]
                    if line == header_line:
                        i += 1
                        need_obj_row = True
                        break
                    if not line or line.startswith(b'\t\tsegment ['):
                        i += 1
                        continue
                    break
                if need_obj_row or i >= n:
                    continue
                line = batch[i]
                i += 1
                if b'L' in line and _block_match(line):
                    raise ValueError('zdb pointer outside block list')
                s = line.lstrip()
                if not s:
                    continue
                sb0 = s[0]
                if sb0 == 79 and s.startswith(b'Object ') and s.split() == HEADER:
                    header_line = line
                    need_obj_row = True
                elif sb0 == 100 and s.startswith(b'dnode flags:'):
                    raise ValueError('unexpected dnode flags')
                elif line.startswith(b'Spill block: '):
                    raise ValueError('spill block without flag')
                elif has_nl and line == b'Indirect blocks:':
                    raise ValueError('missing flags or unexpected block list')
                elif sb0 == 68 and s.rstrip() == b'Dnode slots:':
                    phase = P_TRAILER
                continue

            line = batch[i]
            i += 1
            if phase == P_FLAGS:
                if line.startswith(b'\tdnode flags:'):
                    raw = line[13:]
                    cached = flags_cache.get(raw)
                    if cached is None:
                        flags = set(raw.split())
                        if not (flags <= FLAGS):
                            raise ValueError('unknown zdb dnode flags at object %d' % obj.oid)
                        cached = bool(flags & SPILL_FLAGS)
                        if len(flags_cache) < 64:
                            flags_cache[raw] = cached
                    obj.spill = cached
                    phase = P_MAXBLKID
                    continue
                s = line.lstrip()
                if b'bonus' in s:
                    # zdb omits dn_nblkptr. Mirror dnode_allocate: SA reserves
                    # one pointer; otherwise fit 128-byte BPs after the 64-byte
                    # core and bonus, capped at three even for large dnodes.
                    bonus = s.split(None, 2)
                    if obj is None or len(bonus) != 3 or bonus[1] != b'bonus' or not bonus[0].isdigit():
                        raise ValueError('invalid dnode bonus row')
                    if bonus[2].strip() == b'System attributes':
                        obj.nblkptr = 1
                    else:
                        obj.nblkptr = min(3, (obj.dnsize - 64 - int(bonus[0])) // 128)
                if s.startswith(b'dnode flags:'):
                    flags = set(s[12:].split())
                    if not (flags <= FLAGS):
                        raise ValueError('unknown zdb dnode flags at object %d' % obj.oid)
                    obj.spill = bool(flags & SPILL_FLAGS)
                    phase = P_MAXBLKID
                elif s.startswith(b'Object ') and s.split() == HEADER:
                    raise ValueError('incomplete zdb object')
                elif line.startswith(b'Spill block: '):
                    raise ValueError('spill block without flag')
                elif has_nl and line == b'Indirect blocks:':
                    raise ValueError('missing flags or unexpected block list')
                elif s.rstrip() == b'Dnode slots:':
                    raise ValueError('incomplete object before trailer')
            elif phase == P_MAXBLKID:
                if line.startswith(b'\tdnode maxblkid: '):
                    rest = line[17:].strip()
                    if rest.isdigit():
                        maxblkid = int(rest)
                        if simple:
                            s_limit = maxblkid + 1
                            if s_limit * dblk != obj.lsize:
                                raise ValueError('maxblkid/lsize mismatch in object %d' % obj.oid)
                        else:
                            tree.set_limit(maxblkid)
                        phase = P_DETAILS
                        continue
                s = line.lstrip()
                if s.startswith(b'Object ') and s.split() == HEADER:
                    raise ValueError('incomplete zdb object')
                if s.startswith(b'dnode flags:'):
                    raise ValueError('unexpected dnode flags')
                m = MAXBLKID_RE.fullmatch(line)
                if not m:
                    raise ValueError('unknown dnode maxblkid format')
                maxblkid = int(m[1])
                if simple:
                    s_limit = maxblkid + 1
                    if s_limit * dblk != obj.lsize:
                        raise ValueError('maxblkid/lsize mismatch in object %d' % obj.oid)
                else:
                    tree.set_limit(maxblkid)
                phase = P_DETAILS
            elif phase == P_SPILL:
                if has_nl and line == b'Indirect blocks:':
                    phase = P_BLOCKS
                    continue
                s = line.lstrip()
                if s.startswith(b'Object ') and s.split() == HEADER:
                    raise ValueError('incomplete zdb object')
                if s.startswith(b'dnode flags:'):
                    raise ValueError('unexpected dnode flags')
                if line.startswith(b'Spill block: '):
                    raise ValueError('spill block without flag')
                raise ValueError('unknown frame following spill block')
            elif phase == P_TRAILER:
                if line.lstrip().startswith(b'Total used:'):
                    slots = int(line.split()[-1])
            elif phase == P_START:
                if line.startswith(b'Dataset '):
                    check(line.startswith(dataset_prefix), 'wrong dataset or not ZPL')
                    match = OBJ_COUNT.search(line)
                    check(match, 'missing zdb object count')
                    expected = int(match[1])
                    phase = P_HEADER

    if cancel is not None and cancel.is_set():
        raise ValueError('zdb parsing cancelled')
    if need_obj_row:
        raise ValueError('bad object row')
    check(phase == P_TRAILER and used == slots and count == expected and meta,
          'incomplete zdb: objects %s/%s, slots %s/%s' % (count, expected, used, slots))


def esc(path: bytes) -> str:
    try:
        s = path.decode("utf-8")
    except UnicodeDecodeError:
        s = path.decode("utf-8", "surrogateescape")
        s = (s.replace("\\", "\\\\").replace("\t", "\\t")
              .replace("\n", "\\n").replace("\r", "\\r"))
        # Bytes that are not UTF-8 become \xNN, so every output file is valid UTF-8.
        return "".join("\\x%02x" % (ord(c) - 0xDC00) if 0xDC80 <= ord(c) <= 0xDCFF else c for c in s)
    if "\\" in s or "\t" in s or "\n" in s or "\r" in s:
        s = (s.replace("\\", "\\\\").replace("\t", "\\t")
              .replace("\n", "\\n").replace("\r", "\\r"))
    return s


@contextmanager
def directory(path):
    fd = os.open('/', DIR)
    try:
        for comp in os.path.abspath(path).split('/'):
            if comp:
                new = os.open(comp, DIR, dir_fd=fd)
                os.close(fd)
                fd = new
        yield fd
    finally:
        os.close(fd)


def source(path, fd):
    rows = capture('df', '-P', path).splitlines()
    check(len(rows) == 2 and os.path.samestat(os.fstat(fd), os.lstat(path)),
          'cannot verify mount for ' + path)
    match = re.match(r'^(.+?)\s+\d+\s+\d+\s+-?\d+\s+\d+%\s+', rows[1])
    check(match, 'cannot parse df for ' + path)
    return match[1]


def check_destination(protected, parent, fd):
    # A child dataset has its own filesystem even when mounted beneath a
    # scanned root. Check the actual source and device, not a path prefix.
    src = source(parent, fd)
    fs = src.partition('@')[0]
    check(fs not in protected and os.fstat(fd).st_dev not in protected.values(),
          'output/work inside an audited filesystem: ' + parent)
    # FreeBSD nullfs reports a lower pathname and a new fsid. Require a
    # real mounted ZFS source, not merely a device different from the scan.
    check(src == fs and fs and fs[0].isalpha() and not any(c in fs for c in '#\t\r\n'),
          'output/work requires a ZFS dataset source: ' + parent)
    name, kind, mounted, mount = capture('zfs', 'list', '-Hp', '-o',
        'name,type,mounted,mountpoint', fs).split('\t')
    check(name == fs and kind == 'filesystem' and mounted == 'yes' and mount.startswith('/') and
          os.path.commonpath([parent, mount]) == os.path.normpath(mount),
          'unverified output/work ZFS mount: ' + parent)
    with directory(mount) as root:
        check(os.fstat(root).st_dev == os.fstat(fd).st_dev and source(mount, root) == fs,
              'output/work ZFS mount mismatch: ' + parent)


def secure_scratch(fd, device):
    # The caller has fchdir'd to the pinned directory. Use . rather than
    # resolving the name again in a potentially group-writable parent.
    def restrict():
        if hasattr(os, 'fchmod'):
            os.fchmod(fd, 0o700)
        else:
            os.chmod('.', 0o700)

    try:
        try:
            restrict()
            check(not os.fstat(fd).st_mode & 0o077, 'inherited access')
        except (OSError, ValueError):
            if not sys.platform.startswith('freebsd'):
                raise
            subprocess.run(['/bin/setfacl', '-b', '.'], env=ENV,
                           stdin=subprocess.DEVNULL, check=True)
            restrict()
        st = os.fstat(fd)
        check(st.st_uid == os.geteuid() and st.st_dev == device and
              not st.st_mode & 0o077, 'unsafe owner, device or permissions')
        # Another writer may have populated it before we removed access.
        check(not os.listdir(fd), 'scratch directory is not empty')
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError('cannot secure scratch; pass --workdir on a private directory: %s' % exc) from exc


@contextmanager
def private_dir(protected, path, *, scratch=False):
    # As in dupscan.OutDir: mkdir must win, then pin and verify before use.
    parent, base = os.path.split(path)
    with directory(parent) as pfd:
        check_destination(protected, parent, pfd)
        os.mkdir(base, 0o700, dir_fd=pfd)
        fd = os.open(base, DIR, dir_fd=pfd)
        try:
            st = os.fstat(fd)
            device = os.fstat(pfd).st_dev
            owned = st.st_uid == os.geteuid() and st.st_dev == device
            if not scratch:
                # Reports may inherit group ACEs on TrueNAS, never world access.
                check(owned and not st.st_mode & 0o007, 'unsafe private directory')
                yield fd
                return
            check(owned, 'unsafe scratch; pass --workdir on a private directory')
            try:
                cwd = os.open('.', DIR)
                try:
                    os.fchdir(fd)
                    try:
                        secure_scratch(fd, device)
                        yield fd
                    finally:
                        os.fchdir(cwd)
                finally:
                    os.close(cwd)
            finally:
                # Never remove foreign entries or mask an admission failure.
                failed = sys.exc_info()[0] is not None
                try:
                    if os.path.samestat(st, os.lstat(base, dir_fd=pfd)):
                        os.rmdir(base, dir_fd=pfd)
                except OSError as exc:
                    if not failed or exc.errno not in (errno.ENOENT, errno.ENOTEMPTY, errno.EEXIST):
                        raise
        finally:
            os.close(fd)


def create(fd, name):
    f = open(os.open(name, NEW, 0o600, dir_fd=fd), 'w', encoding='utf-8', buffering=1048576)
    st = os.fstat(f.fileno())
    if (st.st_uid != os.geteuid() or not stat.S_ISREG(st.st_mode) or
            st.st_nlink != 1 or st.st_mode & 0o007):
        f.close()
        raise ValueError('unsafe output file')
    return f


def init_db(db):
    db.executescript("""
        PRAGMA page_size=16384;
        PRAGMA cache_size=-262144;
        PRAGMA journal_mode=OFF;
        PRAGMA synchronous=OFF;
        PRAGMA temp_store=MEMORY;
        PRAGMA locking_mode=EXCLUSIVE;
        CREATE TABLE paths(oid INTEGER,path BLOB,kind TEXT,size INTEGER,links INTEGER,
                           excluded INTEGER,gen INTEGER,PRIMARY KEY(oid,path)) WITHOUT ROWID;
        CREATE TABLE blocks(off INTEGER PRIMARY KEY,dev INTEGER,extra TEXT);
    """)


@contextmanager
def index(protected, workdir):
    # No sort scratch on /var. Both large tables are naturally ordered.
    path = os.path.join(workdir, '.metaaudit-' + secrets.token_hex(12))
    with private_dir(protected, path, scratch=True) as fd:
        dbfd = os.open('scan.sqlite', NEW, 0o600, dir_fd=fd)
        try:
            os.close(dbfd)
            with closing(sqlite3.connect('scan.sqlite')) as db:
                init_db(db)
                yield db
        finally:
            os.unlink('scan.sqlite', dir_fd=fd)


def snapshot(ds, override):
    name, kind, mounted, mount = capture('zfs', 'list', '-Hp', '-o',
        'name,type,mounted,mountpoint', ds).split('\t')
    check(name == ds and kind == 'filesystem' and mounted == 'yes' and mount.startswith('/'),
          ds + ' must be a mounted filesystem, not a zvol')
    best = None
    with pipe('zfs', 'list', '-Hp', '-d', '1', '-t', 'snapshot', '-o',
              'name,createtxg,guid', ds) as rows:
        for row in rows:
            full, txg, guid = os.fsdecode(row).rstrip('\n').split('\t')
            parent, snap = full.split('@')
            if parent == ds and (snap == override if override else snap.startswith('auto-')):
                item = (int(txg), full, guid, os.path.join(mount, '.zfs', 'snapshot', snap))
                if best is None or best < item:
                    best = item
    check(best, 'no matching existing snapshot: ' + ds)
    return mount, best[1:]


class Progress:
    message = 'starting'

    def log(self, done):
        while not done.wait(60):
            print(self.message, file=sys.stderr, flush=True)


def _open_checked(parent_fd, name, exp_dev, exp_ino):
    child = os.open(name, DIR, dir_fd=parent_fd)
    try:
        st = os.fstat(child)
        if st.st_dev != exp_dev or st.st_ino != exp_ino:
            raise ValueError('directory changed during walk')
        return child
    except BaseException:
        os.close(child)
        raise


def _open_rel_dir(root, rel_parts, exp_dev, exp_ino):
    fd = root
    close_fd = False
    try:
        for comp in rel_parts:
            nxt = os.open(comp, DIR, dir_fd=fd)
            if close_fd:
                os.close(fd)
            fd = nxt
            close_fd = True
        st = os.fstat(fd)
        if st.st_dev != exp_dev or st.st_ino != exp_ino:
            raise ValueError('directory changed during walk')
        return fd
    except BaseException:
        if close_fd:
            os.close(fd)
        raise


def _q_put(q, item, cancel):
    while not cancel.is_set():
        try:
            q.put(item, timeout=0.05)
            return True
        except queue.Full:
            continue
    return False


class _WalkCancelled(ValueError):
    pass


def walk(db, root, target, excludes, progress, jobs=1, cancel=None):
    rootstat = os.fstat(root)
    root_dev = rootstat.st_dev
    put = db.cursor()
    sql = 'INSERT INTO paths VALUES(?,?,?,?,?,?,?)'
    # The root alone can have a synthetic snapshot inode. Reserve slot 0
    # until zdb supplies the snapshot master node's ROOT entry.
    put.execute(sql, (0, b'.', 'directory', rootstat.st_size, rootstat.st_nlink, 0, getattr(rootstat, 'st_gen', None)))

    _lstat = os.lstat
    _fsencode = os.fsencode
    _isdir = stat.S_ISDIR
    _isreg = stat.S_ISREG

    if jobs <= 1:
        skipped = 0
        count = 1
        batch = []

        def descend(fd, prefix, excluded):
            nonlocal count, skipped
            if cancel is not None and cancel.is_set():
                return
            subdirs = []
            with os.scandir(fd) as entries:
                for entry in entries:
                    name = _fsencode(entry.name)
                    if name == b'.zfs':
                        continue
                    st = _lstat(name, dir_fd=fd)
                    if st.st_dev != root_dev:
                        skipped += 1
                        continue
                    path = prefix + name
                    mode = st.st_mode
                    kind = 'directory' if _isdir(mode) else ('file' if _isreg(mode) else 'other')
                    blocked = 1 if (excluded or name in excludes) else 0
                    batch.append((st.st_ino, path, kind, st.st_size, st.st_nlink, blocked, getattr(st, 'st_gen', None)))
                    count += 1
                    if len(batch) >= 8192:
                        batch.sort()
                        put.executemany(sql, batch)
                        batch.clear()
                        progress.message = '%s: walked %d names' % (target, count)
                    if kind == 'directory':
                        subdirs.append((name, st.st_dev, st.st_ino, path, bool(blocked)))
            for name, sdev, sino, path, blocked in subdirs:
                if cancel is not None and cancel.is_set():
                    return
                child = _open_checked(fd, name, sdev, sino)
                try:
                    descend(child, path + b'/', blocked)
                finally:
                    os.close(child)

        descend(root, b'', False)
        if cancel is not None and cancel.is_set():
            raise _WalkCancelled('snapshot walk cancelled')
        if batch:
            batch.sort()
            put.executemany(sql, batch)
            batch.clear()
        db.commit()
        return count, skipped

    # Parallel bounded-FD walk with dedicated main-thread SQLite writer.
    if cancel is None:
        cancel = threading.Event()
    try:
        soft_nofile = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        if soft_nofile <= 0:
            soft_nofile = 1024
    except (OSError, ValueError):
        soft_nofile = 1024
    max_local_fds = max(2, min(16, (soft_nofile - 32) // (2 * jobs)))

    cond = threading.Condition()
    pending = deque([((), root_dev, rootstat.st_ino, False)])
    inflight = 1
    idle_workers = 0
    work_done = False
    first_error = [None]
    batch_q = queue.Queue(maxsize=max(16, jobs * 4))
    _BATCH, _DONE, _ERR = 0, 1, 2

    def worker():
        nonlocal inflight, idle_workers, work_done
        local_batch = []
        local_skipped = 0
        local_stack = []
        cur_fd = -1
        cur_close = False

        def flush_batch():
            if not local_batch:
                return True
            local_batch.sort()
            chunk = list(local_batch)
            local_batch.clear()
            return _q_put(batch_q, (_BATCH, chunk), cancel)

        def close_all():
            nonlocal cur_fd, cur_close
            if cur_close and cur_fd >= 0:
                try:
                    os.close(cur_fd)
                except OSError:
                    pass
            cur_fd, cur_close = -1, False
            while local_stack:
                sfd, sclose = local_stack.pop()[:2]
                if sclose and sfd >= 0:
                    try:
                        os.close(sfd)
                    except OSError:
                        pass

        try:
            while not cancel.is_set():
                with cond:
                    while not pending and not work_done and not cancel.is_set():
                        idle_workers += 1
                        cond.wait(timeout=0.05)
                        idle_workers -= 1
                    if cancel.is_set() or (work_done and not pending):
                        break
                    rel_parts, exp_dev, exp_ino, excluded = pending.popleft()

                if not rel_parts:
                    cur_fd, cur_close, prefix = root, False, b''
                else:
                    cur_fd = _open_rel_dir(root, rel_parts, exp_dev, exp_ino)
                    cur_close = True
                    prefix = b'/'.join(rel_parts) + b'/'

                while not cancel.is_set():
                    subdirs = []
                    with os.scandir(cur_fd) as entries:
                        seen = 0
                        for entry in entries:
                            seen += 1
                            if (seen & 255) == 0 and cancel.is_set():
                                break
                            name = _fsencode(entry.name)
                            if name == b'.zfs':
                                continue
                            st = _lstat(name, dir_fd=cur_fd)
                            if st.st_dev != root_dev:
                                local_skipped += 1
                                continue
                            path = prefix + name
                            mode = st.st_mode
                            kind = 'directory' if _isdir(mode) else ('file' if _isreg(mode) else 'other')
                            blocked = 1 if (excluded or name in excludes) else 0
                            local_batch.append((st.st_ino, path, kind, st.st_size, st.st_nlink, blocked, getattr(st, 'st_gen', None)))
                            if len(local_batch) >= 4096 and not flush_batch():
                                break
                            if kind == 'directory':
                                subdirs.append((name, st.st_dev, st.st_ino, path, bool(blocked)))
                    if cancel.is_set():
                        break

                    if len(subdirs) > 1 and (idle_workers > 0 or len(pending) < jobs * 2):
                        share = subdirs[1:]
                        subdirs = subdirs[:1]
                        with cond:
                            for sname, sdev, sino, _, sblk in share:
                                pending.append((rel_parts + (sname,), sdev, sino, sblk))
                                inflight += 1
                            cond.notify_all()

                    if len(subdirs) == 1:
                        sname, sdev, sino, spath, sblk = subdirs[0]
                        child = _open_checked(cur_fd, sname, sdev, sino)
                        if cur_close:
                            os.close(cur_fd)
                        cur_fd, cur_close = child, True
                        rel_parts = rel_parts + (sname,)
                        prefix, excluded = spath + b'/', sblk
                        continue

                    if len(subdirs) > 1 and len(local_stack) < max_local_fds:
                        sname, sdev, sino, spath, sblk = subdirs[0]
                        child = _open_checked(cur_fd, sname, sdev, sino)
                        local_stack.append((cur_fd, cur_close, rel_parts, deque(subdirs[1:])))
                        cur_fd, cur_close = child, True
                        rel_parts = rel_parts + (sname,)
                        prefix, excluded = spath + b'/', sblk
                        continue

                    if len(subdirs) > 1:
                        with cond:
                            for sname, sdev, sino, _, sblk in subdirs:
                                pending.append((rel_parts + (sname,), sdev, sino, sblk))
                                inflight += 1
                            cond.notify_all()

                    if cur_close:
                        os.close(cur_fd)
                    cur_fd, cur_close = -1, False

                    if not local_stack:
                        break
                    pfd, pclose, prel, prest = local_stack[-1]
                    sname, sdev, sino, spath, sblk = prest.popleft()
                    child = _open_checked(pfd, sname, sdev, sino)
                    if not prest:
                        local_stack.pop()
                        if pclose:
                            os.close(pfd)
                    cur_fd, cur_close = child, True
                    rel_parts = prel + (sname,)
                    prefix, excluded = spath + b'/', sblk

                close_all()
                if cancel.is_set():
                    break
                if len(local_batch) >= 2048:
                    flush_batch()
                with cond:
                    inflight -= 1
                    if inflight == 0:
                        work_done = True
                        cond.notify_all()

            if not cancel.is_set():
                flush_batch()
                _q_put(batch_q, (_DONE, local_skipped), cancel)
        except Exception as exc:
            with cond:
                if first_error[0] is None:
                    first_error[0] = exc
                work_done = True
                cancel.set()
                cond.notify_all()
            try:
                batch_q.put_nowait((_ERR, exc))
            except queue.Full:
                pass
        finally:
            close_all()

    # Register every thread before starting any of them.
    threads = [threading.Thread(target=worker, daemon=True) for _ in range(jobs)]
    started = []
    count = 1
    skipped = 0
    finished = 0
    try:
        for t in threads:
            t.start()
            started.append(t)
        while finished < jobs and not cancel.is_set():
            try:
                tag, payload = batch_q.get(timeout=0.05)
            except queue.Empty:
                continue
            if tag == _BATCH:
                put.executemany(sql, payload)
                count += len(payload)
                progress.message = '%s: walked %d names' % (target, count)
            elif tag == _DONE:
                skipped += payload
                finished += 1
            elif tag == _ERR:
                break
    except BaseException:
        cancel.set()
        with cond:
            work_done = True
            cond.notify_all()
        raise
    finally:
        with cond:
            if first_error[0] is not None or cancel.is_set():
                work_done = True
                cond.notify_all()
        while True:
            try:
                batch_q.get_nowait()
            except queue.Empty:
                break
        for t in started:
            t.join()

    if first_error[0] is not None:
        raise first_error[0]
    if cancel.is_set():
        raise _WalkCancelled('snapshot walk cancelled')
    db.commit()
    return count, skipped


OBJECTS = ('snapshot object path type size dnsize spill dnode_block_vdev_class '
           'zap_raidz_blocks zap_special_blocks indirect_raidz_blocks indirect_special_blocks '
           'class rewrite_reason dnode_offset dnode_vdev dnode_extra_vdevs lsize links l0_vdev_counts '
           'indirect_vdev_counts extra_vdev_counts gang_blocks excluded zap_kind spill_vdev '
           'spill_vdev_id spill_extra_vdevs spill_touch')
TOUCHES = 'snapshot object path type reason dnode_offset zap_kind zap_raidz_blocks touches_needed'
METRICS = ('objects spill_count spill_bytes raidz_dnode_blocks touches_needed rewrite_bytes '
           'rewrite_count rewrite_indirect_only_bytes rewrite_both_bytes dirspill_count other_spill_count '
           'spill_touch_count spill_touch_bytes spill_touch_overlap_count spill_unknown_count '
           'fat_zap_dirs selected_paths '
           'touch_objects ok_objects zap_raidz_blocks zap_special_blocks '
           'indirect_raidz_blocks indirect_special_blocks spill_special_inferred_count').split()
N_METRICS = len(METRICS)
_M_IDX = {k: i for i, k in enumerate(METRICS)}
(
    M_OBJECTS, M_SPILL_COUNT, M_SPILL_BYTES, M_RAIDZ_DNODE_BLOCKS, M_TOUCHES_NEEDED,
    M_REWRITE_BYTES, M_REWRITE_COUNT, M_REWRITE_INDIRECT_ONLY_BYTES, M_REWRITE_BOTH_BYTES,
    M_DIRSPILL_COUNT, M_OTHER_SPILL_COUNT, M_SPILL_TOUCH_COUNT, M_SPILL_TOUCH_BYTES,
    M_SPILL_TOUCH_OVERLAP_COUNT, M_SPILL_UNKNOWN_COUNT, M_FAT_ZAP_DIRS, M_SELECTED_PATHS,
    M_TOUCH_OBJECTS, M_OK_OBJECTS, M_ZAP_RAIDZ_BLOCKS, M_ZAP_SPECIAL_BLOCKS,
    M_INDIRECT_RAIDZ_BLOCKS, M_INDIRECT_SPECIAL_BLOCKS, M_SPECIAL_INFERRED,
) = range(N_METRICS)


def row(file, *values):
    file.write('\t'.join(map(str, values)) + '\n')


def counts(counter):
    if not counter:
        return '-'
    if len(counter) == 1:
        k, v = next(iter(counter.items()))
        return f'{k}:{v}'
    return ','.join(f'{k}:{v}' for k, v in sorted(counter.items()))


def by_class(counter, classes):
    result = Counter()
    for dev, n in counter.items():
        result[classes[dev]] += n
    return result


class Totals:
    """Keep even millions of distinct top-level dirs off the Python heap."""
    def __init__(self, db):
        self.db = db
        self.all = [0] * N_METRICS
        self.pending = {}
        db.execute('CREATE TABLE tops(top BLOB PRIMARY KEY,' + ','.join(METRICS) + ') WITHOUT ROWID')
        self.sql = ('INSERT INTO tops VALUES(?' + ',?' * N_METRICS +
                    ') ON CONFLICT(top) DO UPDATE SET ' +
                    ','.join(f'{k}={k}+excluded.{k}' for k in METRICS))

    def get_row(self, top):
        r = self.pending.get(top)
        if r is None:
            if len(self.pending) >= 4096:
                self.flush()
            r = [0] * N_METRICS
            self.pending[top] = r
        return r

    def add(self, top, **values):
        r = self.get_row(top)
        for k, v in values.items():
            if v:
                r[_M_IDX[k]] += v

    def flush(self):
        if not self.pending:
            return
        all_row = self.all
        rows = []
        for top, vals in self.pending.items():
            for i in range(N_METRICS):
                all_row[i] += vals[i]
            rows.append((top, *vals))
        self.db.executemany(self.sql, rows)
        self.pending.clear()

    def report(self, out, target, raidz):
        self.flush()
        self.all[M_RAIDZ_DNODE_BLOCKS] = raidz
        row(out, target, 'dataset', '-', *self.all)
        for top, *vals in self.db.execute('SELECT * FROM tops ORDER BY top'):
            row(out, target, 'top', esc(top), *vals)


def receive_history(pool):
    # Renames and recursive receives make path matching unreliable. Veto the
    # whole pool on a receive signal. Never log raw history or property values.
    try:
        found = False
        with pipe('zpool', 'history', '-i', pool) as rows:
            for row in rows:
                if b'receive' in row.lower() or b'recv' in row.lower():
                    found = True
        return found
    except (OSError, subprocess.SubprocessError):
        return True


def inference_window(db, classes, start, end, received):
    # Check the complete walk before emitting even the first spill decision.
    classes.gen_window = None
    classes.foreign = received or not 0 < start <= end < 2**63 or bool(db.execute(
        'SELECT 1 FROM paths WHERE oid != 0 AND gen NOT BETWEEN ? AND ? LIMIT 1',
        (start, end)).fetchone())
    if not classes.foreign:
        classes.gen_window = start, end


def spill_location(obj, dnclass, classes):
    if not obj.spill:
        return '-'
    if obj.spill_embedded:
        return 'embedded'
    if obj.spill_devs:
        return classes[obj.spill_devs[0]]
    if getattr(classes, 'foreign', False):
        return 'unknown'
    # A spill write dirties the dnode, but a dnode write need not move
    # the spill. A special dnode therefore proves nothing about an old spill.
    if dnclass == 'raidz':
        return 'raidz-inferred'
    cutoff = getattr(classes, 'newest_special', None)
    window = getattr(classes, 'gen_window', None)
    if (dnclass == 'special' and cutoff and window and obj.gen and
            window[0] <= obj.gen <= window[1] and obj.gen > cutoff + SPECIAL_MARGIN):
        return 'special-inferred'
    return 'unknown'


def classify(obj, kind, dnode, zap, indirect, location='unknown'):
    if kind == 'file' and indirect:
        return 'REWRITE', 'indirect'
    if obj.spill:
        if kind == 'directory':
            return 'DIRSPILL', '-'
        if kind != 'file':
            return 'OTHERSPILL', '-'
        if location not in ('special', 'embedded', 'special-inferred'):
            return 'SPILL_TOUCH', '-'
    if dnode == 'raidz' or (kind == 'directory' and (zap or indirect)):
        return 'TOUCH', '-'
    return 'OK', '-'


def _iter_path_rows(db):
    cur = db.execute('SELECT * FROM paths ORDER BY oid,path')
    while True:
        batch = cur.fetchmany(4096)
        if not batch:
            return
        yield from batch


def _audit_stream(db, parsed, flush_blocks, stats, target, classes, objects, touches, summary, progress):
    totals = Totals(db)
    get_top = totals.get_row
    obj_write = objects.write
    touch_write = touches.write
    _esc = esc
    _counts = counts
    _spill_location = spill_location
    _classify = classify
    single_one = {d: f'{d}:1' for d in classes}
    out_buf = []
    out_append = out_buf.append
    parsed_count = pathless = pathless_spill = 0
    unselected_blocks = unselected_zap_dirs = unselected_spill_files = 0

    def select(item, reason, off):
        top, oid, path, kind, zap_kind, zr = item
        # One path per ZAP, but a fat directory needs a per-leaf strategy.
        cost = zr if (zap_kind == 'fat' and zr > 1) else 1
        touch_write(f'{target}\t{oid}\t{_esc(path)}\t{kind}\t{reason}\t{off}\t{zap_kind}\t{zr}\t{cost}\n')
        tr = get_top(top)
        tr[M_TOUCHES_NEEDED] += cost
        tr[M_SELECTED_PATHS] += 1

    # ZFS object IDs count 512-byte slots even when dnsize > 512. A directory
    # ZAP action covers its own dnode as well. Delay the plain representative
    # until the end of the group so we never issue a redundant touch.
    master = next(parsed, None)
    check(master and master.oid == 1 and master.root_id > 1, 'missing ZPL master ROOT entry')
    flush_blocks()
    check(not db.execute('SELECT 1 FROM paths WHERE oid=?', (master.root_id,)).fetchone(),
          'ZPL root conflicts with a descendant inode')
    db.execute('UPDATE paths SET oid=? WHERE oid=0', (master.root_id,))
    names = _iter_path_rows(db)
    current = next(names, None)
    blocks_iter = iter(db.execute('SELECT off,dev,extra FROM blocks ORDER BY off'))
    blk_cur = next(blocks_iter, None)

    cur_off = -1
    dev = 0
    copies = '-'
    dnclass = ''
    is_dn_raidz = False
    candidate = None
    covered = False
    tops = set()

    first = True
    while True:
        if first:
            obj = master
            first = False
        else:
            obj = next(parsed, None)
            if obj is None:
                break

        off = (obj.oid >> 5) << 14
        if off != cur_off:
            if cur_off >= 0 and is_dn_raidz and not covered:
                if candidate:
                    select(candidate, 'DNODE', cur_off)
                else:
                    unselected_blocks += 1
            cur_off = off
            while blk_cur is not None and blk_cur[0] < off:
                blk_cur = next(blocks_iter, None)
            if blk_cur is None or blk_cur[0] != off:
                raise ValueError('no L0 for dnode offset %d' % off)
            dev, copies = blk_cur[1], blk_cur[2]
            dnclass = classes[dev]
            is_dn_raidz = dnclass == 'raidz'
            candidate = None
            covered = False
            tops.clear()

        parsed_count += 1
        if parsed_count % 1000 == 0:
            progress.message = '%s: zdb %d objects' % (target, parsed_count)
        obj_l0 = obj.l0
        obj_ind = obj.indirect
        obj_ext = obj.extras
        if obj_l0:
            for d in obj_l0:
                if d not in classes:
                    raise ValueError('unknown DVA vdev in object %d' % obj.oid)
        if obj_ind:
            for d in obj_ind:
                if d not in classes:
                    raise ValueError('unknown DVA vdev in object %d' % obj.oid)
        if obj_ext:
            for d in obj_ext:
                if d not in classes:
                    raise ValueError('unknown DVA vdev in object %d' % obj.oid)
        if current is None or current[0] > obj.oid:
            pathless += 1
            if obj.spill:
                pathless_spill += 1
            continue
        if current[0] != obj.oid:
            raise ValueError('snapshot inode absent from zdb: %s' % current[0])
        oid, path, kind, size, links, excluded, stat_gen = current
        # CORE hides encrypted bonuses. Its snapshot lstat exposes the ZPL
        # generation even there. Never use the synthetic root for this join.
        if obj.spill and kind in ('file', 'directory') and stat_gen and path != b'.':
            check(obj.gen is None or obj.gen == stat_gen, 'ZPL gen mismatch')
            obj.gen = stat_gen
        if kind != 'other' and kind != obj.kind:
            raise ValueError('type mismatch at object %d' % oid)
        slash = path.find(b'/')
        top = path[:slash] if slash >= 0 else (path if kind == 'directory' else b'.')

        if kind == 'directory' and obj_l0:
            zr = zs = 0
            for d, cnt in obj_l0.items():
                c = classes[d]
                if c == 'raidz':
                    zr += cnt
                elif c == 'special':
                    zs += cnt
        else:
            zr = zs = 0
        if obj_ind:
            ir = ins = 0
            for d, cnt in obj_ind.items():
                c = classes[d]
                if c == 'raidz':
                    ir += cnt
                elif c == 'special':
                    ins += cnt
        else:
            ir = ins = 0

        if not obj.spill and not ir and kind == 'file':
            location = '-'
            action = 'TOUCH' if is_dn_raidz else 'OK'
            reason = '-'
            spill_touch = False
        else:
            location = _spill_location(obj, dnclass, classes)
            action, reason = _classify(obj, kind, dnclass, zr, ir, location)
            spill_touch = kind == 'file' and location in ('raidz', 'raidz-inferred', 'unknown')
        nbytes = size if kind == 'file' else 0

        tr = get_top(top)
        tr[M_OBJECTS] += 1
        if obj.spill:
            tr[M_SPILL_COUNT] += 1
            if nbytes:
                tr[M_SPILL_BYTES] += nbytes
        if action == 'OK':
            tr[M_OK_OBJECTS] += 1
        elif action == 'TOUCH':
            tr[M_TOUCH_OBJECTS] += 1
        elif action == 'REWRITE':
            tr[M_REWRITE_COUNT] += 1
            if nbytes:
                tr[M_REWRITE_BYTES] += nbytes
            if spill_touch:
                tr[M_SPILL_TOUCH_OVERLAP_COUNT] += 1
        elif action == 'SPILL_TOUCH':
            tr[M_SPILL_TOUCH_COUNT] += 1
            if nbytes:
                tr[M_SPILL_TOUCH_BYTES] += nbytes
        elif action == 'DIRSPILL':
            tr[M_DIRSPILL_COUNT] += 1
        elif action == 'OTHERSPILL':
            tr[M_OTHER_SPILL_COUNT] += 1
        if ir and nbytes:
            if obj.spill:
                tr[M_REWRITE_BOTH_BYTES] += nbytes
            else:
                tr[M_REWRITE_INDIRECT_ONLY_BYTES] += nbytes
        if location == 'unknown':
            tr[M_SPILL_UNKNOWN_COUNT] += 1
        elif location == 'special-inferred':
            tr[M_SPECIAL_INFERRED] += 1
        if obj.zap_kind == 'fat':
            tr[M_FAT_ZAP_DIRS] += 1
        if zr:
            tr[M_ZAP_RAIDZ_BLOCKS] += zr
        if zs:
            tr[M_ZAP_SPECIAL_BLOCKS] += zs
        if ir:
            tr[M_INDIRECT_RAIDZ_BLOCKS] += ir
        if ins:
            tr[M_INDIRECT_SPECIAL_BLOCKS] += ins

        if is_dn_raidz and top not in tops:
            tops.add(top)
            tr[M_RAIDZ_DNODE_BLOCKS] += 1
        eligible = not excluded and (kind == 'directory' or (kind == 'file' and links == 1))
        if kind == 'directory' and (zr or ir):
            if eligible:
                select((top, oid, path, kind, obj.zap_kind, zr),
                       'ZAP+DNODE' if is_dn_raidz and not covered else 'ZAP', off)
                covered = True
            else:
                unselected_zap_dirs += 1
        elif action == 'SPILL_TOUCH':
            if eligible:
                select((top, oid, path, kind, obj.zap_kind, zr),
                       'SPILL_TOUCH+DNODE' if is_dn_raidz and not covered else 'SPILL_TOUCH', off)
                covered = True
            else:
                unselected_spill_files += 1
        elif (eligible and is_dn_raidz and action in ('TOUCH', 'DIRSPILL')
              and (not candidate or kind == 'file')):
            candidate = (top, oid, path, kind, obj.zap_kind, zr)

        if not obj_l0:
            l0_s = '-'
        elif len(obj_l0) == 1:
            k, v = next(iter(obj_l0.items()))
            l0_s = single_one[k] if v == 1 else f'{k}:{v}'
        else:
            l0_s = _counts(obj_l0)
        ind_s = '-' if not obj_ind else _counts(obj_ind)
        ext_s = '-' if not obj_ext else _counts(obj_ext)
        sdevs = obj.spill_devs
        if sdevs:
            sdev0 = sdevs[0]
            sdev_ex = ','.join(map(str, sdevs[1:])) if len(sdevs) > 1 else '-'
        else:
            sdev0 = '-'
            sdev_ex = '-'
        spill_i = 1 if obj.spill else 0
        stouch_i = 1 if spill_touch else 0
        out_append(
            f'{target}\t{oid}\t{_esc(path)}\t{kind}\t{size}\t{obj.dnsize}\t{spill_i}\t'
            f'{dnclass}\t{zr}\t{zs}\t{ir}\t{ins}\t{action}\t{reason}\t{off}\t{dev}\t{copies}\t'
            f'{obj.lsize}\t{links}\t{l0_s}\t{ind_s}\t{ext_s}\t{obj.gangs}\t{excluded}\t'
            f'{obj.zap_kind}\t{location}\t{sdev0}\t{sdev_ex}\t{stouch_i}\n')
        current = next(names, None)
        while current and current[0] == oid:
            out_append(
                f'{target}\t{oid}\t{_esc(current[1])}\t{kind}\t{size}\t{obj.dnsize}\t{spill_i}\t'
                f'{dnclass}\t{zr}\t{zs}\t{ir}\t{ins}\t{action}\t{reason}\t{off}\t{dev}\t{copies}\t'
                f'{obj.lsize}\t{links}\t{l0_s}\t{ind_s}\t{ext_s}\t{obj.gangs}\t{current[5]}\t'
                f'{obj.zap_kind}\t{location}\t{sdev0}\t{sdev_ex}\t{stouch_i}\n')
            current = next(names, None)
        if len(out_buf) >= 1024:
            obj_write(''.join(out_buf))
            out_buf.clear()

    if cur_off >= 0 and is_dn_raidz and not covered:
        if candidate:
            select(candidate, 'DNODE', cur_off)
        else:
            unselected_blocks += 1
    if out_buf:
        obj_write(''.join(out_buf))
        out_buf.clear()

    check(current is None, 'unmatched paths after zdb EOF')
    progress.message = target + ': summarizing'
    totals.report(summary, target, stats['raidz'])
    print('# %s pathless=%d pathless_spill=%d raidz_blocks_without_eligible_touch=%d '
          'unselected_zap_dirs=%d unselected_spill_files=%d' %
          (target, pathless, pathless_spill, unselected_blocks,
           unselected_zap_dirs, unselected_spill_files), file=summary)


def audit(db, lines, target, classes, objects, touches, summary, progress):
    stats = {'raidz': 0}
    block_buf = []
    block_sql = 'INSERT INTO blocks VALUES(?,?,?)'

    def put_block(off, devs):
        for dev in devs:
            if dev not in classes:
                raise ValueError('unknown meta-dnode vdev %d' % dev)
        if classes[devs[0]] == 'raidz':
            stats['raidz'] += 1
        extra = ','.join(map(str, devs[1:])) if len(devs) > 1 else '-'
        block_buf.append((off, devs[0], extra))
        if len(block_buf) >= 4096:
            db.executemany(block_sql, block_buf)
            block_buf.clear()

    def flush_blocks():
        if block_buf:
            db.executemany(block_sql, block_buf)
            block_buf.clear()

    parsed = parse_zdb(lines, target, put_block, classes)
    _audit_stream(db, parsed, flush_blocks, stats, target, classes, objects, touches, summary, progress)


class _QueuedStream:
    """File-like adapter over raw byte chunks pushed by a background reader thread."""
    def __init__(self, q, cancel, err_box):
        self._q = q
        self._cancel = cancel
        self._err = err_box
        self._eof = False

    def read(self, _size=262144):
        if self._eof:
            return b''
        while True:
            cancelled = self._cancel.is_set()
            if self._err[0] is not None:
                raise self._err[0]
            if cancelled:
                raise ValueError('zdb read cancelled')
            try:
                chunk = self._q.get(timeout=0.05)
            except queue.Empty:
                continue
            if chunk is None:
                self._eof = True
                if self._err[0] is not None:
                    raise self._err[0]
                return b''
            return chunk


def scan_dataset(db, root, zdb_lines, target, guid, excludes, classes, objects, touches,
                 summary, progress, jobs=DEFAULT_JOBS, on_cancel=None, provenance=None):
    """Run the snapshot walk concurrently with zdb streaming.

    A lightweight daemon reader drains raw 256 KiB chunks from zdb (releasing
    the GIL during C I/O) into a bounded queue (<= 128 MiB) so zdb runs at full
    speed during walk() and never stalls on pipe buffers during audit().
    SQLite and output files are touched exclusively by the main thread.
    """
    cancel = threading.Event()
    raw_q = queue.Queue(maxsize=256)
    reader_err = [None]
    read_fn = getattr(zdb_lines, 'read1', None) or zdb_lines.read

    def reader():
        try:
            while not cancel.is_set():
                chunk = read_fn(262144)
                if not chunk:
                    _q_put(raw_q, None, cancel)
                    return
                if not _q_put(raw_q, chunk, cancel):
                    return
        except Exception as exc:
            reader_err[0] = exc
            cancel.set()
            try:
                raw_q.put_nowait(None)
            except queue.Full:
                pass

    # Register reader thread before starting.
    reader_thread = threading.Thread(target=reader, daemon=True)
    started_reader = False
    try:
        reader_thread.start()
        started_reader = True

        try:
            n, skipped = walk(db, root, target, excludes, progress, jobs=jobs, cancel=cancel)
        except _WalkCancelled:
            if reader_err[0] is not None:
                raise reader_err[0] from None
            raise
        if reader_err[0] is not None:
            raise reader_err[0]
        print('# %s guid=%s names=%d skipped_other_dev=%d' % (target, guid, n, skipped), file=summary)
        if provenance is not None:
            inference_window(db, classes, *provenance)
            print('# spill_inference', target, 'dataset_txg=%d snapshot_txg=%d receive_veto=%s' % provenance,
                  'foreign_or_unverified=%s margin=%d' % (classes.foreign, SPECIAL_MARGIN), file=summary)
        progress.message = target + ': reading zdb'
        stream = _QueuedStream(raw_q, cancel, reader_err)
        audit(db, stream, target, classes, objects, touches, summary, progress)
        return n, skipped
    except BaseException:
        cancel.set()
        if on_cancel is not None:
            try:
                on_cancel()
            except OSError:
                pass
        raise
    finally:
        if started_reader:
            while True:
                try:
                    raw_q.get_nowait()
                except queue.Empty:
                    break
            reader_thread.join()


def rewrite_available():
    # No operands: ask only for the command usage, never a file to rewrite.
    usage = subprocess.run(['zfs', 'rewrite'], env=ENV, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout
    if re.search(rb"(?:unrecognized|unknown|invalid) command.*rewrite", usage, re.I):
        return 'no'
    if re.search(rb'(?im)^\s*(?:usage:\s*)?(?:zfs\s+)?rewrite\s+', usage):
        return 'yes'
    raise ValueError('unrecognized zfs rewrite usage response')


def configuration(pool, cache):
    if cache:
        flags = ['-U', os.path.abspath(cache)]
        return flags, capture('zdb', '-C', *flags, pool)
    fallback = '/data/zfs/zpool.cache'

    def probe(*flags):
        return subprocess.run(['zdb', '-C', *flags, pool], env=ENV,
                              stdin=subprocess.DEVNULL, capture_output=True)

    first = probe()
    result, flags = first, []
    diagnostics = os.fsdecode(first.stderr)
    try:
        if first.returncode and os.path.isfile(fallback):
            flags = ['-U', fallback]
            result = probe(*flags)
            if not result.returncode:
                miss = "zdb: can't open '%s': No such file or directory" % pool
                diagnostics = ''.join(line for line in diagnostics.splitlines(True)
                                      if line.rstrip('\n') != miss)
    finally:
        sys.stderr.write(diagnostics)
    if result is not first:
        sys.stderr.write(os.fsdecode(result.stderr))
    result.check_returncode()
    return flags, os.fsdecode(result.stdout).rstrip('\n')


def run(args, progress):
    pool = args.pool
    check(pool and pool[0].isalpha() and not set('/@#\t\n\r') & set(pool), 'invalid pool')
    check(len(set(args.datasets)) == len(args.datasets), 'duplicate dataset')
    targets = []
    protected = {}
    for ds in args.datasets:
        check(ds.split('/')[0] == pool and not set('@#\t\n\r') & set(ds), 'invalid dataset: ' + ds)
        mount, target = snapshot(ds, args.snapshot)
        with directory(mount) as live:
            check(source(mount, live) == ds, 'unexpected live mount source for ' + ds)
            protected[ds] = os.fstat(live).st_dev
        targets.append(target)
    flags, config = configuration(pool, args.cachefile)
    classes = vdevs(config, capture('zpool', 'status', '-g', pool))
    rewrite = rewrite_available()
    received = receive_history(pool)
    out = os.path.abspath(args.out)
    work = os.path.abspath(args.workdir) if args.workdir else out
    excludes = set(map(os.fsencode, args.exclude_name))
    jobs = getattr(args, 'jobs', DEFAULT_JOBS)
    if args.workdir:
        with directory(work) as parent:
            check_destination(protected, work, parent)
    with private_dir(protected, out) as fd, create(fd, 'summary.txt') as summary:
        print('# DVA[0] classes:', ' '.join('%s=%s' % pair for pair in classes.items()), file=summary)
        print('# newest_special_create_txg=%d' % classes.newest_special, file=summary)
        print('# zfs_rewrite_available=' + rewrite, file=summary)
        print('# DVA[0] decides placement. Without spill DVAs: raidz-inferred, special-inferred or unknown.\n'
              '# REWRITE is file indirect only. SPILL_TOUCH is a same-value SA reset candidate.\n'
              '# DIRSPILL and OTHERSPILL need review. DIRSPILL still participates in ZAP/DNODE.\n'
              '# selected_paths counts rows; touches_needed weights fat ZAPs by raidz L0 blocks.\n'
              '# rewrite_bytes counts file content once. spill_touch_bytes is not rewrite cost.\n'
              '# Hardlinks charged to first path (byte order). Top . includes root and root files.\n'
              '# Shared blocks count once per top and once per dataset including pathless blocks.', file=summary)
        row(summary, 'snapshot', 'scope', 'top', *METRICS)
        with create(fd, 'objects.tsv') as objects, create(fd, 'touchset.tsv') as touches:
            row(objects, *OBJECTS.split())
            row(touches, *TOUCHES.split())
            for target, guid, path in targets:
                progress.message = target + ': opening snapshot'
                print(progress.message, file=sys.stderr, flush=True)
                with directory(path) as root, index(protected, work) as db:
                    check(source(path, root) == target and os.fstatvfs(root).f_flag & os.ST_RDONLY,
                          'not the expected read-only snapshot: ' + target)
                    ds = target.partition('@')[0]
                    start, end = (int(capture('zfs', 'get', '-Hp', '-o', 'value', 'createtxg', key))
                                  for key in (ds, target))
                    veto = received or bool(capture('zfs', 'get', '-H', '-s', 'received',
                                                    '-o', 'property', 'all', ds))
                    cmd = ('zdb', '-Pdddddbbbbbb', *flags, target)
                    with subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                          bufsize=1024 * 1024, env=ENV) as child:
                        try:
                            scan_dataset(db, root, child.stdout, target, guid, excludes, classes,
                                         objects, touches, summary, progress, jobs=jobs,
                                         on_cancel=child.kill, provenance=(start, end, veto))
                            if child.wait():
                                raise subprocess.CalledProcessError(child.returncode, cmd)
                        finally:
                            if child.poll() is None:
                                child.kill()
                    check(capture('zfs', 'get', '-Hp', '-o', 'value', 'guid', target) == guid,
                          'snapshot changed: ' + target)
            for f in (objects, touches):
                f.flush()
                os.fsync(f.fileno())
        final = vdevs(capture('zdb', '-C', *flags, pool), capture('zpool', 'status', '-g', pool))
        check(final == classes and final.births == classes.births, 'pool topology changed')
        summary.flush()
        os.fsync(summary.fileno())
        print('COMPLETE', file=summary)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--version', action='version', version='%(prog)s 0.1.0')
    parser.add_argument('pool')
    parser.add_argument('datasets', nargs='+', metavar='POOL/DS')
    parser.add_argument('--snapshot', metavar='NAME', help='short snapshot name, default newest auto-* per dataset')
    parser.add_argument('--out', required=True, help='new directory on ZFS outside audited filesystems (same pool OK)')
    parser.add_argument('--workdir', help='existing ZFS scratch parent outside audited filesystems (default: under --out)')
    parser.add_argument('--cachefile', help='zdb cache override (default: system, then TrueNAS cache)')
    parser.add_argument('--exclude-name', action='append', default=[], metavar='COMPONENT',
                        help='exclude component from touch selection only; repeatable (.zfs always skipped)')
    parser.add_argument('--jobs', type=int, default=DEFAULT_JOBS, metavar='N',
                        help='parallel snapshot walk threads (1-%d, default: %d)' % (MAX_JOBS, DEFAULT_JOBS))
    args = parser.parse_args()
    if args.snapshot is not None and (not args.snapshot or any(c in args.snapshot for c in '/@#')):
        parser.error('supply a short snapshot name without @')
    if any(not n or '/' in n for n in args.exclude_name):
        parser.error('--exclude-name requires a single component')
    if not 1 <= args.jobs <= MAX_JOBS:
        parser.error('--jobs must be between 1 and %d' % MAX_JOBS)
    os.umask(0o077)
    progress = Progress()
    done = threading.Event()
    threading.Thread(target=progress.log, args=(done,), daemon=True).start()
    try:
        run(args, progress)
    except KeyboardInterrupt:
        print('Interrupted. Discard partial output.', file=sys.stderr)
        return 130
    except (OSError, ValueError, KeyError, sqlite3.Error, subprocess.SubprocessError) as exc:
        print('metaaudit:', exc, file=sys.stderr)
        return 1
    finally:
        done.set()
    return 0


if __name__ == '__main__':
    sys.exit(main())