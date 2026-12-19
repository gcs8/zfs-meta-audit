"""python3 -IB test_metaaudit.py. Fixtures: CORE 13 disposable file pools.
.core data: encrypted zdb -Pddddd snapshot; config: status -g + zdb -C.
"""
import io
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import metaaudit as m


class Safety(unittest.TestCase):
    def test_zdb_diagnostics(self):
        import subprocess
        from unittest.mock import patch
        miss = b"zdb: can't open 'mal': No such file or directory\n"
        other = miss.replace(b"'mal'", b"'other'") + b'I/O error\n'
        flags = ['-U', '/data/zfs/zpool.cache']
        for first, second, expected in [
                ((0, miss + other), None, miss + other),
                ((1, miss + miss), (0, b''), b''),
                ((1, miss + other), (0, b'warning\n'), other + b'warning\n'),
                ((1, other + miss), (2, b'failed\n'), other + miss + b'failed\n')]:
            attempts = [first, second] if second else [first]
            def stub(cmd, **kwargs):
                code, err = attempts.pop(0)
                if not kwargs.get('capture_output') and kwargs.get('stderr') is None:
                    sys.stderr.write(err.decode())
                result = subprocess.CompletedProcess(cmd, code, b'config\n', err)
                if kwargs.get('check'):
                    result.check_returncode()
                return result
            with self.subTest(first=first, second=second), patch.object(m.os.path, 'isfile', return_value=True), \
                    patch.object(subprocess, 'run', stub), patch.object(sys, 'stderr', io.StringIO()) as log:
                if second and second[0]:
                    with self.assertRaises(subprocess.CalledProcessError) as caught:
                        m.configuration('mal', None)
                    self.assertEqual(caught.exception.returncode, 2)
                else:
                    self.assertEqual(m.configuration('mal', None), (flags if second else [], 'config'))
                self.assertFalse(attempts)
                self.assertEqual(log.getvalue(), expected.decode())

    def test_index_admission(self):
        import os, tempfile
        from unittest.mock import patch
        mkdir = os.mkdir
        def inherit(name, mode, *, dir_fd):
            mkdir(name, mode, dir_fd=dir_fd)
            os.chmod(root/name, 0o770)
            if planted:
                (root/name/'unexpected').touch()
        for planted in (False, True):
            with tempfile.TemporaryDirectory() as tmp, patch.object(m, 'check_destination'), \
                    patch.object(os, 'mkdir', inherit):
                root = Path(tmp).resolve()
                if planted:
                    with patch.object(m.sqlite3, 'connect') as connect, self.assertRaisesRegex(ValueError, '--workdir'):
                        with m.index({}, str(root)):
                            self.fail('accepted nonempty scratch')
                    connect.assert_not_called()
                else:
                    with m.index({}, str(root)):
                        self.assertEqual(Path.cwd().stat().st_mode & 0o777, 0o700)
                    self.assertEqual(list(root.iterdir()), [])

    def test_index_exclusive_create(self):
        import os, tempfile
        from unittest.mock import patch
        real_open = os.open
        def race(name, flags, *args, **kwargs):
            if name == 'scan.sqlite':
                Path(name).write_bytes(b'existing')
            return real_open(name, flags, *args, **kwargs)
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, 'check_destination'), \
                patch.object(os, 'open', race), patch.object(m.sqlite3, 'connect') as connect:
            with self.assertRaises(FileExistsError):
                with m.index({}, str(Path(tmp).resolve())):
                    self.fail('accepted existing database')
            connect.assert_not_called()
            self.assertEqual(next(Path(tmp).glob('*/scan.sqlite')).read_bytes(), b'existing')


class Core(unittest.TestCase):
    capture = (HERE / 'metaaudit-core.zdb').read_bytes()
    target = 'tank/d@auto-test'

    def parse(self, data):
        blocks = {}
        objects = {o.oid: o for o in m.parse_zdb(io.BytesIO(data), self.target,
                                                 lambda off, ids: blocks.update({off: ids}),
                                                 {0: 'raidz', 1: 'special'})}
        return blocks, objects

    def test_encrypted(self):
        blocks, objects = self.parse(self.capture)
        self.assertEqual(blocks, {0: (0,), 0x4000: (1,), 0x10000: (0,), 0x20000: (1,)})
        self.assertEqual(len(objects), 12)
        self.assertEqual(objects[1].root_id, 34)
        self.assertTrue(objects[2].spill)
        self.assertEqual(objects[257].dnsize, 1024)
        self.assertFalse(objects[257].spill)
        self.assertEqual(objects[128].lsize, 262144)
        self.assertEqual(objects[128].indirect, {0: 1})
        self.assertEqual(objects[128].l0, {0: 2})
        self.assertEqual(objects[256].kind, 'directory')
        self.assertEqual(objects[34].l0, {1: 1})

    def test_partial_or_bad_stream_is_not_ok(self):
        for data in (self.capture[:-200], self.capture.replace(b'0:8ee00:600', b'BAD'),
                     self.capture.replace(b'12 objects,', b'11 objects,'),
                     self.capture.replace(b'dnode flags:', b'dnode ???:', 1),
                     self.capture.replace(b'ROOT = 34', b'ROOT = 34\n\t\tROOT = 45'),
                     self.capture.replace(b'@auto-test', b'@auto-other')):
            with self.assertRaises(ValueError):
                self.parse(data)

    def test_config_with_missing_bias(self):
        status, config = (HERE / 'metaaudit-core.config').read_text().split('MOS Configuration:')
        self.assertEqual(m.vdevs(config, status), {0: 'raidz', 1: 'special'})
        with self.assertRaises(ValueError):
            m.vdevs(config, status.replace('7100000000000000006', '999'))
        with self.assertRaises(ValueError):
            m.vdevs(config.replace("type: 'mirror'", "type: 'mirror'\n                allocation_bias: 'dedup'"), status)

    def test_linux_shapes_and_both_reasons(self):
        # OpenZFS Linux compact header and -bbbbbb DVA rows as in
        # ncdu-zfs/testdata/ondisk/{linux,blocks}.txt. Synthetic variations
        # of the CORE frame, not a captured Linux dataset.
        data = self.capture.splitlines(keepends=True)
        data[0] = data[0].split(b', rootbp')[0] + b'\n'
        for i, line in enumerate(data):
            if b'0:8ee00:600' in line:
                data[i] = (b'              0 L1  DVA[0]=<0:445af000:a000> DVA[1]=<1:60099000:a000> '
                           b'[L1 ZFS plain file] fletcher4 lz4 unencrypted LE gang unique double '
                           b'size=20000L/a000P birth=624L/624P fill=2\n')
        _, objects = self.parse(b''.join(data))
        f = objects[128]
        self.assertEqual((f.indirect, f.extras, f.gangs), ({0: 1}, {1: 1}, 1))
        self.assertEqual(m.classify(f, 'file', 'special', 0, 1), ('REWRITE', 'indirect'))
        f.spill = True
        self.assertEqual(m.classify(f, 'file', 'raidz', 0, 1), ('REWRITE', 'indirect'))
        self.assertEqual(m.classify(f, 'file', 'raidz', 0, 0), ('SPILL_TOUCH', '-'))

    def test_unknown_flags_and_dva_order(self):
        for data in (self.capture.replace(b'SPILL_BLKPTR', b'SPILL_NEW'),
                     self.capture.replace(b'0:8ee00:600', b'DVA[1]=<0:8ee00:600>'),
                     self.capture.replace(b'0:8ee00:600', b'0:8ee00:600garbage')):
            with self.assertRaises(ValueError):
                self.parse(data)

    def test_fail_closed_missing_indirect(self):
        damaged = b''.join(l for l in self.capture.splitlines(True) if b'0:8ee00:600' not in l)
        with self.assertRaises(ValueError):
            self.parse(damaged)

    def test_every_dropped_pointer_fails(self):
        import re
        rows = self.capture.splitlines(keepends=True)
        for i, row in enumerate(rows):
            if re.match(rb'^\s*[0-9a-f]+\s+L\d+\s', row):
                with self.subTest(line=i), self.assertRaises(ValueError):
                    self.parse(b''.join(rows[:i] + rows[i+1:]))
        # Leave the L2, drop the entire remaining meta-dnode subtree.
        start = self.capture.index(b'0     L1')
        end = self.capture.index(b'\n\n', start)
        with self.assertRaises(ValueError):
            self.parse(self.capture[:start] + self.capture[end:])

    def test_inconsistent_maxblkid_and_fill(self):
        for data in (self.capture.replace(b'maxblkid: 8', b'maxblkid: 7'),
                     self.capture.replace(b'F=12 ', b'F=11 ', 1),
                     self.capture.replace(b'F=2 B=10/10', b'F=3 B=10/10'),
                     self.capture.replace(b'20000  L0 0:4ec00', b'40000  L0 0:4ec00'),
                     self.capture.replace(b'100.00  ZFS plain file', b'50.00  ZFS plain file')):
            with self.assertRaises(ValueError):
                self.parse(data)

    def test_linux_bias_log_and_spill(self):
        status, config = (HERE / 'metaaudit-core.config').read_text().split('MOS Configuration:')
        config = config.replace('vdev_children: 2', 'vdev_children: 4')
        config = config.split('        features_for_read:')[0].replace(
            "type: 'mirror'", "type: 'mirror'\n                allocation_bias: 'special'")
        config += """            children[2]:
                type: 'mirror'
                id: 2
                create_txg: 8
                guid: 1234
                is_log: 1
            children[3]:
                type: 'mirror'
                id: 3
                create_txg: 9
                guid: 5678
                allocation_bias: 'dedup'
"""
        status += '\n\tlogs\n\t  1234 ONLINE\n\tdedup\n\t  5678 ONLINE\n'
        self.assertEqual(m.vdevs(config, status), {0:'raidz', 1:'special', 2:'log', 3:'dedup'})
        data = self.capture.replace(b'SPILL_BLKPTR', b'DNODE_FLAG_SPILL_BLKPTR')
        start = data.index(b'Indirect blocks:', data.index(b'DNODE_FLAG_SPILL_BLKPTR'))
        spill = (b'Spill block: DVA[0]=<0:1000:1000> [L0 System attributes] fletcher4 lz4 '
                 b'unencrypted LE contiguous unique single size=1000L/1000P birth=42L/42P fill=1\n')
        _, objs = self.parse(data[:start]+spill+data[start:])
        self.assertEqual(objs[2].spill_devs, (0,))
        with self.assertRaisesRegex(ValueError, 'unknown spill DVA'):
            self.parse(data[:start]+spill.replace(b'<0:', b'<9:')+data[start:])
        self.assertEqual(objs[2].l0, {0:1})

    def test_linux_embedded_spill(self):
        # Exact spill row from Ubuntu OpenZFS 2.2.2 with a compressible SA.
        spill = b'Spill block: EMBEDDED [L0 System attributes] et=0 lz4 size=200L/49P birth=12L\n'
        start = self.capture.index(b'Indirect blocks:', self.capture.index(b'SPILL_BLKPTR'))
        data = self.capture[:start] + spill + self.capture[start:]
        _, objs = self.parse(data)
        self.assertTrue(objs[2].spill)
        self.assertEqual(objs[2].l0, {0:1})
        loc = m.spill_location(objs[2], 'special', {})
        self.assertEqual(loc, 'embedded')
        self.assertEqual(m.classify(objs[2], 'file', 'special', 0, 0, loc), ('OK', '-'))
        with self.assertRaises(ValueError):
            self.parse(data.replace(b'[L0 System attributes]', b'[L1 Unknown]'))

    def test_txg_cutoff(self):
        status, config = (HERE / 'metaaudit-core.config').read_text().split('MOS Configuration:')
        with self.assertRaisesRegex(ValueError, 'create_txg'):
            m.vdevs(config.replace('create_txg: 12', '', 1), status)
        classes = m.vdevs(config, status)
        classes.gen_window = (5, 2000)
        for gen, expected in [(12, 'unknown'), (1012, 'unknown'), (2001, 'unknown'), (1013, 'special-inferred')]:
            data = self.capture.replace(b'\t\t(bonus encrypted)', b'\tgen\t%d' % gen)
            obj = self.parse(data)[1][2]
            self.assertEqual(obj.gen, gen)
            self.assertEqual(m.spill_location(obj, 'special', classes), expected)
            self.assertEqual(m.spill_location(obj, 'raidz', classes), 'raidz-inferred')
            self.assertEqual(m.classify(obj, 'file', 'special', 0, 0, expected)[0],
                             'OK' if gen == 1013 else 'SPILL_TOUCH')
            obj.spill_devs = (0,)
            self.assertEqual(m.spill_location(obj, 'special', classes), 'raidz')
        with self.assertRaisesRegex(ValueError, 'gen'):
            self.parse(data.replace(b'\tgen\t1013', b'\tgen\t1013\n\tgen\t99'))

    def test_foreign_dataset_disables_inference(self):
        import sqlite3
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        m.init_db(db)
        obj = m.Object(9,'file',512,512,spill=True)
        obj.gen = 2001
        classes = m.Topology()
        classes.newest_special = 10
        for gen, receive, want in [(2001,False,'special-inferred'), (19,False,'unknown'),
                                   (3001,False,'unknown'), (2001,True,'unknown')]:
            db.execute('INSERT OR REPLACE INTO paths VALUES(1,?,"file",0,1,0,?)',(b'name',gen))
            m.inference_window(db,classes,20,3000,receive)
            self.assertEqual(m.spill_location(obj,'special',classes),want)

    def test_spill_placement(self):
        obj = m.Object(512, 'file', 512, 512, spill=True)
        classes = {0:'raidz', 1:'special'}
        self.assertEqual(m.spill_location(obj, 'raidz', classes), 'raidz-inferred')
        self.assertEqual(m.spill_location(obj, 'special', classes), 'unknown')
        obj.spill_devs = (1, 0)
        loc = m.spill_location(obj, 'raidz', classes)
        self.assertEqual(loc, 'special')
        self.assertEqual(m.classify(obj, 'file', 'raidz', 0, 0, loc), ('TOUCH', '-'))
        self.assertEqual(m.classify(obj, 'file', 'special', 0, 0, loc), ('OK', '-'))
        self.assertEqual(m.classify(obj, 'directory', 'raidz', 3, 1, loc), ('DIRSPILL', '-'))

    def test_volume_and_usage(self):
        from unittest.mock import patch
        with patch.object(m, 'capture', return_value='tank/volume\tvolume\t-\t-'):
            with self.assertRaisesRegex(ValueError, 'zvol'):
                m.snapshot('tank/volume', None)
        with patch.object(m.subprocess, 'run') as probe:
            probe.return_value.stdout = b'usage:\n\trewrite [-rv] <path> ...\n'
            self.assertEqual(m.rewrite_available(), 'yes')
            probe.return_value.stdout = b'unrecognized command \'rewrite\'\n'
            self.assertEqual(m.rewrite_available(), 'no')
            probe.return_value.stdout = b'cannot start zfs\n'
            with self.assertRaises(ValueError):
                m.rewrite_available()

    def test_same_pool_destination_and_live_tree_guard(self):
        import os
        import tempfile
        from unittest.mock import patch
        # Model separate mount sources (including a sibling beneath the
        # audited root), then a bind alias with the same device number.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            protected = {'pool': -1, 'pool/photos': -2}
            info = 'pool/evidence\tfilesystem\tyes\t' + str(root)
            with patch.object(m, 'source', return_value='pool/evidence'), patch.object(m, 'capture', return_value=info):
                with m.private_dir(protected, str(root/'out')) as fd:
                    self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o700)
                with self.assertRaises(FileExistsError):
                    with m.private_dir(protected, str(root/'out')):
                        self.fail('existing directory accepted')
                with m.index(protected, str(root)) as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM paths').fetchone(), (0,))
            for fs in ('pool', 'pool/photos', 'pool/photos@auto-test'):
                with patch.object(m, 'source', return_value=fs):
                    with self.assertRaisesRegex(ValueError, 'audited'):
                        with m.private_dir(protected, str(root/'forbidden')):
                            self.fail('live output accepted')
                    with self.assertRaisesRegex(ValueError, 'audited'):
                        with m.index(protected, str(root)):
                            self.fail('live workdir accepted')
            for fs in ('/mnt/pool/photos/sub', '/dev/sda1', 'pool/evidence@auto-test'):
                with patch.object(m, 'source', return_value=fs), self.assertRaisesRegex(ValueError, 'ZFS'):
                    with m.private_dir(protected, str(root/'forbidden')):
                        self.fail('non-dataset source accepted')
            with patch.object(m, 'source', return_value='tmpfs'), patch.object(m, 'capture', return_value=info):
                with self.assertRaisesRegex(ValueError, 'ZFS'):
                    with m.index(protected, str(root)):
                        self.fail('unrelated ZFS source accepted')
            protected['pool/photos'] = root.stat().st_dev
            with patch.object(m, 'source', return_value='alias'):
                with self.assertRaisesRegex(ValueError, 'audited'):
                    with m.private_dir(protected, str(root/'forbidden')):
                        self.fail('live bind alias accepted')
            self.assertEqual(list(root.iterdir()), [root/'out'])

    def test_escaped_names(self):
        self.assertEqual(m.esc(b'a\\b\t\n\r\xff'), r'a\\b\t\n\r\xff')

    def test_oversize_record_fails_closed(self):
        big = b'x' * (4 * 1024 * 1024)
        first = self.capture.splitlines(True)[0]
        for data in (big, big + b'\n', first + big + b'\n'):
            with self.assertRaisesRegex(ValueError, 'oversize'):
                self.parse(data)

    def truncated(self, encrypted=False, levels=2):
        # Replace one fixture object. A 256 MiB file was truncated to 28 MiB
        # after the original blocks reached disk. Keep the whole L1 fanout.
        start = self.capture.index(b'       128    2  32768')
        end = self.capture.index(b'    Object  lvl', start)
        rows = [b'128 %d 32768 1048576 28750336 512 29360128 100.00 ZFS plain file' % levels,
                b'    192   bonus  System attributes', b'\tdnode flags: USED_BYTES SPILL_BLKPTR',
                b'\tdnode maxblkid: 27']
        if encrypted:
            rows.extend([b'\t\t(bonus encrypted)', b'\t\t(object encrypted)'])
        rows.append(b'Indirect blocks:')
        for level in reversed(range(1, levels)):
            rows.append(b'0 L%d DVA[0]=<1:1000:200> [L%d ZFS plain file] '
                        b'size=8000L/200P birth=10L/10P fill=28' % (level, level))
        framing = b'salt=ab iv=cd:ef ' if encrypted else b''
        for i in range(28):
            size = b'6d000' if i == 27 else b'100000'
            rows.append(b'%x L0 DVA[0]=<0:%x:%s> %s[L0 ZFS plain file] zstd '
                        b'size=100000L/%sP birth=10L/10P fill=1' %
                        (i << 20, (i + 1) << 20, size, framing, size))
        rows.extend(b'%x L0 HOLE [L0 ZFS plain file] size=100000L birth=12L' % (i << 20)
                    for i in range(28, 256))
        if levels == 3:
            rows.append(b'10000000 L1 HOLE [L1 ZFS plain file] size=8000L birth=12L')
        rows.extend([b'', b'\t\tsegment [0000000000000000, 0000000001c00000) size 29360128', b'', b''])
        return self.capture[:start] + b'\n'.join(rows) + self.capture[end:]

    def test_truncated_hole_birth(self):
        baseline, _ = self.parse(self.capture)
        for encrypted, levels in ((False, 2), (True, 2), (True, 3)):
            with self.subTest(encrypted=encrypted, levels=levels):
                blocks, objects = self.parse(self.truncated(encrypted, levels))
                obj = objects[128]
                self.assertEqual(blocks, baseline)
                self.assertEqual((obj.lsize, obj.spill), (29360128, True))
                self.assertEqual((obj.l0, obj.indirect, obj.extras), ({0: 28}, {1: levels - 1}, {}))

    def test_invalid_hole_tail(self):
        data = self.truncated(levels=3)
        for old, new in [(b'1c00000 L0 HOLE', b'1c00001 L0 HOLE'),
                         (b'1d00000 L0 HOLE', b'1c00000 L0 HOLE'),
                         (b'1d00000 L0 HOLE', b'1b00000 L0 HOLE'),
                         (b'ff00000 L0 HOLE', b'10000000 L0 HOLE'),
                         (b'10000000 L1 HOLE', b'10000001 L1 HOLE'),
                         (b'10000000 L1 HOLE', b'1000000000 L1 HOLE'),
                         (b'10000000 L1 HOLE [L1', b'10000000 L3 HOLE [L3'),
                         (b'L0 HOLE [L0', b'L0 HOLE [L1'),
                         (b'L0 HOLE [L0', b'L0 HOLE DVA[0]=<0:200:200> [L0'),
                         (b'L0 HOLE', b'L0 EMBEDDED'),
                         (b'L0 HOLE', b'L0 DVA[0]=<0:200:200>'),
                         (b'maxblkid: 27', b'maxblkid: 28'),
                         (b'fill=28', b'fill=29')]:
            with self.subTest(new=new), self.assertRaises(ValueError):
                self.parse(data.replace(old, new, 1))
        # A zero-fill DVA would otherwise reconcile even beyond lsize.
        with self.assertRaisesRegex(ValueError, 'bad block level/offset'):
            self.parse(data.replace(b'L1 HOLE [L1 ZFS plain file] size=8000L birth=12L',
                                    b'L1 DVA[0]=<1:1000:200> [L1 ZFS plain file] '
                                    b'size=8000L/200P birth=10L/10P fill=0'))
        # A top-level SA hole cannot claim a second dnode pointer, even
        # without a spill and with enough room for two physical pointers.
        root = self.truncated().replace(b'ff00000 L0 HOLE [L0', b'10000000 L1 HOLE [L1')
        root = root.replace(b'USED_BYTES SPILL_BLKPTR', b'USED_BYTES')
        with self.assertRaises(ValueError):
            self.parse(root)
        self.parse(root.replace(b'192   bonus  System attributes', b'192   bonus  ZFS znode'))

    def test_direct_hole_after_fast_l0(self):
        # Object 36 has no bonus, so all three direct pointer slots fit.
        row = b'4000 L0 DVA[0]=<1:4001e00:e00> [L0 SA attr layouts] size=4000L/e00P birth=7L/7P fill=1'
        hole = b'8000 L0 HOLE [L0 SA attr layouts] size=4000L birth=12L'
        start = self.capture.index(b'0 L0 1:4002c00:200')
        end = self.capture.index(b'\n\n', start)
        prefix = self.capture[:start] + row.replace(b'4000 ', b'0 ', 1) + b'\n' + row + b'\n'
        _, objects = self.parse(prefix + hole + self.capture[end:])
        self.assertEqual(objects[36].l0, {1: 2})
        for bad in (hole.replace(b'8000', b'c000'), hole.replace(b'8000', b'4000'),
                    row.replace(b'4000 ', b'8000 ', 1), hole.replace(b'HOLE', b'EMBEDDED')):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, 'bad block level/offset'):
                self.parse(prefix + bad + self.capture[end:])

    def test_fast_l0_edge_cases(self):
        # Verify FAST_L0_BLOCK rejects malformed fill / extra F= / bad offset / level mismatch.
        base = self.capture.splitlines(keepends=True)
        # Convert object 256's L0 line (single-level dir) to verbose DVA
        idx = next(i for i, l in enumerate(base) if b'0:8014400:600' in l)
        good_v = (b'               0 L0 DVA[0]=<0:8014400:600> [L0 ZFS directory] fletcher4 lz4 '
                  b'unencrypted LE contiguous unique single size=200L/200P birth=10L/10P fill=1\n')
        base[idx] = good_v
        _, objs = self.parse(b''.join(base))
        self.assertEqual(objs[256].l0, {0: 1})
        self.assertEqual(objs[256].gangs, 0)
        # Gang flag must still be detected on the fast L0 path.
        gang_rows = list(base)
        gang_rows[idx] = good_v.replace(b'contiguous', b'gang')
        _, objs = self.parse(b''.join(gang_rows))
        self.assertEqual(objs[256].gangs, 1)
        # Earlier F=2 before fill=1 must fail closed (fill mismatch for L0).
        bad_f = list(base)
        bad_f[idx] = good_v.replace(b'single ', b'F=2 single ')
        with self.assertRaises(ValueError):
            self.parse(b''.join(bad_f))
        # fill=2 on L0 must fail closed.
        bad_fill = list(base)
        bad_fill[idx] = good_v.replace(b'fill=1', b'fill=2')
        with self.assertRaises(ValueError):
            self.parse(b''.join(bad_fill))
        # Wrong level inside [L1 ...] must fail closed.
        bad_lvl = list(base)
        bad_lvl[idx] = good_v.replace(b'[L0 ', b'[L1 ')
        with self.assertRaises(ValueError):
            self.parse(b''.join(bad_lvl))

    def test_parallel_walk_matches_single_and_handles_deep_tree(self):
        import os
        import sqlite3
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Build wide + deep (>25 levels) tree with symlinks, hardlinks, .zfs, excluded dir.
            (root / '.zfs').mkdir()
            (root / '.zfs' / 'ignored').write_bytes(b'skip')
            (root / 'skip').mkdir()
            (root / 'skip' / 'ex').write_bytes(b'123')
            for i in range(6):
                d = root / f'top{i}'
                d.mkdir()
                for j in range(15):
                    (d / f'f{j}').write_bytes(b'data' * j)
            os.link(root / 'top0' / 'f0', root / 'hardlink')
            os.symlink('top0/f1', root / 'sym')
            cur = root / 'deep'
            cur.mkdir()
            for depth in range(28):
                cur = cur / f'd{depth}'
                cur.mkdir()
                (cur / f'leaf{depth}').write_bytes(b'z')

            results = {}
            for jobs in (1, 4, 8):
                db = sqlite3.connect(':memory:')
                m.init_db(db)
                fd = os.open(root, m.DIR)
                try:
                    n, sk = m.walk(db, fd, 'p/d@s', {b'skip'}, m.Progress(), jobs=jobs)
                finally:
                    os.close(fd)
                rows = db.execute('SELECT * FROM paths ORDER BY oid, path').fetchall()
                db.close()
                results[jobs] = (n, sk, rows)
            self.assertEqual(results[1], results[4])
            self.assertEqual(results[1], results[8])
            self.assertFalse(any(b'.zfs' in r[1] for r in results[1][2]))
            self.assertTrue(any(r[1] == b'skip/ex' and r[5] == 1 for r in results[1][2]))

    def test_parallel_walk_emfile_fails_closed(self):
        import errno
        import os
        import sqlite3
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i in range(10):
                d = root / f'd{i}'
                d.mkdir()
                (d / 'a').write_bytes(b'x')
            real_open = os.open
            calls = [0]

            def flaky_open(path, flags, *args, **kwargs):
                calls[0] += 1
                if calls[0] >= 4:
                    raise OSError(errno.EMFILE, 'Too many open files')
                return real_open(path, flags, *args, **kwargs)

            db = sqlite3.connect(':memory:')
            m.init_db(db)
            fd = real_open(root, m.DIR)
            try:
                with patch.object(m.os, 'open', side_effect=flaky_open):
                    with self.assertRaises(OSError) as cm:
                        m.walk(db, fd, 'p/d@s', set(), m.Progress(), jobs=4)
                self.assertEqual(cm.exception.errno, errno.EMFILE)
            finally:
                os.close(fd)
                db.close()

    def test_parallel_walk_directory_changed_fails_closed(self):
        import os
        import sqlite3
        import tempfile
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'sub').mkdir()
            (root / 'sub' / 'f').write_bytes(b'x')
            real_fstat = os.fstat
            fd = os.open(root, m.DIR)
            db = sqlite3.connect(':memory:')
            m.init_db(db)

            class FakeStat:
                def __init__(self, st, bump):
                    self.st_dev = st.st_dev
                    self.st_ino = st.st_ino + bump
                    self.st_size = st.st_size
                    self.st_nlink = st.st_nlink
                    self.st_mode = st.st_mode

            def swapped_fstat(f):
                st = real_fstat(f)
                return st if f == fd else FakeStat(st, 999999)

            try:
                with patch.object(m.os, 'fstat', side_effect=swapped_fstat):
                    with self.assertRaisesRegex(ValueError, 'directory changed'):
                        m.walk(db, fd, 'p/d@s', set(), m.Progress(), jobs=4)
            finally:
                os.close(fd)
                db.close()

    def test_scan_dataset_propagates_zdb_error_and_cancels(self):
        import os
        import sqlite3
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a').write_bytes(b'x')
            db = sqlite3.connect(':memory:')
            m.init_db(db)
            fd = os.open(root, m.DIR)
            cancelled = [False]

            def on_cancel():
                cancelled[0] = True

            try:
                with self.assertRaises(ValueError):
                    m.scan_dataset(
                        db, fd, io.BytesIO(self.capture[:-200]), self.target, '1', set(),
                        {0: 'raidz', 1: 'special'}, io.StringIO(), io.StringIO(), io.StringIO(),
                        m.Progress(), jobs=4, on_cancel=on_cancel,
                    )
                self.assertTrue(cancelled[0])
            finally:
                os.close(fd)
                db.close()

    def test_scan_dataset_reader_exception_propagates(self):
        import os
        import sqlite3
        import tempfile

        class BrokenReader:
            def read(self, _n=262144):
                raise OSError('broken pipe')

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a').write_bytes(b'x')
            db = sqlite3.connect(':memory:')
            m.init_db(db)
            fd = os.open(root, m.DIR)
            cancelled = [False]
            try:
                with self.assertRaisesRegex(OSError, 'broken pipe'):
                    m.scan_dataset(
                        db, fd, BrokenReader(), self.target, '1', set(),
                        {0: 'raidz', 1: 'special'}, io.StringIO(), io.StringIO(), io.StringIO(),
                        m.Progress(), jobs=4, on_cancel=lambda: cancelled.__setitem__(0, True),
                    )
                self.assertTrue(cancelled[0])
            finally:
                os.close(fd)
                db.close()

    def test_maxblkid_requires_separator(self):
        with self.assertRaises(ValueError):
            self.parse(self.capture.replace(b'\tdnode maxblkid: 8\n', b'\tdnode maxblkid:8\n'))

    def test_parse_cancelled_mid_stream(self):
        from threading import Event
        cancel = Event()
        objects = m.parse_zdb(io.BytesIO(self.capture), self.target, lambda *_: None,
                              {0: 'raidz', 1: 'special'}, cancel=cancel)
        next(objects)
        cancel.set()
        with self.assertRaisesRegex(ValueError, 'cancel'):
            next(objects)

    def test_walk_cancelled(self):
        from contextlib import closing
        import sqlite3
        from threading import Event
        cancel = Event()
        cancel.set()
        with m.directory(str(HERE)) as fd:
            for jobs in (1, 4):
                with self.subTest(jobs=jobs), closing(sqlite3.connect(':memory:')) as db:
                    m.init_db(db)
                    with self.assertRaisesRegex(ValueError, 'cancel'):
                        m.walk(db, fd, self.target, set(), m.Progress(), jobs=jobs, cancel=cancel)

    def test_queue_cancel_is_not_sigint(self):
        from queue import Queue
        from threading import Event
        from unittest.mock import patch
        cancel = Event()
        cancel.set()
        stream = m._QueuedStream(Queue(), cancel, [None])
        with patch.object(sys, 'argv', ['metaaudit.py', 'p', 'p/d', '--out', 'unused']), \
                patch.object(m.os, 'umask'), patch.object(sys, 'stderr', io.StringIO()) as err, \
                patch.object(m, 'run', lambda *_: stream.read()):
            self.assertEqual(m.main(), 1)
            self.assertIn('cancel', err.getvalue())
            self.assertNotIn('Interrupted', err.getvalue())

    def test_jobs_cli_bounds(self):
        from unittest.mock import patch
        for bad in ('0', '-1', '19'):
            with patch.object(sys, 'argv', ['metaaudit.py', 'pool', 'pool/ds', '--out', '/tmp/x', '--jobs', bad]):
                with self.assertRaises(SystemExit) as cm:
                    m.main()
                self.assertEqual(cm.exception.code, 2)


if __name__ == '__main__':
    unittest.main()