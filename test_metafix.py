"""Run python3 -IB test_metafix.py. Only temporary synthetic trees."""
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from contextlib import ExitStack, redirect_stdout, redirect_stderr
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import metafix as f


class Temp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.fd = self.stack.enter_context(f.ma.directory(tmp.name))


class Plan(Temp):
    def setUp(self):
        super().setUp()
        name = 'malfixture/data@auto-test'
        m = f.ma
        rows = []
        for oid, size, n, links in ((4, 30, b'a/one', 2), (4, 30, b'b/two', 2),
                                    (5, 10, b'a/\xff\t\\\n', 1), (6, 1, b'incomplete', 2)):
            item = dict.fromkeys(m.OBJECTS.split(), '-')
            item.update({'snapshot':name, 'object':oid, 'type':'file', 'size':size, 'class':'REWRITE',
                         'excluded':0, 'links':links, 'zap_raidz_blocks':0, 'zap_special_blocks':0,
                         'path':m.esc(n)})
            rows.append('\t'.join(map(str,item.values())))
        (self.root/'objects.tsv').write_text(m.OBJECTS.replace(' ','\t')+'\n'+'\n'.join(rows)+'\n')
        (self.root/'touchset.tsv').write_text(m.TOUCHES.replace(' ','\t')+'\n')
        self.summary = self.root/'summary.txt'
        metrics = dict.fromkeys(m.METRICS, 0)
        metrics.update(objects=3,rewrite_bytes=41)
        self.summary.write_text('# '+name+' guid=123 names=4 skipped_other_dev=0\n'+
                                'snapshot\tscope\ttop\t'+'\t'.join(metrics)+'\n'+name+'\tdataset\t-\t'+
                                '\t'.join(map(str,metrics.values()))+'\nCOMPLETE\n')

    def make(self, out, *args):
        dest = self.root/out
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = f.main(['plan', str(self.root), '--out', str(dest), *args])
        return dest, rc

    def test_plan_nonempty_before_privacy(self):
        mkdir = os.mkdir
        def populate(*args, **kw):
            mkdir(*args, **kw)
            (self.root/'new'/'foreign').touch()
        with patch.object(os, 'mkdir', populate), patch.object(f, 'private_copy') as private:
            self.assertNotEqual(self.make('new')[1], 0)
            private.assert_not_called()

    def test_filters_and_determinism(self):
        a, rc = self.make('a')
        self.assertEqual(rc, 0)
        b, rc = self.make('b')
        self.assertEqual((a/'manifest.json').read_bytes(), (b/'manifest.json').read_bytes())
        doc = json.loads((a/'manifest.json').read_bytes())
        self.assertEqual(doc['ops'], 2)
        self.assertEqual(doc['rewrite_bytes'], 40)
        self.assertEqual(doc['omitted']['incomplete_links'], 1)
        for k,v in doc['audit'].items():
            self.assertEqual(v, hashlib.sha256((self.root/k).read_bytes()).hexdigest())
        for index, options in enumerate((['--top','a'], ['--max-bytes','12','--max-ops','1'])):
            dest, rc = self.make('filter'+str(index), *options)
            op = json.loads((dest/'ops.jsonl').read_text())
            self.assertEqual(f.path(op['paths'][0]), b'a/\xff\t\\\n')

    def test_incomplete_and_modified(self):
        loc, rc = self.make('a')
        doc = json.loads((loc/'manifest.json').read_bytes())
        with self.assertRaisesRegex(ValueError,'plan mismatch'), f.ma.directory(loc) as root:
            data = loc/'ops.jsonl'
            data.write_bytes(data.read_bytes().replace(b'a/one', b'a/xyz'))
            f.spool(sqlite3.connect(':memory:'), root, doc)
        self.summary.write_text(self.summary.read_text().replace('COMPLETE','INCOMPLETE'))
        out, rc = self.make('b')
        self.assertNotEqual(rc, 0)
        self.assertFalse((out/'manifest.json').exists())

    def test_path_refusals(self):
        for p in ('.zfs/x', 'A/.ZFS/x', '..', '/a', 'x//z', 'x/./a', 'a\x00b', r'\x2e\x2e', r'x\z'):
            with self.subTest(p=p), self.assertRaises(ValueError):
                f.path(p)

    def test_precheck_totals_and_micro_admission(self):
        dest, rc = self.make('a')
        doc = json.loads((dest/'manifest.json').read_bytes())
        root = self.stack.enter_context(f.ma.directory(dest))
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        with self.assertRaisesRegex(ValueError, 'exclusively micro'):
            f.spool(db, root, doc, live_micro=True)
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        f.spool(db, root, doc)
        counts = f.Counter()
        out = io.StringIO()
        with patch.object(f, 'execute', side_effect=f.Skip('SYSTEM_EXTATTR')), \
                redirect_stderr(io.StringIO()), redirect_stdout(out):
            f.perform(db, dict.fromkeys(doc['snapshots']), SimpleNamespace(jobs=2,max_bytes=50),
                      None, False, counts)
        self.assertEqual(counts, {'REWRITE:WOULD_SKIP:SYSTEM_EXTATTR':2})
        self.assertEqual(json.loads(out.getvalue().split(' ',1)[1]),
                         dict(dataset='malfixture/data',top='a',result='REWRITE:WOULD_SKIP:SYSTEM_EXTATTR',count=2))
        self.assertFalse((dest/'journal.jsonl').exists())

    def test_dnode_stream_join_and_combined_plan(self):
        m = f.ma
        name = 'malfixture/data@auto-test'
        objects = self.root/'objects.tsv'
        touches = self.root/'touchset.tsv'
        with objects.open('a') as out, touches.open('a') as selected:
            for oid, reason, kind, zap, action in [
                    (32, 'DNODE', 'file', '-', 'TOUCH'),
                    (33, None, 'file', '-', 'TOUCH'),
                    (65, 'ZAP+DNODE', 'directory', 'fat', 'TOUCH'),
                    (66, 'ZAP', 'directory', 'micro', 'TOUCH'),
                    (97, 'SPILL_TOUCH+DNODE', 'file', '-', 'SPILL_TOUCH')]:
                row = dict.fromkeys(m.OBJECTS.split(), '-')
                row.update(snapshot=name, object=oid, path='a/'+str(oid), type=kind, size=10,
                           excluded=0, links=1, zap_raidz_blocks={'-':0,'micro':1,'fat':3}[zap],
                           zap_special_blocks=0, zap_kind=zap, dnode_block_vdev_class='raidz',
                           dnode_offset=oid//32*16384)
                row['class'] = action
                print(*row.values(), sep='\t', file=out)
                if reason:
                    row.update(reason=reason, touches_needed=max(row['zap_raidz_blocks'],1))
                    print(*(row[k] for k in m.TOUCHES.split()),sep='\t',file=selected)
        lines = self.summary.read_text().splitlines()
        totals = dict(zip(lines[1].split('\t'),lines[2].split('\t')))
        totals.update(objects='8',selected_paths='4',raidz_dnode_blocks='3')
        lines[2] = '\t'.join(totals.values())
        self.summary.write_text('\n'.join(lines)+'\n')
        def planned(label, *args):
            dest, rc = self.make(label, '--class','DNODE_TOUCH',*args)
            self.assertEqual(rc, 0)
            doc = json.loads((dest/'manifest.json').read_bytes())
            self.assertEqual(doc['rewrite_bytes'],0)
            db = sqlite3.connect(':memory:')
            self.addCleanup(db.close)
            with m.directory(dest) as root:
                f.spool(db, root, doc, live_micro=True)
            return [(o['oid'],o['op']) for o in map(json.loads,(dest/'ops.jsonl').read_bytes().splitlines())]
        self.assertEqual(planned('dn'), [(oid,'DNODE_TOUCH') for oid in (32,65,97)])
        self.assertEqual(planned('mix','--micro-only','--class','DIR_TOUCH'),
                         [(32,'DNODE_TOUCH'),(65,'DNODE_TOUCH'),(66,'DIR_TOUCH'),(97,'DNODE_TOUCH')])
        self.assertEqual(planned('scope','--top','b'), [])
        self.assertEqual(planned('cap','--max-ops','1'),[(32,'DNODE_TOUCH')])
        inventory = objects.read_text()
        for i,field in enumerate(('links','excluded')):
            rows = inventory.splitlines()
            cells = rows[5].split('\t')
            cells[rows[0].split('\t').index(field)] = '2' if field=='links' else '1'
            rows[5] = '\t'.join(cells)
            objects.write_text('\n'.join(rows)+'\n')
            self.assertEqual(planned('omit'+str(i)),[(65,'DNODE_TOUCH'),(97,'DNODE_TOUCH')])
        # Inventory class cannot inject a job without a DNODE marker.
        rows = inventory.splitlines()
        rows[6] = rows[6].replace('\tTOUCH\t','\tDNODE_TOUCH\t')
        objects.write_text('\n'.join(rows)+'\n')
        self.assertEqual(self.make('unselected','--class','DNODE_TOUCH')[1],1)
        objects.write_text(inventory)
        good = touches.read_text()
        for i,bad in enumerate([good.replace('a/32','a/33'),good.replace('a/65','a/32'),
                                good.replace('\tZAP\t','\tZAP+DNODE\t')]):
            touches.write_text(bad)
            self.assertEqual(self.make('bad'+str(i),'--class','DNODE_TOUCH')[1],1)

    def test_journal(self):
        dest, rc = self.make('a')
        doc = json.loads((dest/'manifest.json').read_bytes())
        root = self.stack.enter_context(f.ma.directory(dest))
        def replay():
            db = sqlite3.connect(':memory:')
            self.addCleanup(db.close)
            f.spool(db,root,doc)
            return db, f.journal(self.stack,root,'key',db,True)
        db, append = replay()
        append([[1,'BEGIN']]); append([[1,'DONE']]); append([[2,'BEGIN']])
        db, _ = replay()
        self.assertEqual(db.execute('SELECT result FROM jobs ORDER BY id').fetchall(), [('DONE',),('BEGIN',)])
        with (dest/'journal.jsonl').open('ab') as file:
            file.write(b'{')
        with self.assertRaisesRegex(ValueError,'truncated'):
            replay()


    def test_xattr_diagnostics(self):
        for after in ({}, {b'user.k':b'changed'}):
            reason=str(f.Mismatch('copy', {'attrs':({b'user.k':b'private'},after)}))
            self.assertIn('user.k',reason)
            self.assertIn('len=7 sha256='+f.digest(b'private'),reason)
            self.assertNotIn('private',reason)
            self.assertNotIn('changed',reason)

    def test_field_evidence_survives_refusal_and_error(self):
        dest, rc = self.make('fields')
        doc = json.loads((dest/'manifest.json').read_bytes())
        root = self.stack.enter_context(f.ma.directory(dest))
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        f.spool(db, root, doc)
        append = f.journal(self.stack, root, 'key', db, True)
        info = (1, 0o100600, 0, 0, (2,3), 1, 2048, {}, b'allowed\n\x1b'+b'x'*10000)
        after = info[:-1]+(b'denied\n\x1b'+b'y'*10000,)
        def fail(op, *_):
            if op['oid']==4:
                with f.refusal('COPY_METADATA'):
                    f.verify_meta('copy metadata mismatch', info, after)
            f.verify_meta('post-rename mismatch', info, after, 1, 2)
        err = io.StringIO()
        with patch.object(f,'execute',fail), redirect_stderr(err), self.assertRaisesRegex(ValueError,'operation failed'):
            f.perform(db, dict.fromkeys(doc['snapshots']), SimpleNamespace(jobs=2,max_bytes=50),
                      append, False, f.Counter())
        output = err.getvalue()
        self.assertIn('SKIP:COPY_METADATA:acl',output)
        self.assertNotIn('\x1b',output)
        self.assertLess(len(output),4096)
        result = json.loads((dest/'journal.jsonl').read_bytes().splitlines()[-1])
        self.assertEqual(result['events'], [[1,'SKIP:COPY_METADATA:acl'],[2,'ERROR']])
        for reason in result['reasons'].values():
            self.assertIn('allowed',reason); self.assertIn('denied',reason)
            self.assertIn(reason,output)
        self.assertIn('nlink',result['reasons']['2'])

    def done_trees(self):
        # Snapshot and live have different children with the same name. Use
        # dataset roots (whose snapshot inode is not necessarily the live oid).
        live, snap = self.root/'live', self.root/'snap'
        for tree in (live, snap):
            tree.mkdir()
            (tree/'one').touch()
        fs = SimpleNamespace(ds='malfixture/data', live=self.stack.enter_context(f.ma.directory(live)),
                             snap=self.stack.enter_context(f.ma.directory(snap)), dev=live.stat().st_dev,
                             sdev=snap.stat().st_dev)
        for ctx in (patch.object(f, 'Filesystem', return_value=fs), patch.object(f.ma, 'check_destination'),
                    patch.object(f, 'require_root'), patch.object(f, 'birth', return_value=1),
                    patch.object(f, 'linux_flags', return_value=0)):
            self.stack.enter_context(ctx)
        return live, snap

    def test_done_directories(self):
        live, snap = self.done_trees()
        dest, rc = self.make('dirs', '--max-ops', '1')
        self.assertEqual(rc, 0)
        journal = dest/'journal.jsonl'
        doc = json.loads((dest/'manifest.json').read_bytes())
        op = dict(op='DIR_TOUCH', oid=live.stat().st_ino, paths=['.'], zap='fat', blocks=3,
                  size=snap.stat().st_size, snapshot=doc['snapshots'][0])
        def run(result, field='', **changes):
            raw = f.dump(dict(op, **changes))
            doc.update(counts={'DIR_TOUCH':1}, rewrite_bytes=0, sha256=f.digest(raw))
            key = f.digest(f.dump(doc))
            (dest/'manifest.json').write_bytes(f.dump(doc))
            (dest/'ops.jsonl').write_bytes(raw)
            journal.write_bytes(f.dump(dict(manifest=key, events=[[1,'BEGIN'],[1,'DONE']])))
            journal.chmod(0o600)
            before = {p:p.read_bytes() for p in dest.iterdir()}
            for tree in (live, snap):
                os.utime(tree, ns=(2000000000000000000, 1900000000000000000))
            with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                rc = f.main(['reconcile', str(dest), '--expect-sha256', key, '--verify-done'])
            self.assertEqual(rc, int(result != 'VERIFIED_DONE'), err.getvalue())
            receipt = json.loads(out.getvalue().splitlines()[-1])
            self.assertEqual(receipt['verification']['DIR_TOUCH'][result], 1, err.getvalue())
            self.assertEqual(receipt['seed'], key)
            self.assertIn(field, err.getvalue())
            self.assertNotIn('private', err.getvalue())
            self.assertEqual(before, {p:p.read_bytes() for p in dest.iterdir()})
        run('VERIFIED_DONE')
        with patch.object(f, 'attrs', side_effect=[{b'label':b'private'}, {b'label':b'new'}]):
            run('UNRESOLVED', 'len=7 sha256=' + f.digest(b'private'))
        run('CHANGED_SINCE', 'ino', oid=live.stat().st_ino+1)
        (live/'one').unlink()
        (live/'one').symlink_to('missing')
        run('UNRESOLVED', 'd_type')
        (live/'one').rename(live/'two')
        run('UNRESOLVED', 'entry_name')
        (live/'extra').touch()
        run('UNRESOLVED', 'entry_count')
        (live/'extra').rename(live/'.metafix-leftover')
        run('UNRESOLVED', 'stage expected=')

    def test_done_sample_coverage(self):
        live, snap = self.done_trees()
        dest, rc = self.make('sample')
        self.assertEqual(rc, 0)
        doc = json.loads((dest/'manifest.json').read_bytes())
        for name in ('.', 'one'):
            os.utime(live/name, ns=f.times((snap/name).stat()))
        # At 40%, seed selects directory 2 and rewrite 5. Only 1-4
        # are DONE, so rewrite 3 (lower hash than 4) must be added.
        directory = dict(op='DIR_TOUCH', snapshot=doc['snapshots'][0], oid=live.stat().st_ino,
                         paths=['.'], size=snap.stat().st_size, zap='micro', blocks=0)
        file = dict(directory, op='REWRITE', oid=(snap/'one').stat().st_ino, paths=['one'], size=0, zap='-')
        bad = max((snap/'one').stat().st_ino, live.stat().st_ino) + 1
        ops = [dict(directory, oid=bad), directory, file, dict(file, oid=bad+1), dict(file, oid=bad+2)]
        raw = b''.join(map(f.dump, ops))
        doc.update(ops=len(ops), counts={'DIR_TOUCH':2, 'REWRITE':3}, rewrite_bytes=0, sha256=f.digest(raw))
        key = f.digest(f.dump(doc))
        (dest/'manifest.json').write_bytes(f.dump(doc))
        (dest/'ops.jsonl').write_bytes(raw)
        journal = dest/'journal.jsonl'
        events = [[n, result] for n in range(1, 6) for result in ('BEGIN', 'DONE' if n < 5 else 'SKIP:CHANGED')]
        journal.write_bytes(f.dump(dict(manifest=key, events=events)))
        journal.chmod(0o600)
        def sample(percent, status):
            with patch.object(f, 'safe_linux'), patch.object(f, 'proof_birth', return_value=1), \
                    redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
                rc = f.main(['reconcile', str(dest), '--expect-sha256', key, '--verify-done',
                             '--sample-percent', percent, '--seed', 'seed', '--jobs', '2'])
            self.assertEqual(rc, status, err.getvalue())
            lines = out.getvalue().splitlines()
            return json.loads(lines[-1])['verification'], lines, err.getvalue()
        proof, lines, _ = sample('40', 0)
        self.assertEqual([line.split()[1] for line in lines if line.startswith('op ')], ['2', '3'])
        for kind in ('DIR_TOUCH', 'REWRITE'):
            self.assertEqual((proof[kind]['checked'], proof[kind]['VERIFIED_DONE'], proof[kind]['SKIPPED']), (1, 1, 1))
        proof, _, err = sample('60', 1)  # Now the bad directory 1 also qualifies.
        self.assertIn('op 1 ', err)
        self.assertEqual(proof['DIR_TOUCH']['checked'], 2)
        with patch.object(f, 'cover_done'):
            self.assertIn('no DONE rows checked for REWRITE', sample('40', 1)[2])

    def test_verify_done_cli_exclusive(self):
        base = ['reconcile','plan','--expect-sha256','key']
        with patch.object(f,'apply') as apply, redirect_stderr(io.StringIO()):
            for opts in (['--apply','--verify-done'], ['--sample-percent','100'], ['--seed','x'], ['--jobs','1'],
                         *(['--verify-done','--sample-percent',v] for v in ('nan','0','-1','101','inf'))):
                with self.assertRaises(SystemExit):
                    f.main(base+opts)
            apply.assert_not_called()

    def test_done_sampling(self):
        def sample(seed, kind, pct=10, order=range(1000)):
            return {i for i in order if f.sampled(seed, kind, i, pct)}
        for kind in f.CLASSES:
            chosen = sample('seed', kind)
            self.assertTrue(chosen)
            self.assertEqual(chosen, sample('seed', kind, order=reversed(range(1000))))
            self.assertNotEqual(chosen, sample('other', kind))
            self.assertLess(chosen, sample('seed', kind, 20.5))
            self.assertEqual(len(sample('seed', kind, 100)), 1000)

    def test_reconcile_published_links_and_replay(self):
        dest, rc = self.make('recovery','--max-ops','1')
        live, snap = self.root/'live',self.root/'snap'
        for tree in (live,snap):
            for sub in ('a','b'):
                (tree/sub).mkdir(parents=True)
            (tree/'a/one').write_bytes(b'x'*30)
            os.link(tree/'a/one',tree/'b/two')
        src, dst = snap/'a/one', live/'a/one'
        op = json.loads((dest/'ops.jsonl').read_bytes())
        op['oid'] = src.stat().st_ino
        (dest/'ops.jsonl').write_bytes(f.dump(op))
        doc = json.loads((dest/'manifest.json').read_bytes())
        doc['sha256'] = f.digest(f.dump(op)); key = f.digest(f.dump(doc))
        (dest/'manifest.json').write_bytes(f.dump(doc))
        fs = SimpleNamespace(ds='malfixture/data',live=self.stack.enter_context(f.ma.directory(live)),
                             snap=self.stack.enter_context(f.ma.directory(snap)),dev=live.stat().st_dev,sdev=snap.stat().st_dev)
        journal = dest/'journal.jsonl'
        original = f.dump(dict(manifest=key,events=[[1,'BEGIN']]))+f.dump(dict(manifest=key,events=[[1,'ERROR']]))
        journal.write_bytes(original);journal.chmod(0o600)
        # Synthetic mounts lack ZFS atime=off, statx parity and FS_IOC_GETFLAGS.
        for ctx in [patch.object(f,'Filesystem',return_value=fs), patch.object(f.ma,'check_destination'),
                    patch.object(f,'safe_linux'), patch.object(f,'proof_birth',return_value=1),
                    patch.object(f,'require_root'),
                    patch.object(f.ma,'index',side_effect=lambda *_: sqlite3.connect(':memory:')),
                    patch.object(f.ma,'rewrite_available',return_value='no')]:
            self.stack.enter_context(ctx)
        rawmeta = f.metadata
        def meta(fd):
            m=rawmeta(fd)
            return m[:4]+((1,m[4][1]),1)+m[6:]
        self.stack.enter_context(patch.object(f,'metadata',meta))
        def attempt(expected,*options,digest=key):
            err=io.StringIO()
            with redirect_stderr(err), redirect_stdout(io.StringIO()):
                rc=f.main(['reconcile',str(dest),'--expect-sha256',digest,*options])
            self.assertEqual(rc, int(bool(expected)),err.getvalue())
            if expected:
                self.assertIn(expected,err.getvalue())
                self.assertEqual(journal.read_bytes(),original)
        attempt('sha256','--apply',digest='wrong')
        with patch.object(fs,'live',fs.snap):
            attempt('original inode','--apply')
        (live/'b/two').rename(live/'b/other')
        attempt('missing exact name','--apply')
        (live/'b/other').rename(live/'b/two')
        stray=live/'b/.metafix-x';stray.touch();attempt('stray','--apply');stray.unlink()
        os.link(dst,live/'extra');attempt('nlink','--apply');(live/'extra').unlink()
        dst.write_bytes(b'y'*30);os.utime(dst,ns=f.times(src.stat()));attempt('blake2b','--apply')
        dst.write_bytes(b'x'*30);os.utime(dst,ns=f.times(src.stat()))
        with patch.object(f,'proof_birth',side_effect=[1,2]):attempt('birth','--apply')
        self.stack.enter_context(patch.object(f,'birth',return_value=1))
        self.stack.enter_context(patch.object(f,'linux_flags',return_value=0))
        for sub in ('a','b'):
            stamp=(2_000_000_000_000_000_000, (snap/sub).stat().st_mtime_ns)
            for tree in (live,snap): os.utime(tree/sub,ns=stamp)
        os.utime(live/'b',ns=(stamp[0],stamp[1]+10**12))
        attempt('mtime_ns','--apply')
        os.utime(live/'b',ns=stamp)
        attempt(None);self.assertEqual(journal.read_bytes(),original)
        journal.write_bytes(original.replace(b'ERROR',b'DONE'))
        saved=original; original=journal.read_bytes()
        files=set(dest.iterdir())
        attempt(None,'--verify-done')
        os.utime(live/'b',ns=(stamp[0],stamp[1]+10**12))
        attempt('UNRESOLVED parent metadata','--verify-done')
        stray.touch();os.utime(live/'b',ns=stamp)
        attempt('UNRESOLVED stray stage','--verify-done')
        dst.rename(live/'a/other')
        attempt('UNRESOLVED stray stage','--verify-done')
        (live/'a/other').rename(dst);stray.unlink()
        src.rename(snap/'a/other')
        attempt('UNRESOLVED missing exact name','--verify-done')
        (snap/'a/other').rename(src)
        for tree in (live,snap): os.utime(tree/'a',ns=stamp)
        lstat = os.lstat
        live_parent = (live/'a').stat().st_ino
        def denied(name, **kw):
            if name == b'one' and os.fstat(kw['dir_fd']).st_ino == live_parent:
                raise PermissionError(errno.EACCES, 'denied')
            return lstat(name, **kw)
        with patch.object(os, 'lstat', denied):
            attempt('UNRESOLVED PermissionError','--verify-done')
        (live/'b/two').rename(live/'b/other')
        attempt('CHANGED_SINCE','--verify-done','--jobs','2')
        (live/'b/other').rename(live/'b/two')
        os.utime(live/'b',ns=stamp)
        dst.write_bytes(b'y'*30);os.utime(dst,ns=f.times(src.stat()))
        attempt('UNRESOLVED published copy mismatch at blake2b','--verify-done')
        os.utime(dst,ns=(1,src.stat().st_mtime_ns+10**9))
        attempt('CHANGED_SINCE published copy mismatch at mtime,blake2b','--verify-done')
        dst.chmod(src.stat().st_mode ^ 0o100)
        attempt('UNRESOLVED published copy mismatch at mode,mtime,blake2b','--verify-done')
        dst.chmod(src.stat().st_mode)
        self.assertEqual(set(dest.iterdir()),files)
        dst.write_bytes(b'x'*30);os.utime(dst,ns=f.times(src.stat()))
        original=saved;journal.write_bytes(original)
        old=dst.stat()
        attempt(None,'--apply');self.assertEqual(f.identity(old),f.identity(dst.stat()))
        self.assertEqual(json.loads(journal.read_bytes().splitlines()[-1])['events'],[[1,'RECONCILED_DONE']])
        with patch.object(f,'execute',side_effect=AssertionError('retried published file')), \
                redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(f.main(['apply',str(dest),'--expect-sha256',key,'--quiesced','--apply']),0)
        self.assertEqual(json.loads(out.getvalue().splitlines()[-1])['counts'],{'REWRITE:RESUMED':1})
        original = original.splitlines(keepends=True)[0];journal.write_bytes(original)
        attempt(None,'--apply');self.assertIn(b'RECONCILED_DONE',journal.read_bytes())
        original = journal.read_bytes()+f.dump(dict(manifest=key,events=[[1,'BEGIN']]))
        journal.write_bytes(original)
        attempt('invalid journal transition','--apply')


class Safety(Temp):
    def test_symlink_and_device(self):
        (self.root/'child').mkdir()
        (self.root/'link').symlink_to('child')
        with self.assertRaises(OSError), f.descend(self.fd, b'link', self.root.stat().st_dev):
            pass
        with self.assertRaises(f.Skip), f.descend(self.fd, b'child', self.root.stat().st_dev+1):
            pass

    def test_dnode_birth_flags_and_time_readback(self):
        file = self.root/'dnode'
        file.write_bytes(b'original')
        st = file.stat()
        with file.open('rb') as h, patch.object(f,'BSD',True), patch.object(f,'birth') as born, \
                patch.object(f,'flags',return_value=0x800) as flags, patch.object(os,'utime') as ut:
            fd = h.fileno()
            for dry in (True,False):
                born.return_value = st.st_mtime_ns+1
                with self.assertRaisesRegex(f.Skip,'BIRTHTIME'):
                    f.touch_dnode(fd,st,dry,True)
                born.return_value = st.st_mtime_ns
                flags.return_value = 0
                with self.assertRaisesRegex(f.Skip,'ARCHIVE'):
                    f.touch_dnode(fd,st,dry,True)
                flags.return_value = 0x800
            ut.assert_not_called()
            def race(fd,**kw):
                self.assertEqual(kw['ns'],f.times(st))
                flags.return_value = 0x8800
            ut.side_effect = race
            with self.assertRaisesRegex(f.Skip,'RACED'):
                f.touch_dnode(fd,st,False,True)
            flags.return_value = 0x800
            with self.assertRaisesRegex(ValueError,'metadata'):
                f.touch_dnode(fd,st,False,False)

            flags.return_value = 0x800
            ut.side_effect = None
            def changed(fd, after):
                if after is st:
                    return 0
                os.truncate(file, 1)
                raise f.StatABI('changed')
            born.side_effect = [0, f.StatABI('layout')]
            with self.assertRaises(f.StatABI):
                f.touch_dnode(fd,st,False,True)
            born.side_effect = changed
            with self.assertRaisesRegex(f.Skip,'RACED'):
                f.touch_dnode(fd,st,False,True)

    def test_changed_and_flags(self):
        obj = dict(st_ino=3, st_size=50, st_mode=0o100600, st_ctime_ns=123, st_mtime_ns=145, st_nlink=1)
        op = dict(oid=3, op='REWRITE', size=50, paths=['abc'])
        fs = SimpleNamespace(dev=1, sdev=2)
        for key in obj:
            live = dict(obj)
            live[key] = 0
            with self.subTest(k=key), self.assertRaisesRegex(f.Skip,'CHANGED'):
                f.compare(SimpleNamespace(st_dev=1,**live),SimpleNamespace(st_dev=2,**obj),fs,op)
        for bits in (2,4,0x10000):
            with self.assertRaisesRegex(f.Skip,'FLAGS'):
                f.safe_flags(SimpleNamespace(st_flags=bits))

    def test_stage_mode_and_ownership(self):
        foreign = self.root/'.metafix-foreign'
        foreign.write_bytes(b'keep')
        old = os.umask(0)
        try:
            with self.assertRaisesRegex(OSError, 'injected'):
                with f.stage(self.fd) as (fd, token):
                    self.assertFalse(os.fstat(fd).st_mode & 0o077)
                    raise OSError(errno.EACCES,'injected')
        finally:
            os.umask(old)
        self.assertEqual(list(self.root.iterdir()), [foreign])
        self.assertEqual(foreign.read_bytes(), b'keep')

    def test_inherited_stage_and_privacy_failure(self):
        real = os.open
        def inherited(*a, **kw):
            fd = real(*a, **kw)
            os.fchmod(fd, 0o644)
            return fd
        with patch.object(os, 'open', inherited), f.stage(self.fd) as (fd, _):
            self.assertEqual(os.fstat(fd).st_mode & 0o777, 0o600)
        with patch.object(f, 'private_copy', side_effect=ValueError('unsafe')):
            with self.assertRaisesRegex(f.Skip, 'STAGE_PRIVATE'), f.stage(self.fd):
                self.fail('unsecured stage yielded')
        self.assertFalse(list(self.root.iterdir()))

    def test_dry_and_apply_gates(self):
        file = self.root/'photo'
        file.write_bytes(b'photo')
        st = file.stat()
        pairs = [(self.fd, b'photo')]
        args = SimpleNamespace(apply=False)
        info = (5, st.st_mode, st.st_uid, st.st_gid, f.times(st), st.st_mtime_ns + 1, f.UF_ARCHIVE, {}, b'acl')
        with file.open('rb') as h, patch.object(f, 'BSD', True), patch.object(f, 'metadata', return_value=info), \
                patch.object(f, 'extnames', return_value=()) as system, patch.object(f, 'birth',return_value=0) as born:
            for dry in (True,False):
                args.apply = not dry
                with self.assertRaisesRegex(f.Skip,'^BIRTHTIME$'):
                    f.rewrite(h.fileno(),pairs,st,False,dry)
                born.return_value = os.fstat(self.fd).st_mtime_ns+1
                with self.assertRaisesRegex(f.Skip,'DIR_BIRTHTIME'):
                    f.touch_dir(self.fd,dict(zap='micro',blocks=1),None,args)
                with self.assertRaisesRegex(f.Skip,'DIR_BIRTHTIME'):
                    f.rewrite(h.fileno(),pairs,st,False,dry,True)
                born.return_value = 0
                system.return_value = [b'secret']
                with self.assertRaisesRegex(f.Skip,'SYSTEM_EXTATTR'):
                    f.rewrite(h.fileno(),pairs,st,False,dry,True)
                system.return_value = ()
                with patch.object(f,'safe_flags',side_effect=f.Skip('FLAGS')):
                    with self.assertRaisesRegex(f.Skip,'FLAGS'):
                        f.rewrite(h.fileno(),pairs,st,False,dry,True)
                with patch.object(f,'replace_file') as copy:
                    self.assertTrue(f.rewrite(h.fileno(),pairs,st,False,dry,True))
                    if dry:
                        copy.assert_not_called()
                    else:
                        self.assertEqual(copy.call_args.args[3],info[:5]+(st.st_mtime_ns,)+info[6:])

    def test_readonly_links_and_prepublish_failure(self):
        a,b = self.root/'a', self.root/'b'
        a.write_bytes(b'a'); os.link(a,b)
        st = a.stat()
        pairs = [(self.fd,b'a'),(self.fd,b'b')]
        with a.open('rb') as h, patch.object(f,'extnames',return_value=()), patch.object(f,'metadata') as meta:
            meta.return_value = (1,st.st_mode,0,0,f.times(st),0,0x1800,{},None)
            with patch.object(f,'BSD',True), patch.object(f,'birth',return_value=0), patch.object(f,'stage') as stage:
                for dry in (True,False):
                    with self.assertRaisesRegex(f.Skip,'READONLY_LINKS'):
                        f.rewrite(h.fileno(),pairs,st,False,dry)
                meta.return_value = (1,st.st_mode,0,0,f.times(st),0,0x8000,{},None)
                for dry in (True,False):
                    for names in (pairs[:1],pairs):
                        with self.assertRaisesRegex(f.Skip,'^ARCHIVE_CLEAR$'):
                            f.rewrite(h.fileno(),names,st,False,dry)
                    if dry:
                        self.assertFalse(f.rewrite(h.fileno(),pairs,st,True,dry))
                stage.assert_not_called()
            with patch.object(f,'copy_meta'), patch.object(os,'link',side_effect=PermissionError(errno.EPERM,'link')):
                with self.assertRaisesRegex(f.Skip,'EPERM'):
                    f.replace_file(h.fileno(),pairs,st,meta.return_value)
        self.assertTrue(a.samefile(b)); self.assertEqual(a.stat().st_ino,st.st_ino)
        self.assertEqual(set(self.root.iterdir()),{a,b})

    def test_spill_no_utime_and_error_readback(self):
        st = os.fstat(self.fd)
        info = (0,st.st_mode,0,0,f.times(st),st.st_mtime_ns+1,0,{b'x':b'y'},None)
        with patch.object(f,'BSD',True), patch.object(f,'metadata',return_value=info) as meta, \
                patch.object(f,'set_attr') as setter, patch.object(os,'utime') as ut:
            f.reset(self.fd, True); setter.assert_not_called()
            f.reset(self.fd, False); setter.assert_called_once()
            setter.side_effect = PermissionError(errno.EPERM,'set')
            with self.assertRaisesRegex(f.Skip,'SPILL'):
                f.reset(self.fd, False)
            meta.side_effect = [info,info[:-1]+(b'changed',)]
            with self.assertRaisesRegex(ValueError,'altered'):
                f.reset(self.fd,False)
            with patch.object(f,'birth',return_value=info[5]), patch.object(f,'times',side_effect=[(0,0),info[4]]):
                with self.assertRaisesRegex(ValueError,'birthtime'):
                    f.restore(self.fd,st)
            ut.assert_not_called()

    def test_breaker_and_stray_preflight(self):
        key = 'mal/data@s'
        fs = SimpleNamespace(pool='mal', ds='mal/data', live=self.fd, snap=self.fd,
                             dev=os.fstat(self.fd).st_dev, sdev=os.fstat(self.fd).st_dev)
        args = SimpleNamespace(apply=True, jobs=4, max_bytes=0, fat_zap='random')
        ops = []
        for name in 'abcd':
            d = self.root/name
            d.mkdir()
            st = d.stat()
            ops.append(f.dump(dict(snapshot=key, paths=[name], oid=st.st_ino, size=st.st_size,
                                   op='DIR_TOUCH', blocks=2, zap='fat')))
        (self.root/'ops.jsonl').write_bytes(b''.join(ops))
        doc = dict(snapshots=[key], ops=4, counts={'DIR_TOUCH':4}, rewrite_bytes=0,
                   sha256=f.digest(b''.join(ops)))
        def replay():
            db = sqlite3.connect(':memory:')
            self.addCleanup(db.close)
            f.spool(db, self.fd, doc)
            return db, f.journal(self.stack, self.fd, 'key', db, True)
        db, append = replay()
        before = [(self.root/x).stat() for x in 'abcd']
        with patch.object(f, 'safe_linux'), patch.object(f.subprocess, 'run',
                side_effect=f.subprocess.CalledProcessError(1, 'zpool sync')) as sync, redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError, 'circuit breaker'):
                f.perform(db, {key:fs}, args, append, False, f.Counter())
        self.assertEqual(sync.call_count, 1)
        self.assertEqual(f.times(before[0]), f.times((self.root/'a').stat()))
        self.assertFalse(list((self.root/'a').iterdir()))
        self.assertEqual([s.st_ctime_ns for s in before[1:]], [(self.root/x).stat().st_ctime_ns for x in 'bcd'])
        db, _ = replay()
        self.assertEqual(list(db.execute('SELECT result FROM jobs ORDER BY id')),
                         [('SKIP:ZDB_UNVERIFIED',), (None,), (None,), (None,)])
        f.preflight(db, {key:fs}, args)
        for failure, limit in [(OSError(errno.EIO, 'media'), 1), (OSError(errno.ENOSPC, 'full'), 1),
                               (OSError(errno.EROFS, 'readonly'), 1), (f.StatABI('layout'), 1),
                               (f.Skip('FAT_EXHAUSTED'), 3)]:
            def refuse(*args):
                with f.refusal('DIR_STAGE'):
                    raise failure
            events = []
            with patch.object(f, 'execute', refuse), redirect_stderr(io.StringIO()), self.subTest(failure=failure):
                with self.assertRaisesRegex(ValueError, 'circuit breaker'):
                    f.perform(db, {key:fs}, args, lambda rows, reasons=None: events.extend(rows), False, f.Counter())
                self.assertEqual(len(events), 2*limit)
                self.assertTrue(all(result.startswith('SKIP:') for _, result in events[1::2]))
        # Three adjacent exhausted directories must still trip when the
        # last member of the same multi-object result is successful.
        args.fat_batch = 4
        def mixed(fs, oids):
            return {oid:(f.Counter(raidz_l0=int(oid!=before[-1].st_ino)),2) for oid in oids}
        events = []
        with patch.object(f,'safe_linux'), patch.object(f,'sample_fat'), patch.object(f,'live_zaps',mixed), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError,'circuit breaker'):
                f.perform(db, {key:fs}, args, events.extend, False, f.Counter())
        self.assertEqual([result for n,result in events[4:]], ['SKIP:FAT_EXHAUSTED']*3+['DONE'])
        for args.fat_batch in (2,4):
            events = []
            with patch.object(f,'safe_linux'), patch.object(f,'sample_fat') as sample, \
                    patch.object(f,'live_zaps',lambda fs,oids:{o:(f.Counter(raidz_l0=1),2) for o in oids}), \
                    redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                with self.assertRaisesRegex(ValueError,'circuit breaker'):
                    f.perform(db, {key:fs}, args, events.extend, False, f.Counter())
                self.assertEqual(events[-1],[4,'SKIP:FAT_ABORTED'])
                self.assertEqual(sum(c.args[1]==128 for c in sample.call_args_list),3)
        stray = self.root/'d'/'.metafix-leftover'
        stray.touch()
        with redirect_stderr(io.StringIO()) as err:
            args.apply = False
            f.preflight(replay()[0], {key:fs}, args)
            self.assertIn('STRAY', err.getvalue())
            args.apply = True
            with self.assertRaisesRegex(ValueError, 'stray'):
                f.preflight(replay()[0], {key:fs}, args)
        self.assertTrue(stray.exists())

    def test_multi_zap_requires_exact_complete_sequence(self):
        data = (Path(__file__).parent/'metaaudit-core.zdb').read_bytes()
        header = next(line for line in data.splitlines(True) if line.split() == f.ma.HEADER)
        parts = [header+p for p in data.split(header)[1:] if b'ZFS directory' in p.splitlines()[0]]
        first, second = parts[:2]
        def parse(body):
            return f.zap_trees(io.BytesIO(b'Dataset mal/d [ZPL], ID 1\n'+body),
                               'mal/d', [34,37], {0:'raidz',1:'special'})
        self.assertEqual(set(parse(first+second)), {34,37})
        for bad in [first, second+first, first+first, first+second+second,
                    first+second.split(b'Indirect blocks:')[0],
                    first.replace(b'Indirect blocks:',header+b'Indirect blocks:')+second,
                    first+second+b'unexpected\n']:
            with self.assertRaises((ValueError,StopIteration)):
                parse(bad)

    def test_batch_retries_only_unfinished_and_stops_on_bad_zdb(self):
        key = 'mal/d@s'
        fs = SimpleNamespace(ds='mal/d',live=self.fd,snap=self.fd,
                             dev=os.fstat(self.fd).st_dev,sdev=os.fstat(self.fd).st_dev)
        args = SimpleNamespace(apply=True, jobs=1, max_bytes=0, fat_zap='random',fat_batch=2)
        data = []
        for name in 'abc':
            d = self.root/name
            d.mkdir()
            st = d.stat()
            data.append(dict(snapshot=key, paths=[name], oid=st.st_ino, size=st.st_size,
                             op='DIR_TOUCH', blocks=2, zap='fat'))
        raw = b''.join(map(f.dump,data))
        (self.root/'ops.jsonl').write_bytes(raw)
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        f.spool(db,self.fd,dict(snapshots=[key],ops=3,counts={'DIR_TOUCH':3},
                                rewrite_bytes=0,sha256=f.digest(raw)))
        ids = [op['oid'] for op in data]
        seen = []
        def stop(fs, oids):
            f.STOP.set()
            return {oid:(f.Counter(raidz_l0=1),2) for oid in oids}
        try:
            with patch.object(f,'safe_linux'), patch.object(f,'sample_fat') as sample, \
                    patch.object(f,'live_zaps',stop), redirect_stdout(io.StringIO()):
                slots = f.fat_batch(list(enumerate(data)),fs)
                self.assertEqual(sample.call_count,3)
                self.assertEqual([s[1] for s in slots],['SKIP:FAT_ABORTED']*3)
        finally:
            f.STOP.clear()
        def verify(fs, oids):
            seen.append(list(oids))
            if len(seen)==2:
                raise ValueError('missing object')
            return {oid:(f.Counter(raidz_indirect=int(oid==ids[1])),2) for oid in oids}
        before = [(self.root/n).stat() for n in 'abc']
        events = []
        with patch.object(f,'safe_linux'), patch.object(f,'live_zaps',verify), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaisesRegex(ValueError,'circuit breaker'):
                f.perform(db,{key:fs},args,events.extend,False,f.Counter())
        self.assertEqual(seen,[ids[:2],ids[1:2]])
        self.assertEqual(events,[[1,'BEGIN'],[2,'BEGIN'],[1,'DONE'],[2,'SKIP:ZDB_UNVERIFIED']])
        self.assertEqual(before[2].st_ctime_ns,(self.root/'c').stat().st_ctime_ns)
        self.assertEqual(list(map(f.times,before)),[f.times((self.root/n).stat()) for n in 'abc'])
        self.assertFalse(list(self.root.rglob('.metafix-*')))

    def test_live_micro_race(self):
        args = SimpleNamespace(apply=True, allow_live_micro=True)
        op = dict(zap='micro', blocks=1)
        unlink, utime = os.unlink, os.utime
        changed = (10**18, 10**18)
        def race(*a, **kw):
            unlink(*a, **kw)
            utime(self.fd, ns=changed)
        with patch.object(os, 'unlink', race), patch.object(f, 'set_flags') as setter:
            with self.assertRaisesRegex(f.Skip, 'RACED'):
                f.touch_dir(self.fd, op, None, args)
            setter.assert_not_called()
        self.assertEqual(f.times(os.fstat(self.fd)), changed)
        def changed_flags(st):
            return f.UF_ARCHIVE | int(st.st_ino == os.fstat(self.fd).st_ino and st.st_mtime_ns != changed[1])
        with patch.object(f, 'flags', changed_flags), patch.object(os, 'utime') as ut, \
                patch.object(f, 'set_flags') as setter:
            with self.assertRaisesRegex(f.Skip, 'RACED'):
                f.touch_dir(self.fd, op, None, args)
            ut.assert_not_called()
            setter.assert_not_called()
        def birth(fd, st):
            utime(fd, ns=changed)
            raise f.StatABI('unverified stat layout or concurrent change')
        post = os.fstat(self.fd)
        with patch.object(f, 'BSD', True), patch.object(f, 'birth', birth), self.assertRaisesRegex(f.Skip, 'RACED'):
            f.restore_live(self.fd, post, [post]*3)
        self.assertEqual(f.times(os.fstat(self.fd)), changed)
        def lose(fd, **kw):
            utime(fd, ns=(10**18+1, 10**18+1))
        with patch.object(os, 'utime', lose), self.assertRaisesRegex(f.Skip, 'RACED'):
            f.touch_dir(self.fd, op, None, args)
        self.assertEqual(os.listdir(self.fd), [])
        with patch.object(os, 'unlink', side_effect=PermissionError()), self.assertRaises(f.Reconcile):
            f.touch_dir(self.fd, op, None, args)

    def test_dir_failure_skip_and_restore(self):
        args = SimpleNamespace(apply=True,fat_zap='random')
        op = dict(zap='fat',blocks=2,oid=2)
        fs = SimpleNamespace(pool='mal',ds='mal/data',classes={},zflags=[])
        before = f.times(os.fstat(self.fd))
        with patch.object(f.subprocess,'run',side_effect=OSError('sync')):
            with self.assertRaisesRegex(f.Skip,'ZDB_UNVERIFIED'):
                f.touch_dir(self.fd,op,fs,args)
        with patch.object(f,'live_zap',return_value=(dict(raidz_l0=1),2)), redirect_stdout(io.StringIO()):
            with self.assertRaisesRegex(f.Skip,'FAT_EXHAUSTED'):
                f.touch_dir(self.fd,op,fs,args)
        self.assertEqual(f.times(os.fstat(self.fd)),before)
        self.assertEqual(os.listdir(self.fd),[])

    def test_parent_sync_after_restore(self):
        a = self.root/'a'
        a.write_bytes(b'a')
        st = a.stat()
        info = (1, st.st_mode, 0, 0, f.times(st), None, 0, {}, None)
        events = []
        restore, fsync = f.restore, os.fsync

        def restored(fd, saved):
            restore(fd, saved)
            events.append(('restore', fd))

        def synced(fd):
            fsync(fd)
            events.append(('sync', fd))

        expected = [('restore', self.fd), ('sync', self.fd)]
        with patch.object(f, 'restore', restored), patch.object(os, 'fsync', synced):
            with a.open('rb') as h, patch.object(f, 'metadata', return_value=info), patch.object(f, 'copy_meta'):
                f.replace_file(h.fileno(), [(self.fd, b'a')], st, info)
            self.assertEqual(events[-2:], expected)
            events.clear()
            f.touch_dir(self.fd, dict(zap='micro'), None, SimpleNamespace(apply=True))
            self.assertEqual(events[-2:], expected)
        with patch.object(os, 'fsync', side_effect=OSError('sync failed')):
            with self.assertRaisesRegex(f.Reconcile, 'sync failed'):
                f.touch_dir(self.fd, dict(zap='micro'), None, SimpleNamespace(apply=True))

    def test_uncertain_cleanup_is_not_skipped(self):
        args = SimpleNamespace(apply=True)
        with patch.object(f, 'restore', side_effect=OSError(errno.ENOSPC,'restore')):
            with self.assertRaisesRegex(f.Reconcile,'restoration'):
                f.touch_dir(self.fd,dict(zap='micro',blocks=1),None,args)
        self.assertFalse(os.listdir(self.fd))
        with patch.object(os, 'unlink', side_effect=OSError(errno.EACCES,'cleanup')):
            with self.assertRaisesRegex(f.Reconcile,'cleanup'):
                f.touch_dir(self.fd,dict(zap='micro',blocks=1),None,args)
        self.assertEqual(len(os.listdir(self.fd)),1)

    def test_capacity_reasons(self):
        fs = {'mal/d@s':SimpleNamespace(pool='mal',ds='mal/d')}
        with patch.object(f,'prop',side_effect=['119','500','500','120','500','119','120','500','120']), redirect_stdout(io.StringIO()):
            for reason in ('DATASET_SPACE','POOL_SPACE',None):
                self.assertEqual(f.space(fs,{'mal/d@s':100},100).get('mal/d@s'),reason)

    def test_worker_escapes(self):
        def fail(k):
            if k == 0:
                raise SystemExit(3)
            if k == 1:
                raise OSError(errno.EMFILE, 'fd exhaustion')
        pool = f.Workers(3,fail)
        try:
            slots = pool.batch(list(enumerate(range(3))))
            self.assertEqual([s[1] for s in slots], ['ERROR','ERROR','DONE'])
        finally:
            pool.close()
        self.assertFalse(any(t.is_alive() for t in pool.threads))

    def test_sparse_copy_and_truncate(self):
        with (self.root/'file').open('w+b') as src, f.stage(self.fd) as (dst, token):
            src.write(b'hello'); src.seek(1048576); src.write(b'end'); src.flush()
            f.copy_data(src.fileno(), dst, src.tell())
            self.assertLess(os.fstat(dst).st_blocks * 512, src.tell())
            self.assertEqual(os.pread(dst, 3, 1048576), b'end')
            with self.assertRaises(ValueError):
                f.copy_data(src.fileno(), dst, 32)

    def test_partial_link_rollback(self):
        a,b = self.root/'a', self.root/'b'
        a.write_bytes(b'A' * 1024)
        os.link(a,b)
        st = a.stat()
        real = os.replace
        def fail(src,dst,**kw):
            if dst == b'b':
                raise OSError(errno.EACCES,'injected')
            return real(src,dst,**kw)
        with a.open('rb') as h, patch.object(os,'replace', fail), \
                patch.object(f,'metadata',return_value=(1024,st.st_mode,0,0,f.times(st),None,0,{},None)) as meta, \
                patch.object(f,'copy_meta'):
            with self.assertRaisesRegex(OSError, 'injected'):
                f.replace_file(h.fileno(),[(self.fd,b'a'),(self.fd,b'b')],st,meta.return_value)
        self.assertEqual({x.name for x in self.root.iterdir()}, {'a','b'})
        self.assertTrue(a.samefile(b))
        self.assertEqual(a.stat().st_ino,st.st_ino)
        self.assertEqual(b.read_bytes(),b'A'*1024)

    def test_midcopy_source_change(self):
        p = self.root/'f'
        p.write_bytes(b'original')
        st = p.stat()
        def write(src,dst,size):
            p.write_bytes(b'new writer data')
            raise ValueError('BLAKE2b mismatch')
        with p.open('rb') as h, patch.object(f,'copy_data',write):
            with self.assertRaisesRegex(f.Skip, 'CHANGED'):
                f.replace_file(h.fileno(),[(self.fd,b'f')],st,None)
        self.assertEqual(list(self.root.iterdir()),[p])
        self.assertEqual(p.read_bytes(),b'new writer data')


if __name__ == '__main__':
    unittest.main()