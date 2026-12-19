#!/bin/sh
# DISPOSABLE LAB VM ONLY. Creates and destroys a file-backed ZFS pool.
# Set LAB_HOST to the expected hostname. See docs/TESTING.md before use.
set -eu
umask 077
[ "$(id -u)" = 0 ] || exit 1
if [ -z "${LAB_HOST:-}" ] || [ "$LAB_HOST" != "$(hostname)" ]; then
    echo 'Refusing: set LAB_HOST to the exact disposable VM hostname.' >&2
    exit 1
fi
marker=/etc/zfs-meta-audit-lab
if [ ! -f "$marker" ] || [ -L "$marker" ] || ! contents=$(cat "$marker") ||
    [ "$contents" != "zfs-meta-audit-lab $LAB_HOST" ]; then
    echo 'Refusing: missing or invalid disposable VM marker (see docs/TESTING.md).' >&2
    exit 1
fi
# Match whole, literal names. The allowlist never supplies a write target.
allowlisted() {
    case " ${LAB_ALLOW_POOLS-} " in
        *" $1 "*) return 0 ;;
        *) return 1 ;;
    esac
}
require_allowed_import() {
    allowlisted "$1" || { echo 'Refusing: unexpected imported pool.' >&2; exit 1; }
}
pools=$(zpool list -H -o name) || { echo 'Refusing: cannot list imported pools.' >&2; exit 1; }
case "$(uname -s)" in
    FreeBSD)
        : "${LAB_BACKING_POOL:?set the disposable backing pool name}"
        case "$LAB_BACKING_POOL" in .|..|boot-pool|freenas-boot|*[!a-zA-Z0-9_.-]*) exit 1;; esac
        if allowlisted "$LAB_BACKING_POOL"; then
            echo 'Refusing: allowlisted backing pool.' >&2
            exit 1
        fi
        backing_seen=no
        boot_seen=no
        while IFS= read -r pool; do
            case "$pool" in
                "$LAB_BACKING_POOL") backing_seen=yes ;;
                boot-pool|freenas-boot)
                    [ "$boot_seen" = no ] || exit 1
                    boot_seen=yes ;;
                *) require_allowed_import "$pool" ;;
            esac
        done <<EOF
$pools
EOF
        [ "$backing_seen" = yes ] || exit 1
        parent=/mnt/$LAB_BACKING_POOL
        [ "$(df -P "$parent" | awk 'NR==2 {print $1}')" = "$LAB_BACKING_POOL" ] || exit 1
        ;;
    Linux)
        while IFS= read -r pool; do
            [ -z "$pool" ] || require_allowed_import "$pool"
        done <<EOF
$pools
EOF
        parent=/var/tmp
        case "$(df -P "$parent" | awk 'NR==2 {print $1}')" in
            /dev/zvol/*|/dev/zd[0-9]*) exit 1 ;;
            /dev/*) ;;
            *) exit 1 ;;
        esac
        ;;
    *) exit 1;;
esac
[ "$(realpath "$parent")" = "$parent" ] || exit 1
[ "$(df -Pk "$parent" | awk 'NR==2 {print $4}')" -ge 2097152 ] || exit 1
tool=$(dirname "$0")/metaaudit.py
[ -f "$tool" ] || exit 1
p=mal$(openssl rand -hex 6)
if allowlisted "$p"; then
    echo 'Refusing: generated pool name is allowlisted.' >&2
    exit 1
fi
b=$parent/$p
owned=0
mkdir "$b"
cleanup() {
    if [ "$owned" = 1 ]; then
        [ "$(zpool get -H -o value cachefile "$p")" = "$b/cache" ] || exit 1
        zpool destroy "$p" || exit 1
    fi
    if zpool list -H "$p" >/dev/null 2>&1; then exit 1; fi
    rm -rf "$b"
    test ! -e "$b" || exit 1
    printf 'cleaned %s\n' "$p" >&2
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
for i in 1 2 3 4 5 6 7; do truncate -s 256M "$b/$i"; done
zpool create -o ashift=12 -o cachefile="$b/cache" -m "$b/fs" -O atime=off -O xattr=sa -O dnodesize=legacy \
    "$p" raidz2 "$b/1" "$b/2" "$b/3" "$b/4"
owned=1
# FreeBSD utimes itself lowers birthtime. Receive a tiny Linux-made fixture
# to exercise genuinely later crtime without modifying clocks or send bytes.
if [ "${1-}" = --photo-seed ]; then
    [ "$(uname -s)" = Linux ] || exit 1
    zfs create "$p/seed"
    python3 -I -B - "$b/fs/seed" <<'PY'
import os, sys
from pathlib import Path
album = Path(sys.argv[1])/'album'
album.mkdir()
for name, size in [('photo',1048576),('spill-photo',10)]:
    f = album/name
    f.write_bytes(b'P'*size)
    os.utime(f, ns=(1577836800000000000,1577836800000000000))
PY
    zfs snapshot "$p/seed@photoseed"
    zfs send "$p/seed@photoseed" > "$b/seed"
    gzip -c "$b/seed"
    exit 0
fi
zfs create "$p/evidence"
if [ "$(uname -s)" = FreeBSD ]; then
    gzip -dc "$(dirname "$tool")/photoseed.gz" > "$b/seed"
    zfs receive -u "$p/data" < "$b/seed"
    zfs mount "$p/data"
else
    zfs create "$p/data"
fi
if [ "$(uname -s)" = FreeBSD ]; then zfs set acltype=nfsv4 "$p/evidence"; fi
export TMPDIR="$b/fs/evidence"
python3 -I -B "$(dirname "$tool")/test_metaaudit.py"
python3 -I -B "$(dirname "$tool")/test_metafix.py"
if [ "$(uname -s)" = FreeBSD ]; then
    zfs set acltype=nfsv4 aclmode=restricted aclinherit=passthrough "$p/data"
    zfs set aclinherit=passthrough "$p/evidence"
    setfacl -m 'group:wheel:rxaRc:fd:allow' "$b/fs/evidence"
else
    zfs set acltype=posixacl "$p/data"
fi
# Exercise the new operations separately from the legacy ENOSPC/rewrite lab.
if [ "${1-}" = --dnode-bench ]; then
python3 -I -B - "$(dirname "$tool")" "$p" "$b" <<'PY'
import collections, csv, hashlib, json, os, struct, subprocess, sys, time
from pathlib import Path
here, pool, base = sys.argv[1:]
sys.path.insert(0, here)
import metafix as mf
import metaaudit as ma
base = Path(base)
ds, r, e = pool+'/data', base/'fs/data', base/'fs/evidence'
py = [sys.executable,'-I','-B']
fix = py+[str(Path(here)/'metafix.py')]
cache = ['--cachefile',str(base/'cache')]
def call(*cmd):
    subprocess.run(cmd,check=True)
def audit(label):
    call('zfs','snapshot',ds+'@'+label)
    call('zpool','sync',pool)
    call(*py,Path(here)/'metaaudit.py',pool,ds,'--snapshot',label,'--out',e/label,*cache)
    def rows(file):
        with (e/label/file).open() as f:
            yield from csv.DictReader((s for s in f if not s.startswith('#')),delimiter='\t',quoting=csv.QUOTE_NONE)
    summary=next(x for x in rows('summary.txt') if x['scope']=='dataset')
    print('AUDIT',label,'raidz_dnode_blocks',summary['raidz_dnode_blocks'],flush=True)
    return {x['path']:x for x in rows('objects.tsv')},int(summary['raidz_dnode_blocks'])
def plan(label,audit,op,*extra):
    dest=e/label
    call(*fix,'plan',e/audit,'--out',dest,'--class',op,*extra)
    key=hashlib.sha256((dest/'manifest.json').read_bytes()).hexdigest()
    ops=list(map(json.loads,(dest/'ops.jsonl').read_bytes().splitlines()))
    return fix+['apply',str(dest),'--expect-sha256',key,*cache],ops
def report(cmd):
    start=time.monotonic()
    raw=subprocess.check_output(cmd)
    elapsed=time.monotonic()-start
    print(raw.decode(),flush=True)
    return json.loads(raw.splitlines()[-1])['counts'],elapsed

def details(f):
    with mf.opened(None, f, mf.READ) as fd:
        st=os.fstat(fd)
        mf.safe_linux(fd)
        birth=mf.birth(fd,st) if mf.BSD else ma.capture('stat','-c','%w',str(f))
        assert birth!='-'
        return st.st_ino,st.st_nlink,mf.metadata(fd),birth

if mf.BSD:
    # Test the destructive kernel behavior ONLY on the disposable received seed.
    photo=r/'album/spill-photo'
    with photo.open('rb') as h:
        fd=h.fileno(); st=os.fstat(fd); born=mf.birth(fd,st)
        assert born>st.st_mtime_ns
        for dry in (True,False):
            try: mf.touch_dnode(fd,st,dry,True)
            except mf.Skip as exc: assert str(exc)=='BIRTHTIME'
            else: raise AssertionError('unprotected later birth')
        assert st.st_ctime_ns==photo.stat().st_ctime_ns
        os.utime(fd,ns=mf.times(st))
        assert mf.birth(fd,os.fstat(fd))==st.st_mtime_ns
        print('PASS CORE identical futimens lowered later birth; DNODE_TOUCH refused',flush=True)
        call('chflags','nouarchive',photo)
        st=os.fstat(fd)
        try: mf.touch_dnode(fd,st,False,True)
        except mf.Skip as exc: assert str(exc)=='ARCHIVE_CLEAR'
        else: raise AssertionError('unprotected clear archive flag')
        assert not photo.stat().st_flags & mf.UF_ARCHIVE
        os.utime(fd,ns=mf.times(st))
        assert photo.stat().st_flags & mf.UF_ARCHIVE
        print('PASS CORE identical futimens set archive; DNODE_TOUCH refused',flush=True)

def decorate(f):
    with mf.opened(None,f,mf.READ) as fd:
        mf.set_attr(fd,b'fixture' if mf.BSD else b'user.fixture',b'preserve\x00me')
        if mf.BSD:
            call('setfacl','-m','user:nobody:rxaRc::allow',f)
            call('chflags','uhidden,uarchive',f)
        else:
            # Linux POSIX ACL v2: owner, named nobody, group, mask, other.
            acl=struct.pack('<I',2)+b''.join(struct.pack('<HHI',tag,perm,uid) for tag,perm,uid in
                    [(1,7,0xffffffff),(2,4,65534),(4,0,0xffffffff),(16,4,0xffffffff),(32,0,0xffffffff)])
            os.setxattr(fd,b'system.posix_acl_access',acl)
            assert os.getxattr(fd,b'system.posix_acl_access')==acl
files=r/'files';files.mkdir()
for i in range(192):
    f=files/str(i);f.write_bytes(b'payload');decorate(f)
# Long names force fat ZAPs. Same workload, disjoint names, one dataset.
N=24
for lane in ('serial','grouped'):
    top=r/lane;top.mkdir()
    for i in range(N):
        d=top/str(i);d.mkdir()
        for j in range(120): (d/(str(j)+'x'*70)).touch()
        decorate(d)
call('zfs','snapshot',ds+'@seed')
call('zpool','add',pool,'special','mirror',base/'5',base/'6',base/'7')
old,nold=audit('before')
cmd,ops=plan('dnode','before','DNODE_TOUCH')
reps=[o['paths'][0] for o in ops]
offsets={old[p]['dnode_offset'] for p in reps}
assert len(offsets)==len(ops)>0 and all(old[p]['dnode_block_vdev_class']=='raidz' for p in reps)
assert any(p.startswith('files/') for p in reps) and any(old[p]['type']=='directory' for p in reps)
before={p:details(r/p) for p in reps}
ctimes={p:(r/p).stat().st_ctime_ns for p in reps}
cmd+=['--allow-live-micro','--jobs','4']
pre,_=report(cmd)
assert pre=={'DNODE_TOUCH:WOULD_DO':len(ops)},pre
assert ctimes=={p:(r/p).stat().st_ctime_ns for p in reps}
assert report(cmd+['--apply'])[0]=={'DNODE_TOUCH:DONE':len(ops)}
assert report(cmd+['--apply'])[0]=={'DNODE_TOUCH:RESUMED':len(ops)}
assert before=={p:details(r/p) for p in reps}
protected=[p for p in reps if p.startswith('files/') or
           (p.split('/')[0] in ('serial','grouped') and p.count('/')==1)]
for p in protected:
    meta=before[p][2]
    if mf.BSD:
        assert meta[6] & 0x8000 and meta[7][b'fixture']==b'preserve\x00me' and meta[8]
    else:
        assert meta[7][b'user.fixture']==b'preserve\x00me' and meta[7][b'system.posix_acl_access']
print('PASS nontrivial ACL and user xattr on',len(protected),'representatives',flush=True)
assert all(ctimes[p]!=(r/p).stat().st_ctime_ns for p in reps)
mid,nmid=audit('touched')
assert nold-nmid==len(offsets),(nold,nmid,len(offsets))
for p,row in old.items():
    if row['dnode_offset'] in offsets:
        assert mid[p]['dnode_block_vdev_class']=='special'
    for col in ('object','size','l0_vdev_counts','indirect_vdev_counts'):
        assert row[col]==mid[p][col],(p,col)
print('PASS dnode offsets moved',len(offsets),collections.Counter(old[p]['type'] for p in reps),
      'times/flags/birth/xattrs/ACL/identity intact; ctime advanced',flush=True)
for lane,k in [('serial',1),('grouped',N)]:
    cmd,ops=plan('fat-'+lane,'touched','DIR_TOUCH','--top',lane)
    fat=[o['paths'][0] for o in ops if o['zap']=='fat']
    assert len(fat)==N and all(int(mid[p]['zap_raidz_blocks'])>=2 for p in fat)
    before={p:details(r/p) for p in fat}
    counts,elapsed=report(cmd+['--fat-zap','random','--fat-batch',str(k),'--quiesced','--apply'])
    assert counts=={'DIR_TOUCH:DONE':len(ops)},counts
    assert before=={p:details(r/p) for p in fat}
    assert report(cmd+['--fat-zap','random','--fat-batch',str(k),'--quiesced','--apply'])[0]=={'DIR_TOUCH:RESUMED':len(ops)}
    print('BENCH',lane,'K',k,'fat',N,'total ops',len(ops),'wall_s',round(elapsed,3),
          's_per_fat',round(elapsed/N,4),flush=True)
final,_=audit('after')
assert old.keys()==final.keys()
for lane in ('serial','grouped'):
    for i in range(N):
        p=lane+'/'+str(i)
        assert final[p]['zap_raidz_blocks']==final[p]['indirect_raidz_blocks']=='0'
        assert int(final[p]['zap_special_blocks'])>=int(mid[p]['zap_raidz_blocks'])
assert not list(r.rglob('.metafix-*'))
print('PASS re-audited both fat cohorts: zero RAIDZ ZAP L0 and indirect pointers',flush=True)
PY
exit 0
fi
python3 -IB - "$(dirname "$tool")" "$p" "$b" <<'PY'
import collections, csv, hashlib, json, os, signal, subprocess, sys, time
from pathlib import Path
here, pool, base = sys.argv[1:]
sys.path.insert(0, here)
import metafix as mf
import metaaudit as ma
base = Path(base)
ds = pool+'/data'
r = base/'fs'/'data'
e = base/'fs'/'evidence'
cache = str(base/'cache')
py = [sys.executable, '-IB']
fix = py + [str(Path(here)/'metafix.py')]
def call(*args):
    subprocess.run(args, check=True)
def sync():
    call('zpool','sync',pool)
def snap(name):
    call('zfs','snapshot',ds+'@'+name)
    sync()
def audit(name, label):
    call(*py, Path(here)/'metaaudit.py',pool,ds,'--snapshot',name,'--out',e/label,'--cachefile',cache)
    assert (e/label/'summary.txt').read_text().endswith('COMPLETE\n')
    for line in (e/label/'summary.txt').read_text().splitlines():
        if line.startswith('# spill_inference'):
            print(line,flush=True)
    with (e/label/'objects.tsv').open() as f:
        rows = {row['path']:row for row in csv.DictReader(f,delimiter='\t',quoting=csv.QUOTE_NONE)}
    print(label,collections.Counter((x['class'],x['spill_vdev']) for x in rows.values()),flush=True)
    for key in ('micro','fat','micro/multi','sparse','newspill','spills/0'):
        item=rows[key]
        print(key, {k:item[k] for k in ('object','links','dnsize','zap_kind','class','l0_vdev_counts','indirect_vdev_counts','spill_vdev')})
    # Retain the complete fat ZAP pointer map directly from zdb, not just
    # the tool's inventory totals. Never dump real dataset path data.
    import re
    def zdb(key):
        return ma.capture('zdb','-Pdddddbbbbbb','-U',cache,ds+'@'+name,rows[key]['object'])
    pointers={}
    for line in zdb('fat').splitlines():
        match=re.fullmatch(r'\s*([0-9a-fA-F]+)\s+L(\d+)\s+DVA\[0\]=<(\d+):([0-9a-fA-F]+):([0-9a-fA-F]+)> .*',line)
        if match:
            off,level,vdev,physical,alloc=match.groups()
            assert (level,off) not in pointers
            pointers[level,off]=vdev
            print('zdb',name,'L'+level,off,'DVA[0]=<'+':'.join([vdev,physical,alloc])+'>')
    assert len(pointers)>3 and set(pointers.values())==({'0'} if label=='old' else {'1'})
    assert sum(k[0]=='0' for k in pointers)==int(rows['fat']['zap_'+('raidz' if label=='old' else 'special')+'_blocks'])
    maps.append(pointers)
    for key in ('fat','newspill'):
        gen,=re.findall(r'^\tgen\t([0-9]+)$',zdb(key),re.M)
        print('zdb',key,'gen',gen,'special create_txg',cutoff)
        assert (int(gen)>cutoff)==(key=='newspill')
    return rows
def attr(f, key, value):
    with f.open('rb') as h:
        mf.set_attr(h.fileno(),key if mf.BSD else b'user.'+key,value)
def controls():
    for f in (r/'spills').iterdir():
        os.utime(f,ns=mf.times(f.stat()))
def allocated():
    rows=ma.capture('zpool','iostat','-vHp',pool).splitlines()
    mirrors=[line.split() for line in rows if 'mirror' in line]
    assert len(mirrors)==1, rows
    return int(mirrors[0][1])
def inventory():
    items={}; byino=collections.defaultdict(list)
    for f in [r]+list(r.rglob('*')):
        assert not f.name.startswith('.metafix-')
        if f.name=='.zfs': continue
        rel=str(f.relative_to(r)); st=f.lstat(); fd=os.open(f,os.O_RDONLY|os.O_NOFOLLOW)
        try:
            data=mf.metadata(fd)
            if f.is_dir():
                items[rel]=(data,st.st_ino)
            else:
                byino[st.st_ino].append(rel)
                items[rel]=(data,mf.full_hash(fd,st.st_size),st.st_nlink)
        finally: os.close(fd)
    return items, sorted(sorted(v) for v in byino.values())
def verify(before):
    after=inventory()
    assert before[1]==after[1], 'link graph changed'
    assert before[0].keys()==after[0].keys()
    for k,v in before[0].items():
        if after[0][k]!=v:
            raise AssertionError((k, [idx for idx,(a,b) in enumerate(zip(v[0],after[0][k][0])) if a!=b],v[1:]==after[0][k][1:]))
    print('PASS metadata + content + hardlinks + directory times',len(after[0]),'paths; BSD birth and flags:',mf.BSD,flush=True)
for d in ('micro','fat','spills'):
    (r/d).mkdir()
for i in range(3000):
    (r/'fat'/('%04d'%i+'X'*60)).touch()
for i in range(256):
    f=r/'spills'/str(i); f.write_bytes(b'spill'); attr(f,b'DOSATTRIB',os.urandom(344))
for i in range(24): (r/'micro'/os.urandom(12).hex()).touch()
large=r/'micro'/'multi'
large.write_bytes(os.urandom(1048576))
os.link(large,r/'other')
with (r/'sparse').open('wb') as f:
    f.write(os.urandom(131072));f.seek(4<<20);f.write(os.urandom(131072))
for f in (large,r/'spills'/'0'):
    attr(f,b'DOSATTRIB',os.urandom(344))
    attr(f,b'DosStream.test:$DATA',b'abc\x00def')
    attr(f,b'com.apple.test',b'\x00xyz')
    if mf.BSD:
        call('setfacl','-m','user:nobody:rxaRc::allow',f)
        call('chflags','uhidden,uarchive',f)
if mf.BSD:
    call('setfacl','-m','group:operator:rxaRc::allow,group:daemon:rwp::allow',large)
    call('getfacl',large)
    # Compare the real libc path with the independent numeric system tool,
    # including the named principals old acl_to_text could mix up.
    import concurrent.futures
    numeric = subprocess.check_output(['getfacl','-qn',large]).split()
    assert any(s.startswith(b'group:5:') for s in numeric)
    assert any(s.startswith(b'user:65534:') for s in numeric)
    with large.open('rb') as h:
        def check_acl(_):
            for i in range(500):
                assert mf.acl(h.fileno()).split() == numeric
        with concurrent.futures.ThreadPoolExecutor(4) as workers:
            list(workers.map(check_acl, range(4)))
    print('PASS numeric ACL text vs getfacl -qn, 4 workers', flush=True)
    aclonly=r/'spills'/'acl-only'
    aclonly.write_bytes(b'acl-only')
    call('setfacl','-m',','.join('user:%d:rxaRc::allow'%i for i in range(20001,20025)),aclonly)
    with aclonly.open('rb') as h:assert not mf.attrs(h.fileno())
    call('chflags','uhidden,uarchive,usystem',large)
    call('chflags','uhidden,uarchive,ureadonly',r/'spills'/'0')
    # Named ACE inherited by the rewrite stage, not by the existing source.
    call('setfacl','-m','group:wheel:rxaRc:fd:allow',r/'micro')
    print('flags',large.stat().st_flags)
    for d,perm,read in [('micro','r',True),('empty','',False)]:
        par=r/d
        if not par.exists():par.mkdir()
        call('setfacl','-m','everyone@:'+perm+':fd:allow',par)
        call('getfacl',par)
        with ma.directory(par) as parent:
            with mf.opened(parent,b'comparison',os.O_CREAT|os.O_EXCL|os.O_RDWR) as tmp:
                raw=os.fstat(tmp).st_mode & 7
                print('inherited mode',d,oct(raw),mf.acl(tmp),flush=True)
                assert bool(raw & 4)==read
            (par/'comparison').unlink()
            with mf.stage(parent) as (fd,_):
                assert os.fstat(fd).st_mode & 0o777 == 0o600
                print('PASS inherited stage private',d,mf.acl(fd),flush=True)
        if d=='empty':
            for _ in range(24):(par/os.urandom(12).hex()).touch()
        (par/'rewrite').write_bytes(b'R'*(1<<20))
    for k in ('photo','spill-photo'):
        file=r/'album'/k
        with file.open('rb') as h:
            assert mf.birth(h.fileno(),file.stat())>file.stat().st_mtime_ns
    attr(r/'album'/'spill-photo',b'DOSATTRIB',os.urandom(344))
    ro=r/'readonly';ro.write_bytes(b'R'*(1<<20));os.link(ro,r/'readonly-link')
    call('chflags','uarchive,ureadonly',ro)
    print('readonly flags',hex(ro.stat().st_flags))
    assert ro.stat().st_flags & mf.UF_READONLY
    system=r/'system';system.write_bytes(b'S'*(1<<20))
    with large.open('rb') as h:
        print('NFSv4 ACL, system names:',mf.extnames(h.fileno(),mf.SYSTEM),flush=True)
        assert not mf.extnames(h.fileno(),mf.SYSTEM)
    call('setextattr','system','labnote','retained',system)
    with system.open('rb') as h:
        print('system names:',mf.extnames(h.fileno(),mf.SYSTEM),flush=True)
        assert mf.extnames(h.fileno(),mf.SYSTEM)=={b'labnote'}
    clear=r/'clear'; clear.mkdir()
    for i in range(24): (clear/os.urandom(12).hex()).touch()
    for name in ('single','linked'): (clear/name).write_bytes(b'A'*(1<<20))
    os.link(clear/'linked',clear/'alias')
    for f in (clear/'single',clear/'linked',clear):
        call('chflags','nouarchive',f)
        assert not f.stat().st_flags & mf.UF_ARCHIVE
    def unchanged_clear():
        return [(s.st_ino,s.st_flags,s.st_mtime_ns,s.st_ctime_ns) for s in
                (f.stat() for f in (clear/'single',clear/'linked',clear/'alias',clear))]
    baseline=unchanged_clear()
    pinned={k:(r/k).stat().st_ino for k in ('readonly','readonly-link','system')}
snap('old')
call('zpool','add',pool,'special','mirror',base/'5',base/'6',base/'7')
sync()
# Force a post-special legacy spill before raising dnodesize.
(r/'newspill').write_bytes(b'new'); attr(r/'newspill',b'DOSATTRIB',os.urandom(344))
call('zfs','set','dnodesize=auto',ds)
snap('control0'); a0=allocated()
controls();snap('control1');a1=allocated()
controls();snap('auto-test');a2=allocated()
maps=[]
cutoff=ma.vdevs(ma.capture('zdb','-C','-U',cache,pool),ma.capture('zpool','status','-g',pool)).newest_special
old=audit('auto-test','old')
assert old['newspill']['spill_vdev']==('unknown' if mf.BSD else 'special')
assert old['micro']['zap_kind']=='micro' and int(old['micro']['zap_raidz_blocks'])==1
assert old['fat']['zap_kind']=='fat' and int(old['fat']['zap_raidz_blocks'])>2
assert all(old[k]['class']=='REWRITE' for k in ('micro/multi','sparse','other'))
assert old['spills/0']['class']=='SPILL_TOUCH'
if mf.BSD:
    print('CORE fixture',[(k,old[k]['class']) for k in ('spills/acl-only','album/spill-photo','album/photo','readonly','system','empty/rewrite','micro/rewrite')],flush=True)
    assert all(old[k]['class']=='SPILL_TOUCH' for k in ('spills/acl-only','album/spill-photo'))
    assert all(old[k]['class']=='REWRITE' for k in ('album/photo','readonly','system','empty/rewrite','micro/rewrite'))
    assert old['empty']['zap_kind']=='micro' and int(old['empty']['zap_raidz_blocks'])==1
    assert 'receive_veto=True' in (e/'old'/'summary.txt').read_text()
before=inventory()
def create_plan(label,*options):
    dest=e/label
    call(*fix,'plan',e/'old','--out',dest,*options)
    key=hashlib.sha256((dest/'manifest.json').read_bytes()).hexdigest()
    return fix+['apply',str(dest),'--expect-sha256',key,'--cachefile',cache,'--jobs','4']+([] if mf.BSD else ['--allow-linux-new-birthtime'])
act=['--apply','--quiesced']
cmd=create_plan('plan','--class','DIR_TOUCH','--class','REWRITE')
spill=create_plan('sp','--class','SPILL_TOUCH')
def report(command):
    raw=subprocess.check_output(command)
    print(raw.decode(),flush=True)
    return json.loads(raw.splitlines()[-1])['counts']
initial=report(cmd);report(spill);verify(before)
assert not (e/'plan'/'journal.jsonl').exists()
if mf.BSD:
    assert all(initial['REWRITE:WOULD_SKIP:'+reason]==1 for reason in ('BIRTHTIME','READONLY_LINKS','SYSTEM_EXTATTR'))
    assert initial['REWRITE:WOULD_SKIP:ARCHIVE_CLEAR']==2
    assert all(old['clear/'+n]['class']=='REWRITE' for n in ('single','linked','alias'))
    live=create_plan('clear-live','--micro-only','--top','clear')+['--allow-live-micro']
    assert report(live)=={'DIR_TOUCH:WOULD_SKIP:DIR_ARCHIVE_CLEAR':1}
    assert report(live+['--apply'])=={'DIR_TOUCH:SKIP:DIR_ARCHIVE_CLEAR':1}
    assert baseline==unchanged_clear()
    print('PASS archive-clear live micro dry/apply unchanged',baseline,flush=True)
    cmd.append('--allow-birthtime-to-mtime')
    assert report(cmd)['birthtime_to_mtime']==1
    print('PASS CORE precheck default skip + explicit birthtime opt-in',flush=True)
micro=create_plan('online','--micro-only','--top','micro')
assert subprocess.run(cmd+['--apply','--allow-live-micro']).returncode==1
assert not (e/'plan'/'journal.jsonl').exists()
assert report(micro+['--apply','--allow-live-micro'])['DIR_TOUCH:DONE']==1
print('PASS micro-only admission; mixed plan refused',flush=True)
# SIGINT random sampling is on real worker batches, not startup or mocks.
import random
j=e/'sp'/'journal.jsonl'
for attempt in range(2):
    threshold=(j.stat().st_size if j.exists() else 0)+random.randint(1,2000)
    with subprocess.Popen(spill+act) as proc:
        deadline=time.monotonic()+60
        while not j.exists() or j.stat().st_size<threshold:
            if proc.poll() is not None or time.monotonic()>deadline:
                raise AssertionError('missed live apply')
            time.sleep(.001)
        proc.send_signal(signal.SIGINT)
        assert proc.wait(timeout=60)==130
    assert all(json.loads(f.read_bytes())['status']=='INTERRUPTED' for f in (e/'sp').glob('receipt-*'))
    assert not list(r.rglob('.metafix-*'))
    print('PASS SIGINT during apply threshold',threshold,'no temps',flush=True)
call(*spill,*act);snap('reset');a3=allocated()
print('special alloc',a0,a1,a2,a3,'deltas',a1-a0,a2-a1,a3-a2,flush=True)
assert a3-a2>a2-a1
applied=report(cmd+act+['--fat-zap','random']);call(*cmd,*act,'--fat-zap','random')
if mf.BSD:
    assert applied['birthtime_to_mtime']==1
    assert applied['REWRITE:DONE']==5
    assert applied['REWRITE:SKIP:ARCHIVE_CLEAR']==2
    current=unchanged_clear()
    assert current[:-1]==baseline[:-1] and current[-1][:3]==baseline[-1][:3]
    assert current[-1][3]!=baseline[-1][3]
    print('PASS archive-clear single + hardlink pre-skips, stopped micro restored',current,flush=True)
    assert applied['REWRITE:SKIP:READONLY_LINKS']==applied['REWRITE:SKIP:SYSTEM_EXTATTR']==1
    assert pinned=={k:(r/k).stat().st_ino for k in pinned}
    with system.open('rb') as h:
        assert mf.extread(mf.lib.extattr_get_fd,h.fileno(),mf.SYSTEM,b'labnote')==b'retained'
    data,*rest=before[0]['album/photo']
    before[0]['album/photo']=(data[:5]+(data[4][1],)+data[6:],*rest)
    assert any(
        [idx,'DONE'] in json.loads(line)['events'] for idx,raw in enumerate((e/'sp'/'ops.jsonl').read_text().splitlines(),1)
        if json.loads(raw)['paths']==['album/spill-photo'] for line in j.read_text().splitlines())
    print('PASS later birth spill unchanged, rewrite lowered, readonly links + system extattr intact')
verify(before)
assert (r/'sparse').stat().st_blocks*512 < (2<<20)
snap('auto-after');new=audit('auto-after','new')
assert maps[0].keys()<=maps[1].keys()
for name in ('fat','micro','micro/multi','other','sparse'):
    assert new[name]['class']=='OK',new[name]
    assert int(new[name]['zap_raidz_blocks'])==int(new[name]['indirect_raidz_blocks'])==0
for name in ('fat','micro'):
    assert int(new[name]['zap_special_blocks'])>=int(old[name]['zap_raidz_blocks'])
for i in range(256):
    item=new['spills/'+str(i)]
    assert item['spill_vdev']==('unknown' if mf.BSD else 'special'),item
    assert item['class']==('SPILL_TOUCH' if mf.BSD else 'OK')
print('PASS verified ZAP and indirect relocation; CORE old spills remain unknown by design')
# Replaying an old plan without its journal must never overwrite changed names.
retry=create_plan('changed','--class','REWRITE')
response=subprocess.run(retry+act,stdout=subprocess.PIPE,check=True)
receipt=json.loads(response.stdout.splitlines()[-1])
expected={'REWRITE:SKIP:CHANGED':2}
if mf.BSD:
    expected.update({'REWRITE:SKIP:ARCHIVE_CLEAR':2,'REWRITE:SKIP:CHANGED':5,'REWRITE:SKIP:READONLY_LINKS':1,'REWRITE:SKIP:SYSTEM_EXTATTR':1})
    assert all(new[k]['class']=='OK' for k in ('album/photo','empty/rewrite','micro/rewrite','empty'))
assert receipt['counts']==expected,receipt
print('PASS fresh journal rejects replaced live inodes',flush=True)
verify(before)
# Failure injection on fresh files in the same disposable pool.
import errno
from unittest.mock import patch
probe=r/'probe'
probe.mkdir()
src=probe/'source'
chunk=os.urandom(1<<20)
with src.open('wb') as out:
    for i in range(24):out.write(chunk)
sync()
with ma.directory(probe) as parent,src.open('rb') as h:
    fd=h.fileno()
    def replace():
        mf.replace_file(fd,[(parent,b'source')],os.fstat(fd),mf.metadata(fd))
    original=mf.full_hash(fd,src.stat().st_size)
    initial=src.stat().st_ino
    def intact():
        assert src.stat().st_ino==initial and src.stat().st_size==24<<20
        assert mf.full_hash(fd,src.stat().st_size)==original
        assert list(probe.iterdir())==[src]
    real=os.pwrite
    def writer(dst,data,off):
        n=real(dst,data,off)
        if off==0:
            with src.open('ab') as out:out.write(b'concurrent')
        return n
    with patch.object(os,'pwrite',writer):
        try:replace()
        except mf.Skip as exc:assert str(exc)=='CHANGED'
        else:raise AssertionError('changed input accepted')
    assert os.pread(fd,20,24<<20)==b'concurrent'
    os.truncate(src,24<<20);intact()
    print('PASS real concurrent append after first pwrite, preserved writer bytes, no temps',flush=True)
    pid=os.fork()
    if pid==0:
        try:
            os.setgroups([]);os.setgid(65534);os.setuid(65534)
            with mf.stage(parent): pass
        except OSError as exc:os._exit(0 if exc.errno==errno.EACCES else 2)
        except BaseException:os._exit(3)
        os._exit(4)
    assert os.waitpid(pid,0)[1]==0
    intact();print('PASS kernel EACCES on exclusive stage, no temps',flush=True)
    # Fill this tiny, disposable pool only, then release room for a stage
    # but insufficient room for the full source. No snapshot of the filler.
    reserve=r/'reserve'
    reserve.write_bytes(chunk*10)
    sync()
    filler=r/'filler'
    try:
        with filler.open('wb',buffering=0) as fill:
            try:
                for i in range(1100):
                    n=fill.write(chunk)
                    if n<len(chunk):break
                else:raise AssertionError('no pressure')
            except OSError as exc:
                if exc.errno!=errno.ENOSPC:raise
        reserve.unlink()
        sync();sync();sync()
        print('tiny pool available',mf.prop(ds,'available'),flush=True)
        saved=os.fstat(parent)
        failures=[]
        partial=[]
        def track_write(dst,data,off):
            n=real(dst,data,off)
            if n!=len(data): partial.append((n,len(data)))
            return n
        original_copy=mf.copy_data
        def track_copy(*args):
            try:return original_copy(*args)
            except OSError as exc:
                failures.append(exc.errno)
                raise
        try:
            with patch.object(mf,'copy_data',track_copy), patch.object(os,'pwrite',track_write):replace()
        except mf.Skip as exc:
            assert str(exc)=='PREPARE_ENOSPC' and exc.__cause__.errno==errno.ENOSPC,exc
            assert mf.times(os.fstat(parent))==mf.times(saved)
            print('PASS kernel ENOSPC, preparation skipped and parent restored',exc,flush=True)
        except mf.Reconcile as exc:
            # The intentionally full pool can also reject the parent utime.
            # That must NOT become a skip: reconcile after freeing space.
            assert isinstance(exc.__cause__,OSError) and exc.__cause__.errno==errno.ENOSPC
            assert 'restoration' in str(exc)
            if partial:
                # FreeBSD may return a positive byte count instead of errno
                # when allocation fails after part of the pwrite completed.
                # Require both the measured short syscall and actual ENOSPC
                # from parent restoration. No generic ValueError allowance.
                assert not failures and len(partial)==1 and 0<partial[0][0]<partial[0][1]
                prior=exc.__cause__.__context__
                assert isinstance(prior,mf.Skip) and str(prior)=='PREPARE',prior
                assert isinstance(prior.__cause__,ValueError) and str(prior.__cause__)=='short sparse write'
                print('PASS kernel short copy write',partial,'AND parent ENOSPC, reconciliation required',flush=True)
            else:
                assert failures==[errno.ENOSPC],failures
                print('PASS kernel ENOSPC on copy AND parent restore, reconciliation required',exc,flush=True)
        else:raise AssertionError('expected ENOSPC')
    finally:
        filler.unlink()
        sync()
    mf.restore(parent,saved)
    assert mf.times(os.fstat(parent))==mf.times(saved)
    intact();print('PASS no data loss or temp left on ENOSPC; parent times verified')
PY
