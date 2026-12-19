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
    printf 'cleaned %s\n' "$p"
}
trap cleanup EXIT
trap 'exit 1' HUP TERM INT
for i in 1 2 3 4 5 6 7; do truncate -s 256M "$b/$i"; done
zpool create -o cachefile="$b/cache" -m "$b/fs" -O xattr=sa -O dnodesize=legacy \
    "$p" raidz2 "$b/1" "$b/2" "$b/3" "$b/4"
owned=1
zfs create "$p/evidence"
zfs create "$p/plain"
dd if=/dev/urandom of="$b/key" bs=32 count=1 2>/dev/null
zfs create -o encryption=on -o keyformat=raw -o keylocation="file://$b/key" "$p/encrypted"
set_attr() {
    if [ "$(uname -s)" = FreeBSD ]; then
        setextattr user DOSATTRIB "$(python3 -IB -c 'print("A" * 344)')" "$@"
    else
        # Linux stdlib equivalent of setfattr/getfattr, no attr package required.
        python3 -IB - "$@" <<'PY'
import os, sys
for path in sys.argv[1:]:
    value = os.urandom(344)
    os.setxattr(path, 'user.DOSATTRIB', value)
    assert os.getxattr(path, 'user.DOSATTRIB') == value
PY
    fi
}
for ds in plain encrypted; do
    m=$b/fs/$ds
    python3 -IB - "$m" <<'PY'
import os, sys
from pathlib import Path
root = Path(sys.argv[1])
(root/'old').mkdir()
(root/'skip').mkdir()
(root/'fat').mkdir()
for n in range(256):
    (root/'fat'/(str(n)+'X'*75)).touch()
for n in range(512):
    (root/'old'/str(n)).write_bytes(b'old')
for name in ('large', 'both'):
    (root/name).write_bytes(os.urandom(262144))
(root/'spill').write_bytes(b'spill')
(root/'skip'/'excluded').write_bytes(b'old')
os.link(root/'old'/'9', root/'hardlink')
os.symlink('../old', root/'skip'/'link')
(root/'tab\tback\\slash').touch()
PY
    set_attr "$m/spill" "$m/both" "$m/fat"
    zfs snapshot "$p/$ds@auto-first"
done
zpool sync "$p"
zpool add "$p" special mirror "$b/5" "$b/6" "$b/7"
for ds in plain encrypted; do
    m=$b/fs/$ds
    zfs set dnodesize=auto "$p/$ds"
    touch -m -r "$m/old/1" "$m/old/1"
    printf 'new' > "$m/new"
    set_attr "$m/new"
    zfs snapshot "$p/$ds@auto-last"
    touch "$m/not_in_snapshot"
    if [ "$(uname -s)" = Linux ]; then
        python3 -IB - "$m/spill" <<'PY'
import os, sys
p = sys.argv[1]
v = os.getxattr(p, 'user.DOSATTRIB')
os.setxattr(p, 'user.DOSATTRIB', v)
assert os.getxattr(p, 'user.DOSATTRIB') == v
PY
    fi
    zfs snapshot "$p/$ds@manual"
done
run() { python3 -IB "$tool" "$p" "$p/plain" "$p/encrypted" --cachefile "$b/cache" --exclude-name skip "$@"; }
run --out "$b/fs/report"
run --snapshot auto-last --out "$b/fs/evidence/explicit" --workdir "$b/fs/evidence"
for f in objects.tsv touchset.tsv summary.txt; do cmp "$b/fs/report/$f" "$b/fs/evidence/explicit/$f"; done
if [ "$(uname -s)" = Linux ]; then
    if run --out "$b/nonzfs"; then exit 1; fi
    [ ! -e "$b/nonzfs" ]
    run --snapshot manual --out "$b/fs/after"
fi
if run --out "$b/fs/report"; then exit 1; fi
if run --out "$b/fs/plain/old/forbidden"; then exit 1; fi
if run --out "$b/fs/work-refusal" --workdir "$b/fs/encrypted/old"; then exit 1; fi
[ ! -e "$b/fs/plain/old/forbidden" ] && [ ! -e "$b/fs/work-refusal" ] || exit 1
printf 'PASS same-pool sibling outputs match; refused both audited destinations\n'
# Interrupt in the real scan, not during startup. Observe a private index.
python3 -IB - "$tool" "$p" "$b" <<'PY'
import signal, subprocess, sys, time
from pathlib import Path
tool, pool, base = sys.argv[1:]
out = Path(base)/'fs'/'interrupt'
with subprocess.Popen([sys.executable, '-IB', tool, pool, pool+'/plain', '--out', str(out),
                       '--cachefile', base+'/cache']) as proc:
    until = time.monotonic()+45
    while not list(out.glob('.metaaudit-*/scan.sqlite')):
        if time.monotonic() > until or proc.poll() is not None:
            raise RuntimeError('missed live index')
        time.sleep(0.01)
    time.sleep(0.15)
    proc.send_signal(signal.SIGINT)
    assert proc.wait(timeout=30) == 130
assert 'COMPLETE' not in (out/'summary.txt').read_text()
assert not list(out.glob('.metaaudit-*'))
print('PASS SIGINT: 130, no COMPLETE, no index')
PY
python3 -IB - "$b/fs/report" "$p" <<'PY'
import csv, sys
from pathlib import Path
root = Path(sys.argv[1])
def read(name):
    with (root/name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))
report = (root/'summary.txt').read_text()
print(report, end='')
assert report.endswith('COMPLETE\n')
objects, touches = read('objects.tsv'), read('touchset.tsv')
summary = list(csv.DictReader((line for line in report.splitlines() if not line.startswith('#')),
                              delimiter='\t', quoting=csv.QUOTE_NONE))
for ds in ('plain', 'encrypted'):
    target = sys.argv[2]+'/'+ds+'@auto-last'
    data = {o['path']:o for o in objects if o['snapshot'] == target}
    selected = [o for o in touches if o['snapshot'] == target]
    assert data['old/1']['class'] == data['new']['class'] == 'OK'
    assert data['new']['dnsize'] == '1024'
    assert int(data['.']['object']) == (root.parent/ds).stat().st_ino
    assert 'not_in_snapshot' not in data and r'tab\tback\\slash' in data
    assert data['old/9']['object'] == data['hardlink']['object']
    assert data['skip/link']['type'] == 'other'
    for name in ('large', 'both'):
        assert data[name]['class'] == 'REWRITE' and data[name]['rewrite_reason'] == 'indirect', data[name]
    spill, fat = data['spill'], data['fat']
    assert spill['class'] == 'SPILL_TOUCH' and data['both']['spill_touch']=='1', spill
    if sys.platform.startswith('linux'):
        assert spill['spill_vdev'] == 'raidz' and spill['spill_vdev_id'] == '0', spill
        after, = [o for o in read('../after/objects.tsv') if o['path']=='spill'
                  and o['snapshot']==sys.argv[2]+'/'+ds+'@manual']
        assert (after['spill'],after['spill_vdev'],after['spill_vdev_id'],after['class']) == ('1','special','1','OK'), after
    else:
        assert spill['spill_vdev'] == ('raidz-inferred' if spill['dnode_block_vdev_class']=='raidz' else 'unknown')
    assert fat['class']=='DIRSPILL' and fat['zap_kind']=='fat' and int(fat['zap_raidz_blocks'])>1, fat
    assert any(o['path']=='fat' and 'ZAP' in o['reason'] and o['touches_needed']==fat['zap_raidz_blocks'] for o in selected)
    assert any(o['path']=='spill' and 'SPILL_TOUCH' in o['reason'] for o in selected)
    assert data['old']['class'] == 'TOUCH' and int(data['old']['zap_raidz_blocks']) > 0
    assert any(o['class'] == 'TOUCH' and o['path'].startswith('old/') for o in data.values())
    eligible = {o['path']:o for o in data.values() if o['class'] in ('TOUCH','SPILL_TOUCH','DIRSPILL') and o['excluded']=='0'
                and (o['type']=='directory' or (o['type']=='file' and o['links']=='1'))}
    need = {int(o['object'])//32 for o in eligible.values() if o['dnode_block_vdev_class']=='raidz'}
    dirs = {n for n,o in eligible.items() if o['type']=='directory' and
            (int(o['zap_raidz_blocks']) or int(o['indirect_raidz_blocks']))}
    seen = set()
    for item in selected:
        assert item['path'] in eligible
        if 'DNODE' in item['reason']:
            block = int(item['object'])//32
            assert block not in seen and block*16384 == int(item['dnode_offset'])
            seen.add(block)
    assert len(need) >= 2 and need == seen
    assert dirs == {o['path'] for o in selected if 'ZAP' in o['reason']}
    mandatory = dirs | {n for n,o in eligible.items() if o['class']=='SPILL_TOUCH'}
    assert len(selected) == len(mandatory) + len(need - {int(data[n]['object'])//32 for n in mandatory})
    totals, = [r for r in summary if r['scope']=='dataset' and r['snapshot']==target]
    assert int(totals['objects']) == len(data)-1
    assert int(totals['selected_paths']) == len(selected)
    assert int(totals['touches_needed']) == sum(max(1,int(o['zap_raidz_blocks'])) for o in selected)
    assert int(totals['rewrite_bytes']) == 524288 and int(totals['rewrite_count']) == 2
    assert [int(totals['rewrite_'+k+'_bytes']) for k in ('indirect_only','both')] == [262144,262144]
    assert int(totals['spill_touch_count']) == int(totals['dirspill_count']) == 1
    assert int(totals['spill_touch_bytes']) == 5 and int(totals['spill_touch_overlap_count']) == 1
    print('PASS', target, 'minimum touchset', len(selected), 'sample:', selected[0])
PY
