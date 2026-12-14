#!/usr/bin/bash
# Compare directory entry and enumeration without changing installed MSYS2 files.
set -u
export MSYSTEM=MSYS PATH=/usr/bin:/usr/bin/core_perl:/opt/bin:/bin
export HOME="$PWD/home" TMPDIR="$PWD/tmp" TMP="$PWD/tmp" TEMP="$PWD/tmp"
export CC=gcc CXX=g++ FC=gfortran
echo MSYS2-SHELL-STARTED
my_dir=/usr/share/libtool/build-aux
failures=0

record() {
    local label=$1 rc
    shift
    printf 'BEGIN %s\n' "$label" >&2
    printf 'BEGIN %s\n' "$label"
    "$@"
    rc=$?
    printf 'RESULT %s %s\n' "$label" "$rc"
    if ((rc)); then ((failures+=1)); fi
}

enter() (
    cd "$1" || exit $?
    pwd
    pwd -W || printf 'pwd -W unavailable, exit=%d\n' "$?"
    cygpath -aw .
)

list_like_libtoolize() (
    { cd $my_dir && ls; }
)

capture_like_libtoolize() {
    test -n "$( { cd $my_dir && ls; } 2>/dev/null )"
}

if [[ $1 == paths ]]; then
    record pwd pwd
    record windows-pwd cygpath -aw .
    record working-directory enter "$PWD"
    record relative-root enter ../..
    record relative-aux enter ../../usr/share/libtool/build-aux
    record windows-root enter "$2"
    record windows-aux enter "$2$my_dir"
    for dir in / /usr /usr/share /usr/share/libtool "$my_dir" "$3" "$PWD/writable"; do
        record "stat:$dir" stat -c '%n %F %a' -- "$dir"
        record "ls:$dir" ls -la -- "$dir"
        record "cd:$dir" enter "$dir"
    done
    record independent-ls ls "$my_dir"
    record libtoolize-check capture_like_libtoolize
    record libtoolize-visible-stderr list_like_libtoolize
    record sh-visible-stderr /usr/bin/sh -c 'my_dir=$1; { cd $my_dir && ls; }' sh "$my_dir"
    printf 'PATHS-COMPLETE failures=%d\n' "$failures"
    exit "$failures"
fi

set -e
# GNU libtoolize, func_nonemptydir_p. Keep the installed function intact and
# instrument only a temporary copy. No xtrace, expanded commands or environment.
tool=$(command -v libtoolize)
"$tool" --version | head -1
grep -n -B 18 -A 2 'cannot list files' "$tool"
awk '
    /^func_nonemptydir_p *\(\)/ { inside=1; found++ }
    inside && /test -d/ {
        print "    echo TRACE:func_nonemptydir_p:test-directory:line-" NR " >&2"
    }
    inside && /cd \$my_dir && ls/ {
        print "    echo TRACE:func_nonemptydir_p:cd-and-ls:line-" NR " >&2"
        traced++
    }
    inside && /^}/ {
        print "    echo TRACE:func_nonemptydir_p:passed >&2"
        inside=0
    }
    { print }
    END { if (found != 1 || traced != 1) exit 82 }
' "$tool" > ./libtoolize
chmod +x ./libtoolize
export LIBTOOLIZE="$PWD/libtoolize"
# Run one upstream Makefile target with the original build.sh and example.
make -C autotools ac_latest_am_latest
echo AUTOTOOLS-COMPLETE
