#!/usr/bin/env bash
# Adapted from the aslr-tests job in msys2/msys2-runtime commit
# 903a8450767c9a4b6b66c7bca5443a608f16940a (MSYS2 PR #403, Git for Windows PR #148).
# Use a private copy of the installed runtime and leave the test installation intact.
set -euo pipefail
bin=aslr/usr/bin
mkdir -p "$bin" aslr/etc aslr/tmp
exes=(/usr/bin/{bash,uname,id,timeout,true,cat}.exe)
mapfile -t dependencies < <(ldd "${exes[@]}" | sed -n 's|.* => \(/usr/bin/msys-[^ ]*\.dll\) .*|\1|p' | sort -u)
cp "${exes[@]}" "${dependencies[@]}" "$bin/"
cp /etc/nsswitch.conf /etc/fstab aslr/etc/
peflags --dynamicbase=true --high-entropy-va=true "$bin/"*.{exe,dll}
cp /usr/bin/bash.exe "$bin/plain-bash.exe"
peflags --high-entropy-va=false "$bin/plain-bash.exe"
cat >aslr/probe.sh <<'EOF'
set -e
uname=$(/usr/bin/uname)
id=$(/usr/bin/id)
/usr/bin/bash --noprofile --norc -c 'echo child started'
/usr/bin/timeout 5 /usr/bin/true
echo pipe-ok | /usr/bin/cat
echo probe-done
EOF
cat >aslr/soak.sh <<'EOF'
expect=$'child started\npipe-ok\nprobe-done'
bad=0
for ((i = 1; i <= $1; i++)); do
    out=$(/usr/bin/bash --noprofile --norc /probe.sh 2>&1)
    test $? = 0 && test "$out" = "$expect" ||
        printf 'run %d failed (%d so far):\n%s\n' "$i" "$((++bad))" "$out"
done
echo "$bad/$1 runs failed"
test "$bad" = 0
EOF
