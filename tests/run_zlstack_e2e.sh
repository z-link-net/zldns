#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

if [[ ${1:-} != --inside ]]; then
    [[ $# == 4 ]] || { echo "Usage: $0 ZLDNS ZLSTACKD XDP_OBJECT NEW_EVIDENCE_DIRECTORY" >&2; exit 2; }
    for path in "$@"; do [[ $path == /* ]] || exit 2; done
    mkdir "$4"
    result=0
    unshare --fork --kill-child -n -m -- "$0" --inside "$@" >"$4/runner.log" 2>&1 || result=$?
    if (( result == 0 )); then
        printf '{"status":"PASS","exit_code":0}\n' >"$4/verdict.json"
    else
        printf '{"status":"INVALID","exit_code":%d}\n' "$result" >"$4/verdict.json"
        tail -20 "$4/runner.log" >&2
    fi
    exit "$result"
fi
shift
app=$1 daemon=$2 xdp_object=$3 evidence=$4
# Refuse to change mounts or links when invoked directly in the host namespaces.
[[ /proc/self/ns/net -ef /proc/1/ns/net || /proc/self/ns/mnt -ef /proc/1/ns/mnt ]] && exit 2
exec 9>"$evidence/commands.log"
export BASH_XTRACEFD=9
set -x
run_dir=$(mktemp -d /tmp/zldns-e2e.XXXXXX)
daemon_pid= peer_pid= posix_peer_pid= posix_ipv6_peer_pid= capture_pid= client_pid=
cleanup() {
    if [[ -n $client_pid ]]; then kill -TERM "$client_pid" 2>/dev/null || true; wait "$client_pid" || true; fi
    if [[ -n $capture_pid ]]; then kill -INT "$capture_pid" 2>/dev/null || true; wait "$capture_pid" || true; fi
    if [[ -n $peer_pid ]]; then kill -TERM "$peer_pid" 2>/dev/null || true; wait "$peer_pid" || true; fi
    if [[ -n $posix_peer_pid ]]; then kill -TERM "$posix_peer_pid" 2>/dev/null || true; wait "$posix_peer_pid" || true; fi
    if [[ -n $posix_ipv6_peer_pid ]]; then kill -TERM "$posix_ipv6_peer_pid" 2>/dev/null || true; wait "$posix_ipv6_peer_pid" || true; fi
    if [[ -n $daemon_pid ]]; then kill -TERM "$daemon_pid" 2>/dev/null || true; wait "$daemon_pid" || true; fi
    rm -rf -- "$run_dir"
}
trap cleanup EXIT

mount --make-rprivate /
mount -t tmpfs -o size=1g tmpfs /dev/shm
if [[ -d /dev/hugepages ]]; then
    mount -t tmpfs -o size=512m tmpfs /dev/hugepages
fi
mount -t bpf bpf /sys/fs/bpf
ip link set lo up
ip link add zveth0 type veth peer name zveth1
ip link set zveth0 address 02:00:00:00:70:01
ip link set zveth1 address 02:00:00:00:70:02
ip addr add 10.70.0.2/24 dev zveth1
ip link set zveth0 up
ip link set zveth1 up
ip neigh replace 10.70.0.1 lladdr 02:00:00:00:70:01 nud permanent dev zveth1
ip neigh replace 10.70.0.2 lladdr 02:00:00:00:70:02 nud permanent dev zveth0
mkdir /sys/fs/bpf/zldns "$run_dir/proc"
bpftool prog loadall "$xdp_object" /sys/fs/bpf/zldns type xdp pinmaps /sys/fs/bpf/zldns
bpftool net attach xdpdrv pinned /sys/fs/bpf/zldns/xdp_af_xdp_prog dev zveth0
bpftool net show >"$evidence/xdp.txt"

cat >"$evidence/config.toml" <<CONFIG
[dns]
servers = ["10.70.0.2:53", "10.70.0.3:53"]
timeout_ms = 1000
attempts = 1
[global]
debug = true
workers = 1
max_apps = 8
processing_workers = 1
app_shard_count = 1
prometheus_enabled = false
diag_path = "$run_dir/daemon.diag"
mgmt_path = "$run_dir/mgmt.sock"
ipc_path = "$run_dir/ipc.sock"
proc_path = "$run_dir/proc/"
[network]
backend = "af_xdp"
interface = "zveth0"
ip = "10.70.0.1"
mac = "02:00:00:00:70:01"
netmask = "255.255.255.0"
gateway = "10.70.0.2"
[af_xdp]
queue_count = 1
rx_entries = 1024
tx_entries = 1024
fill_entries = 2048
comp_entries = 2048
bind_flags = 2
hugepages = false
mode = "standalone"
xskmap_pin = "/sys/fs/bpf/zldns/xsks_map"
portsmap_pin = "/sys/fs/bpf/zldns/xdp_ports"
[mem]
umem_size_mb = 32
zero_copy = false
CONFIG
sha256sum "$app" "$daemon" "$xdp_object" >"$evidence/artifacts.sha256"
export ZLSTACK_CONFIG_FILE="$evidence/config.toml" ZLSTACK_IPC_PATH="$run_dir/ipc.sock"
"$daemon" >"$evidence/daemon.log" 2>&1 & daemon_pid=$!
for ((i=0; i<150; i++)); do
    [[ -S $ZLSTACK_IPC_PATH ]] && break
    kill -0 "$daemon_pid"
    sleep 0.1
done
[[ -S $ZLSTACK_IPC_PATH ]]
[[ $(sha256sum "/proc/$daemon_pid/exe" | cut -d' ' -f1) == "$(sha256sum "$daemon" | cut -d' ' -f1)" ]]
printf '%s\n' "$daemon_pid" >"$evidence/daemon.pid"

mkdir "$run_dir/parallel"
peer="$(dirname "$0")/dns_peer.py"
python3 -u "$peer" 10.70.0.2 53 zlstack "$run_dir/parallel" >"$evidence/peer.log" 2>&1 & peer_pid=$!
python3 -u "$peer" 127.0.0.1 5353 posix "$run_dir/parallel" >"$evidence/posix-peer.log" 2>&1 & posix_peer_pid=$!
python3 -u "$peer" ::1 5354 posix "$run_dir/parallel" >"$evidence/posix-ipv6-peer.log" 2>&1 & posix_ipv6_peer_pid=$!
tcpdump --immediate-mode -U -i zveth1 -w "$evidence/dns.pcap" 'port 53 or arp' >"$evidence/tcpdump.log" 2>&1 & capture_pid=$!
await_log() {
    local pattern=$1 log=$2 pid=$3
    for ((i=0; i<100; i++)); do
        if rg -q "$pattern" "$log"; then return 0; fi
        kill -0 "$pid" || return 1
        sleep 0.05
    done
    return 1
}
await_log '^READY$' "$evidence/peer.log" "$peer_pid"
await_log '^READY$' "$evidence/posix-peer.log" "$posix_peer_pid"
await_log '^READY$' "$evidence/posix-ipv6-peer.log" "$posix_ipv6_peer_pid"
await_log 'listening on' "$evidence/tcpdump.log" "$capture_pid"

run_query() {
    local label=$1 expected_exit=$2 result=0
    shift 2
    timeout -k 2s 15s "$app" query "$@" --diagnostics >"$evidence/$label.stdout" 2>"$evidence/$label.stderr" || result=$?
    printf '%s\n' "$result" >"$evidence/$label.exit"
    [[ $result == "$expected_exit" ]]
}
run_query a 0 a.test
run_query aaaa 0 aaaa.test --type AAAA
run_query fallback 0 fallback.test
run_query timeout 4 timeout.test --timeout-ms 1500
[[ $(<"$evidence/a.stdout") == 203.0.113.7 ]]
[[ $(<"$evidence/aaaa.stdout") == 2001:db8::31 ]]
[[ $(<"$evidence/fallback.stdout") == 203.0.113.7 ]]
[[ ! -s $evidence/timeout.stdout ]]
rg -q 'status=timed_out' "$evidence/timeout.stderr"
run_query after_timeout 0 after-timeout.test
[[ $(<"$evidence/after_timeout.stdout") == 203.0.113.7 ]]

"$app" query cancel.test --timeout-ms 10000 --diagnostics >"$evidence/cancel.stdout" 2>"$evidence/cancel.stderr" & client_pid=$!
await_log '^UDP cancel\.test 1$' "$evidence/peer.log" "$client_pid"
[[ $(sha256sum "/proc/$client_pid/exe" | cut -d' ' -f1) == "$(sha256sum "$app" | cut -d' ' -f1)" ]]
printf '%s\n' "$client_pid" >"$evidence/cancel.pid"
kill -TERM "$client_pid"
result=0
wait "$client_pid" || result=$?
client_pid=
printf '%s\n' "$result" >"$evidence/cancel.exit"
[[ $result == 130 && ! -s $evidence/cancel.stdout ]]
rg -q 'status=cancelled' "$evidence/cancel.stderr"

cat >"$evidence/zldns.toml" <<CONFIG
backend = "both"
record_type = "aaaa"
timeout_ms = 5000
[posix]
servers = ["127.0.0.1:5353"]
timeout_ms = 800
attempts = 2
[zlstack]
ipc_path = "$ZLSTACK_IPC_PATH"
CONFIG
run_query posix_a 0 a.test --config "$evidence/zldns.toml" --backend posix --type A
run_query posix_aaaa 0 aaaa.test --config "$evidence/zldns.toml" --backend posix
run_query posix_fallback 0 fallback.test --config "$evidence/zldns.toml" --backend posix --type A
run_query posix_timeout 4 timeout.test --config "$evidence/zldns.toml" --backend posix --timeout-ms 400
[[ $(<"$evidence/posix_a.stdout") == 203.0.113.8 ]]
[[ $(<"$evidence/posix_aaaa.stdout") == 2001:db8::32 ]]
[[ $(<"$evidence/posix_fallback.stdout") == 203.0.113.8 ]]
rg -Fx 'TCP fallback.test 1' "$evidence/posix-peer.log"
rg -q 'provider=posix.*status=timed_out' "$evidence/posix_timeout.stderr"

# Both peers hold their answers until both requests arrive.
ZLSTACK_IPC_PATH="$run_dir/missing.sock" run_query both 0 both.test --config "$evidence/zldns.toml"
[[ $(<"$evidence/both.stdout") == $'posix 2001:db8::32\nzlstack 2001:db8::31' ]]
rg -Fx 'UDP both.test 28' "$evidence/posix-peer.log"
rg -Fx 'UDP both.test 28' "$evidence/peer.log"

sed "s|ipc_path = .*|ipc_path = \"$run_dir/missing.sock\"|" "$evidence/zldns.toml" >"$evidence/missing-daemon.toml"
run_query posix_without_daemon 0 a.test --config "$evidence/missing-daemon.toml" --backend posix --type A
[[ $(<"$evidence/posix_without_daemon.stdout") == 203.0.113.8 ]]
run_query both_missing_daemon 5 aaaa.test --config "$evidence/missing-daemon.toml"
[[ $(<"$evidence/both_missing_daemon.stdout") == 'posix 2001:db8::32' ]]
rg -q 'provider=zlstack.*status=failed' "$evidence/both_missing_daemon.stderr"

sed 's/servers = .*/servers = ["[::1]:5354"]/' "$evidence/zldns.toml" >"$evidence/ipv6.toml"
run_query dual 0 dual.test --config "$evidence/ipv6.toml" --type both
[[ $(<"$evidence/dual.stdout") == $'posix 203.0.113.8\nposix 2001:db8::32\nzlstack 203.0.113.7\nzlstack 2001:db8::31' ]]
for log in "$evidence/posix-ipv6-peer.log" "$evidence/peer.log"; do
    rg -Fx 'UDP dual.test 1' "$log"
    rg -Fx 'UDP dual.test 28' "$log"
done
run_query ipv6_fallback 0 fallback.test --config "$evidence/ipv6.toml" --backend posix
[[ $(<"$evidence/ipv6_fallback.stdout") == 2001:db8::32 ]]
rg -Fx 'TCP fallback.test 28' "$evidence/posix-ipv6-peer.log"
run_query aaaa_only 0 aaaa-only.test --config "$evidence/ipv6.toml" --type both
[[ $(<"$evidence/aaaa_only.stdout") == $'posix 2001:db8::32\nzlstack 2001:db8::31' ]]
rg -q 'provider=posix type=A status=no_data' "$evidence/aaaa_only.stderr"

sed 's/servers = .*/servers = ["127.0.0.1:5353", "[::1]:5354"]/' "$evidence/zldns.toml" >"$evidence/mixed.toml"
run_query mixed_ipv4 0 a.test --config "$evidence/mixed.toml" --backend posix --type A
[[ $(<"$evidence/mixed_ipv4.stdout") == 203.0.113.8 ]]
run_query mixed_failover 0 switch.test --config "$evidence/mixed.toml" --backend posix --type A
[[ $(<"$evidence/mixed_failover.stdout") == 203.0.113.8 ]]
rg -Fx 'UDP switch.test 1' "$evidence/posix-peer.log"
rg -Fx 'UDP switch.test 1' "$evidence/posix-ipv6-peer.log"

cp "$evidence/zldns.toml" "$evidence/cache.toml"
cat >>"$evidence/cache.toml" <<CONFIG
[cache]
directory = "$run_dir/cache"
CONFIG
run_query cache_first 0 cache.test --config "$evidence/cache.toml" --type both
run_query cache_again 0 CACHE.TEST. --config "$evidence/cache.toml" --type both
cmp "$evidence/cache_first.stdout" "$evidence/cache_again.stdout"
[[ $(rg -c 'cache=hit' "$evidence/cache_again.stderr") == 4 ]]
for log in "$evidence/posix-peer.log" "$evidence/peer.log"; do
    [[ $(rg -c '^UDP cache\.test (1|28)$' "$log") == 2 ]]
done

"$app" query cancel-both.test --config "$evidence/zldns.toml" --type both >"$evidence/both_cancel.stdout" 2>"$evidence/both_cancel.stderr" & client_pid=$!
await_log '^UDP cancel-both\.test 1$' "$evidence/peer.log" "$client_pid"
await_log '^UDP cancel-both\.test 28$' "$evidence/peer.log" "$client_pid"
await_log '^UDP cancel-both\.test 1$' "$evidence/posix-peer.log" "$client_pid"
await_log '^UDP cancel-both\.test 28$' "$evidence/posix-peer.log" "$client_pid"
kill -TERM "$client_pid"
result=0
wait "$client_pid" || result=$?
client_pid=
printf '%s\n' "$result" >"$evidence/both_cancel.exit"
[[ $result == 130 && ! -s $evidence/both_cancel.stdout ]]
for provider in posix zlstack; do
    for type in A AAAA; do
        rg -q "provider=$provider type=$type status=cancelled" "$evidence/both_cancel.stderr"
    done
done

for record in 'UDP a.test 1' 'UDP aaaa.test 28' 'UDP fallback.test 1' 'TCP fallback.test 1' 'UDP timeout.test 1'; do
    rg -Fx "$record" "$evidence/peer.log"
done
rg -q 'XDP_COPY: active' "$evidence/daemon.log"
kill -INT "$capture_pid"
wait "$capture_pid"
capture_pid=
tcpdump -Z root -nn -r "$evidence/dns.pcap" >"$evidence/pcap.txt" 2>"$evidence/pcap.stderr"
rg -q 'who-has 10\.70\.0\.3' "$evidence/pcap.txt"
kill -TERM "$daemon_pid"
result=0
wait "$daemon_pid" || result=$?
daemon_pid=
printf '%s\n' "$result" >"$evidence/daemon.exit"
[[ $result == 0 ]]
rg -q 'event=cascade_reclaim.*\|tx_bufs=[1-9][0-9]*\|' "$evidence/daemon.log"
