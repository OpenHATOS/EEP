#!/usr/bin/env bash
set -euo pipefail

# Guest-side end-to-end functional test suite for OpenHATOS EEP on Fedora Workstation 45.
# Executed strictly inside the ephemeral QEMU/KVM VM.

echo "=== [1/12] Verify eep-service socket & status ==="
for _ in $(seq 1 20); do
    if [[ -S /run/eep/eep.sock ]]; then
        break
    fi
    sleep 0.5
done

if ! STATUS_JSON="$(eep-cli status --json)"; then
    echo "eep-cli status failed; dumping systemd status and journal:" >&2
    sudo systemctl status eep-service.service --no-pager || true
    sudo journalctl -u eep-service.service --no-pager -n 40 || true
    exit 1
fi
echo "${STATUS_JSON}" | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["protection_status"] == "protected", s
assert s["engine_health"]["nftables_active"] is True, s
assert s["engine_health"]["dns_filter_active"] is True, s
assert s["engine_health"]["dns_bypass_protection_active"] is True, s
assert s["engine_health"]["download_watcher_active"] is True, s
print("Status OK:", s["hostname"], s["feed_stats"])
'

echo "=== [2/12] Verify Polkit policy & tamper protection ==="
if ! command -v pkaction >/dev/null 2>&1 || ! command -v pkcheck >/dev/null 2>&1; then
    sudo dnf install -y -q polkit
fi
pkaction --action-id org.openhatos.eep.manage-policy >/dev/null
DATA_PERMS="$(stat -c '%a %U:%G' /var/lib/eep)"
if [[ "${DATA_PERMS}" != "700 root:root" ]]; then
    echo "FAIL: /var/lib/eep permissions/owner expected '700 root:root', got '${DATA_PERMS}'" >&2
    exit 1
fi
if ls /var/lib/eep >/dev/null 2>&1; then
    echo "FAIL: unprivileged user was able to list /var/lib/eep" >&2
    exit 1
fi
for denied_cmd in \
    "eep-cli dns-bypass disable" \
    "eep-cli rules block fqdn unauthorized.eep.example" \
    "eep-cli isolate" \
    "eep-cli feeds update"; do
    if ERR_OUT="$(${denied_cmd} 2>&1)"; then
        echo "FAIL: unprivileged '${denied_cmd}' succeeded unexpectedly" >&2
        exit 1
    fi
    if ! echo "${ERR_OUT}" | grep -q "403"; then
        echo "FAIL: expected 403 Forbidden for '${denied_cmd}', got: ${ERR_OUT}" >&2
        exit 1
    fi
done
echo "Polkit enforcement & /var/lib/eep tamper protection verified."

echo "=== [3/12] Verify malicious IP blocking via nftables ==="
NFT_BLOCKED="$(sudo nft list set inet eep blocked_ipv4)"
grep -q "203.0.113.10" <<< "${NFT_BLOCKED}"
if curl -sS --connect-timeout 2 http://203.0.113.10/ >/dev/null 2>&1; then
    echo "FAIL: connection to blocked IP 203.0.113.10 succeeded unexpectedly" >&2
    exit 1
fi
echo "Blocked IP 203.0.113.10 rejected as expected."

echo "=== [4/12] Verify malicious FQDN blocking via local DNS filter ==="
if resolvectl query malware.eep.example >/dev/null 2>&1; then
    echo "FAIL: malware.eep.example resolved unexpectedly" >&2
    exit 1
fi
if ! eep-cli events --json | python3 -c '
import json, sys
events = json.load(sys.stdin)
assert any(e["kind"] == "network_fqdn_blocked" and e["target"] == "malware.eep.example" for e in events), events
print("FQDN block event recorded.")
'; then
    sudo resolvectl status --no-pager || true
    sudo journalctl -u eep-service.service --no-pager -n 30 || true
    exit 1
fi

echo "=== [5/12] Verify DNS bypass protection (rogue DNS, DoT, DoH) ==="
NFT_DOH="$(sudo nft list set inet eep blocked_doh_ipv4)"
grep -q "1.1.1.1" <<< "${NFT_DOH}"
if ! command -v dig >/dev/null 2>&1; then
    sudo dnf install -y -q bind-utils
fi
if dig @1.1.1.1 fedoraproject.org +tries=1 +time=2 >/dev/null 2>&1; then
    echo "FAIL: direct dig @1.1.1.1 succeeded unexpectedly" >&2
    exit 1
fi
if curl -sS --connect-timeout 2 https://1.1.1.1/dns-query >/dev/null 2>&1; then
    echo "FAIL: direct DoH request to 1.1.1.1 succeeded unexpectedly" >&2
    exit 1
fi
resolvectl query fedoraproject.org >/dev/null
sudo eep-cli dns-bypass disable --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["dns_bypass_protection_active"] is False, s
'
sudo eep-cli dns-bypass enable --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["dns_bypass_protection_active"] is True, s
'
echo "DNS bypass protection verified (direct dig/DoH blocked, system DNS OK, toggle OK)."

echo "=== [6/12] Verify custom URL rule blocking ==="
sudo eep-cli rules block url "http://dropper.eep.example/stage1.bin" --reason "vm-test"
if resolvectl query dropper.eep.example >/dev/null 2>&1; then
    echo "FAIL: dropper.eep.example resolved unexpectedly" >&2
    exit 1
fi
echo "Custom URL host dropper.eep.example blocked."

echo "=== [7/12] Verify on-download file scanning & quarantine ==="
mkdir -p "${HOME}/Downloads"
SERVE_DIR="$(mktemp -d)"
printf 'Benign Fedora Workstation document\n' > "${SERVE_DIR}/benign.txt"
printf 'X5O!P%%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "${SERVE_DIR}/eicar.com"

python3 -m http.server 18080 --bind 127.0.0.1 --directory "${SERVE_DIR}" >/dev/null 2>&1 &
HTTP_PID=$!
trap 'kill "${HTTP_PID}" 2>/dev/null || true; rm -rf "${SERVE_DIR}"' EXIT
sleep 0.5

curl -fsSL http://127.0.0.1:18080/benign.txt -o "${HOME}/Downloads/benign.txt"
curl -fsSL http://127.0.0.1:18080/eicar.com -o "${HOME}/Downloads/eicar.com"
sleep 1.5

test -f "${HOME}/Downloads/benign.txt"
if [[ -e "${HOME}/Downloads/eicar.com" ]]; then
    echo "FAIL: EICAR file was not quarantined from ~/Downloads" >&2
    sudo journalctl -u eep-service.service --no-pager -n 30 || true
    exit 1
fi

QUAR_ID="$(eep-cli quarantine list --json | python3 -c '
import json, sys
entries = json.load(sys.stdin)
assert len(entries) >= 1, entries
print(entries[0]["id"])
')"
echo "EICAR automatically quarantined with ID ${QUAR_ID}."

echo "=== [8/12] Verify quarantine restore with SHA-256 allowlist ==="
sudo eep-cli quarantine restore "${QUAR_ID}"
sleep 1
test -f "${HOME}/Downloads/eicar.com"
rm -f "${HOME}/Downloads/eicar.com" "${HOME}/Downloads/benign.txt"
echo "Quarantine restore verified."

echo "=== [9/12] Verify kernel process execution & lineage telemetry ==="
if ! eep-cli status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["process_monitor_active"] is True, s
'; then
    sudo journalctl -u eep-service.service --no-pager -n 40 || true
    exit 1
fi

cp /usr/bin/true /dev/shm/eep-proc-test
chmod +x /dev/shm/eep-proc-test
/dev/shm/eep-proc-test
rm -f /dev/shm/eep-proc-test
sleep 1.0

eep-cli events --json --limit 50 | python3 -c '
import json, sys
events = json.load(sys.stdin)
matches = [
    e for e in events
    if e["kind"] == "suspicious_process_chain"
    and e.get("rule_name") == "dev_shm_execution"
    and e.get("process")
    and "eep-proc-test" in e["process"]["lineage"]
]
assert matches, f"missing dev_shm_execution process event in {events}"
print("Process lineage event recorded:", matches[0]["process"]["lineage"])
'

sudo curl -fsS --unix-socket /run/eep/eep.sock "http://localhost/api/v1/processes?limit=10" | python3 -c '
import json, sys
procs = json.load(sys.stdin)
assert isinstance(procs, list) and len(procs) >= 1, procs
print("Tracked active processes:", len(procs))
'

echo "=== [10/12] Verify ransomware canary detection & automatic isolation ==="
eep-cli status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["ransomware_guard_active"] is True, s
'

CANARY_FILE="$(ls -1A /home/eep/Documents/.eep-canary-* | head -n 1)"
test -n "${CANARY_FILE}"
CANARY_RC=0
{
    head -c 65536 /dev/urandom > "${CANARY_FILE}"
    mv "${CANARY_FILE}" "${CANARY_FILE}.locked"
    sleep 1.5

    eep-cli events --json --limit 50 | python3 -c '
import json, sys
events = json.load(sys.stdin)
matches = [
    e for e in events
    if e["kind"] == "ransomware_canary_tripped" and e["severity"] == "critical"
]
assert matches, f"missing ransomware_canary_tripped event in {events}"
print("Ransomware canary event recorded:", matches[0]["summary"])
'

    eep-cli status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["protection_status"] == "isolated", s
print("Automatic host isolation verified after canary trip.")
'
} > /tmp/eep-canary-test.log 2>&1 || CANARY_RC=$?

rm -f "${CANARY_FILE}.locked"
UNISOLATE_RC=0
sudo eep-cli unisolate >/dev/null 2>&1 || UNISOLATE_RC=$?
cat /tmp/eep-canary-test.log
rm -f /tmp/eep-canary-test.log
if [[ "${CANARY_RC}" -ne 0 ]]; then
    exit "${CANARY_RC}"
fi
if [[ "${UNISOLATE_RC}" -ne 0 ]]; then
    echo "FAIL: failed to disable host isolation after canary test" >&2
    exit "${UNISOLATE_RC}"
fi

echo "=== [11/12] Verify Btrfs snapshot creation & ransomware rollback ==="
eep-cli status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["btrfs_rollback_available"] is True, s
'
printf 'OpenHATOS intact document\n' > /home/eep/Documents/btrfs-rollback-test.txt
SNAP_ID="$(sudo eep-cli rollback create --reason "vm-test" --json | python3 -c '
import json, sys
snap = json.load(sys.stdin)
print(snap["id"])
')"
test -n "${SNAP_ID}"
eep-cli rollback list --json | python3 -c '
import json, sys
snaps = json.load(sys.stdin)
assert any(s["id"] == sys.argv[1] for s in snaps), snaps
' "${SNAP_ID}"
head -c 4096 /dev/urandom > /home/eep/Documents/btrfs-rollback-test.txt
sudo eep-cli rollback restore "${SNAP_ID}" /home/eep/Documents/btrfs-rollback-test.txt
test "$(cat /home/eep/Documents/btrfs-rollback-test.txt)" = "OpenHATOS intact document"
rm -f /home/eep/Documents/btrfs-rollback-test.txt
echo "Btrfs snapshot rollback verified (${SNAP_ID})."

echo "=== [12/13] Verify Linux persistence foothold auditing ==="
sudo mkdir -p /etc/systemd/system/eep-service.service.d
printf '[Service]\nEnvironment=EEP_PERSISTENCE_INTERVAL_SECS=2\n' | sudo tee /etc/systemd/system/eep-service.service.d/persistence-fast.conf >/dev/null
sudo systemctl daemon-reload
sudo systemctl restart eep-service.service
for _ in $(seq 1 30); do
    if [[ -S /run/eep/eep.sock ]] && eep-cli status --json >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
eep-cli status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["persistence_auditor_active"] is True, s
'
mkdir -p /home/eep/.config/autostart
printf '[Desktop Entry]\nType=Application\nName=EEP Persistence Test\nExec=/tmp/eep-persistence-test\n' > /home/eep/.config/autostart/eep-test-persistence.desktop
FOUND_PERSISTENCE=0
for _ in $(seq 1 20); do
    if eep-cli events --limit 30 --json | python3 -c '
import json, sys
events = json.load(sys.stdin)
sys.exit(0 if any(e["kind"] == "persistence_changed" and "eep-test-persistence.desktop" in e["target"] for e in events) else 1)
'; then
        FOUND_PERSISTENCE=1
        break
    fi
    sleep 0.5
done
rm -f /home/eep/.config/autostart/eep-test-persistence.desktop
sudo rm -f /etc/systemd/system/eep-service.service.d/persistence-fast.conf
sudo systemctl daemon-reload
if [[ "${FOUND_PERSISTENCE}" -ne 1 ]]; then
    echo "FAIL: persistence_changed event not observed for new autostart .desktop entry" >&2
    exit 1
fi
eep-cli persistence --json | python3 -c '
import json, sys
entries = json.load(sys.stdin)
assert isinstance(entries, list), entries
'
echo "Linux persistence foothold auditing verified."

echo "=== [13/14] Verify fanotify synchronous on-access execution blocking (EPERM) ==="
eep-cli status --json | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["engine_health"]["fanotify_active"] is True, s
'
FANOTIFY_DIR="/home/eep/Downloads/fanotify-test"
FANOTIFY_BIN="${FANOTIFY_DIR}/eep-fanotify-test.sh"
mkdir -p "${FANOTIFY_DIR}"
printf '#!/bin/sh\necho EEP_FANOTIFY_RAN\n' > "${FANOTIFY_BIN}"
chmod 0755 "${FANOTIFY_BIN}"
FANOTIFY_SHA="$(sha256sum "${FANOTIFY_BIN}" | awk "{print \$1}")"
FANOTIFY_RULE_ID="$(sudo eep-cli rules block sha256 "${FANOTIFY_SHA}" --reason "fanotify-vm-test" --json | python3 -c '
import json, sys
print(json.load(sys.stdin)["id"])
')"
set +e
FANOTIFY_OUT="$("${FANOTIFY_BIN}" 2>&1)"
FANOTIFY_RC=$?
set -e
rm -rf "${FANOTIFY_DIR}"
sudo eep-cli rules remove "${FANOTIFY_RULE_ID}" >/dev/null
if [[ "${FANOTIFY_RC}" -eq 0 ]] || [[ "${FANOTIFY_OUT}" == *"EEP_FANOTIFY_RAN"* ]]; then
    echo "FAIL: fanotify did not block malicious execution (rc=${FANOTIFY_RC}, out=${FANOTIFY_OUT})" >&2
    exit 1
fi
FOUND_BLOCKED_EXEC=0
for _ in $(seq 1 20); do
    if eep-cli events --limit 30 --json | python3 -c '
import json, sys
events = json.load(sys.stdin)
matches = [
    e for e in events
    if e["kind"] == "execution_blocked"
    and e["severity"] == "critical"
    and e["target"] == "/home/eep/Downloads/fanotify-test/eep-fanotify-test.sh"
]
if matches:
    print("Fanotify execution blocking verified:", matches[0]["summary"])
    sys.exit(0)
sys.exit(1)
'; then
        FOUND_BLOCKED_EXEC=1
        break
    fi
    sleep 0.5
done
if [[ "${FOUND_BLOCKED_EXEC}" -ne 1 ]]; then
    echo "FAIL: missing execution_blocked event for ${FANOTIFY_BIN}" >&2
    exit 1
fi

echo "=== [14/14] Verify clean service teardown (nftables + systemd-resolved) ==="
sudo systemctl stop eep-service.service
sleep 0.5
if sudo nft list table inet eep >/dev/null 2>&1; then
    echo "FAIL: nftables table inet eep still present after service stop" >&2
    exit 1
fi
if [[ -f /etc/systemd/resolved.conf.d/99-eep.conf ]]; then
    echo "FAIL: systemd-resolved drop-in still present after service stop" >&2
    exit 1
fi
echo "ALL FEDORA 45 VM FUNCTIONAL TESTS PASSED!"
