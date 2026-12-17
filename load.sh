#!/usr/bin/env bash
#
# load.sh - build and load the drivers in this repo.
#
#   ./load.sh status           show what is loaded
#   ./load.sh load             load both (exec_audit audit-only, rclick Rust)
#   ./load.sh unload           unload both
#   ./load.sh reload           unload, rebuild, load
#   ./load.sh build            build only, load nothing
#
# Options:
#   --c                use the C rclick module instead of the Rust one
#   --no-rclick        skip rclick entirely
#   --no-audit         skip exec_audit entirely
#   --enforce          load exec_audit with enforce=1 (KILLS execs from /tmp)
#   --debug            load rclick with debug=1 (logs clicks to dmesg)
#   --memfd            load exec_audit with block_memfd=1
#
# Modules are built against the running kernel and are only valid for it. If the
# running kernel differs from what a .ko was built for, this script rebuilds it
# rather than letting insmod fail with a vermagic mismatch.

set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KREL="$(uname -r)"
KDIR="/lib/modules/${KREL}/build"

AUDIT_DIR="${REPO}/exec_audit"
AUDIT_KO="${AUDIT_DIR}/exec_audit.ko"
RCLICK_DIR="${REPO}/rclick_ensure"

use_c=0; want_rclick=1; want_audit=1
audit_args=(); rclick_args=()

for arg in "$@"; do
    case "$arg" in
        --c)         use_c=1 ;;
        --no-rclick) want_rclick=0 ;;
        --no-audit)  want_audit=0 ;;
        --enforce)   audit_args+=("enforce=1") ;;
        --memfd)     audit_args+=("block_memfd=1") ;;
        --debug)     rclick_args+=("debug=1") ;;
        status|load|unload|reload|build) ;;
        -h|--help)   sed -n '2,30p' "${BASH_SOURCE[0]}" | sed 's/^#\s\?//'; exit 0 ;;
        *)           echo "unknown option: $arg" >&2; exit 2 ;;
    esac
done

cmd="status"
for arg in "$@"; do
    case "$arg" in status|load|unload|reload|build) cmd="$arg" ;; esac
done

if [ "$use_c" -eq 1 ]; then
    RCLICK_KO="${RCLICK_DIR}/rclick_ensure.ko"; RCLICK_MOD="rclick_ensure"
else
    RCLICK_KO="${RCLICK_DIR}/rclick_ensure_rs.ko"; RCLICK_MOD="rclick_ensure_rs"
fi

c_red=$'\033[31m'; c_grn=$'\033[32m'; c_yel=$'\033[33m'; c_dim=$'\033[2m'; c_off=$'\033[0m'
ok()   { echo "  ${c_grn}ok${c_off}    $*"; }
warn() { echo "  ${c_yel}warn${c_off}  $*"; }
err()  { echo "  ${c_red}fail${c_off}  $*" >&2; }
info() { echo "  ${c_dim}$*${c_off}"; }

need_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo "This needs root. Re-running under sudo..." >&2
        exec sudo -- "${BASH_SOURCE[0]}" "$@"
    fi
}

loaded() { lsmod | awk '{print $1}' | grep -qx "$1"; }

# Rebuild if the .ko is missing, older than its sources, or built for another kernel.
stale() {
    local ko="$1" dir="$2" vm
    [ -f "$ko" ] || return 0
    vm="$(modinfo -F vermagic "$ko" 2>/dev/null | awk '{print $1}')"
    [ "$vm" = "$KREL" ] || return 0
    local src
    for src in "$dir"/*.c "$dir"/*.rs Makefile; do
        [ -f "$src" ] && [ "$src" -nt "$ko" ] && return 0
    done
    return 1
}

build_dir() {
    local dir="$1" name="$2"
    if [ ! -d "$KDIR" ]; then
        err "kernel headers missing: $KDIR (pacman -S linux-headers)"
        return 1
    fi
    info "building $name against $KREL ..."
    if make -C "$KDIR" M="$dir" modules >/tmp/.load_sh_build.log 2>&1; then
        ok "built $name"
        return 0
    fi
    err "build failed for $name:"
    tail -20 /tmp/.load_sh_build.log >&2
    return 1
}

do_build() {
    local rc=0
    if [ "$want_audit" -eq 1 ] && stale "$AUDIT_KO" "$AUDIT_DIR"; then
        build_dir "$AUDIT_DIR" exec_audit || rc=1
    elif [ "$want_audit" -eq 1 ]; then
        ok "exec_audit already built for $KREL"
    fi
    if [ "$want_rclick" -eq 1 ] && stale "$RCLICK_KO" "$RCLICK_DIR"; then
        build_dir "$RCLICK_DIR" "$RCLICK_MOD" || rc=1
    elif [ "$want_rclick" -eq 1 ]; then
        ok "$RCLICK_MOD already built for $KREL"
    fi
    return $rc
}

do_status() {
    echo "kernel: $KREL"
    echo "modules:"
    local any=0 m
    for m in exec_audit rclick_ensure rclick_ensure_rs; do
        if loaded "$m"; then
            ok "$m loaded"
            any=1
            if [ -d "/sys/module/$m/parameters" ]; then
                local f
                for f in /sys/module/$m/parameters/*; do
                    printf '          %-20s = %s\n' "$(basename "$f")" "$(cat "$f" 2>/dev/null)"
                done
            fi
        fi
    done
    [ "$any" -eq 0 ] && info "none loaded"
    if loaded rclick_ensure && loaded rclick_ensure_rs; then
        warn "BOTH rclick modules are loaded - unload one"
    fi
    return 0
}

do_unload() {
    need_root "$@"
    local m
    for m in exec_audit rclick_ensure rclick_ensure_rs; do
        if loaded "$m"; then
            if rmmod "$m" 2>/tmp/.load_sh_rmmod.log; then
                ok "unloaded $m"
            else
                err "could not unload $m: $(cat /tmp/.load_sh_rmmod.log)"
            fi
        fi
    done
    return 0
}

do_load() {
    need_root "$@"

    # Never run the two rclick variants at once: each emits BTN_RIGHT on its own
    # virtual device, so you would get doubled clicks.
    if [ "$want_rclick" -eq 1 ]; then
        local other
        [ "$RCLICK_MOD" = "rclick_ensure_rs" ] && other="rclick_ensure" || other="rclick_ensure_rs"
        if loaded "$other"; then
            info "unloading $other first (only one rclick module at a time)"
            rmmod "$other" || { err "could not unload $other"; return 1; }
        fi
        loaded "$RCLICK_MOD" && { info "reloading $RCLICK_MOD"; rmmod "$RCLICK_MOD"; }
    fi
    if [ "$want_audit" -eq 1 ] && loaded exec_audit; then
        info "reloading exec_audit"
        rmmod exec_audit || { err "exec_audit busy (is /dev/exec_audit open?)"; return 1; }
    fi

    do_build || return 1

    if [ "$want_audit" -eq 1 ]; then
        if insmod "$AUDIT_KO" "${audit_args[@]}" 2>/tmp/.load_sh_ins.log; then
            ok "loaded exec_audit ${audit_args[*]:-(audit-only)}"
            [ ${#audit_args[@]} -gt 0 ] && case " ${audit_args[*]} " in
                *enforce=1*) warn "enforce=1: execs from /tmp, /var/tmp, /dev/shm are now KILLED" ;;
            esac
        else
            err "insmod exec_audit: $(cat /tmp/.load_sh_ins.log)"
        fi
    fi

    if [ "$want_rclick" -eq 1 ]; then
        if insmod "$RCLICK_KO" "${rclick_args[@]}" 2>/tmp/.load_sh_ins.log; then
            ok "loaded $RCLICK_MOD ${rclick_args[*]:-}"
        else
            err "insmod $RCLICK_MOD: $(cat /tmp/.load_sh_ins.log)"
        fi
    fi

    echo
    info "dmesg:"
    dmesg | tail -6 | sed 's/^/    /'
    echo
    info "revert with: $0 unload"
    return 0
}

case "$cmd" in
    status) do_status ;;
    build)  do_build ;;
    load)   do_load "$@" ;;
    unload) do_unload "$@" ;;
    reload) do_unload "$@"; do_load "$@" ;;
esac
