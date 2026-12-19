#!/usr/bin/env bash
# patch_line_wine.sh
#
# Patches a plain Wine prefix (no Bottles) so LINE for Windows runs
# correctly under Wine. Works only with Wine 11.x: it refuses to patch
# with a wine binary that reports any other version.
#
# Fixes "NO_SIGNATURE" (LINE 26.1.x+) by self-signing every DLL in
# system32 and syswow64 with a fake "Microsoft Corporation" cert.
# (Source: https://forum.gamer.com.tw/Co.php?bsn=60030&sn=2550747)
# Fixes ugly/wrong fonts by mapping the Windows fonts LINE asks for to host
# fonts and turning on ClearType smoothing.
#
# Host requirements: Wine 11.x, bash, openssl, osslsigncode, fontconfig.
# Usage: [WINE=/path/to/wine] bash patch_line_wine.sh [prefix]
#   prefix defaults to $WINEPREFIX, then ~/.wine.
#
# A Wine version change makes Wine update the prefix (wineboot -u), which
# replaces the signed DLLs: re-run this script after upgrading Wine.

set -euo pipefail

status() { echo "==> $*"; }
warn()   { echo "    [warn] $*"; }
fail()   { echo "[!] $*" >&2; exit 1; }

is_wine11() { [[ $1 =~ ^wine-11\. ]]; }

# Print wine's version if the binary runs (never touches a prefix).
probe_wine() {
    [[ -f $1 && -x $1 ]] || return 1
    local v
    v=$(WINEDEBUG=-all timeout 30 "$1" --version 2>/dev/null) || return 1
    [[ -n $v ]] && echo "$v"
}

# Prints what LINE needs that this Wine build lacks (empty = fine or unknown).
# A Wine built without GnuTLS/Kerberos logs "no encryption support" /
# "no schannel support" and LINE can't log in. Static check: never touches a prefix.
missing_crypto() {
    local d f miss=()
    d=$(dirname "$(readlink -f "$1")")
    for f in "$d"/../lib*/wine/x86_64-unix "$d"/../lib*/wine*/wine/x86_64-unix; do
        [[ -f $f/secur32.so ]] || continue
        grep -q libgnutls "$f/secur32.so" || miss+=(GnuTLS)
        [[ -f $f/kerberos.so ]] && ! grep -q libkrb5 "$f/kerberos.so" && miss+=(Kerberos)
        echo "${miss[*]}"; return 0
    done
}

# Prints the wine binary path: $WINE if set, else wine/wine64 on PATH.
find_wine_binary() {
    local n p v m
    if [[ -n ${WINE:-} ]]; then
        v=$(probe_wine "$WINE") || fail "\$WINE ($WINE) is not a working wine binary"
        is_wine11 "$v" || fail "$WINE is $v; this script supports Wine 11.x only"
        m=$(missing_crypto "$WINE"); [[ -z $m ]] || fail "$WINE ($v) was built without $m support; LINE needs it"
        echo "$WINE"; return 0
    fi
    for n in wine wine64; do
        p=$(command -v "$n") || continue
        v=$(probe_wine "$p") || continue
        is_wine11 "$v" || { warn "$p is $v, not Wine 11.x" >&2; continue; }
        m=$(missing_crypto "$p")
        [[ -z $m ]] || { warn "$p ($v) was built without $m support, skipping" >&2; continue; }
        status "Using $p ($v)" >&2; echo "$p"; return 0
    done
    fail "No Wine 11.x with GnuTLS/Kerberos support found on PATH; set WINE=/path/to/wine"
}

ensure_tool() {
    command -v "$1" >/dev/null && return 0
    status "$1 not found, installing via apt..."
    sudo apt install -y "$2" || true
    command -v "$1" >/dev/null || fail "Failed to install $1 -- install it manually and re-run this script"
}

# LINE asks for Windows UI fonts Wine lacks (Segoe UI, Leelawadee UI, Yu Gothic UI...), so its text
# fell back to Wine's Tahoma. Map each to the host's best fontconfig match and enable ClearType (RGB).
fix_fonts() {
    command -v fc-match >/dev/null || { warn "fc-match not found, skipping font fix"; return 0; }
    local reg=$1/drive_c/line_fonts.reg spec
    {
        printf 'REGEDIT4\n\n[HKEY_CURRENT_USER\\Software\\Wine\\Fonts\\Replacements]\n'
        for spec in "Segoe UI=en" "Leelawadee UI=en" "Yu Gothic UI=ja" "Meiryo UI=ja" "Meiryo=ja" \
                    "MS PGothic=ja" "Malgun Gothic=ko" "Microsoft JhengHei=zh-tw"; do
            printf '"%s"="%s"\n' "${spec%=*}" "$(fc-match -f '%{family[0]}' "sans-serif:lang=${spec#*=}")"
        done
        # shortcut: assumes an RGB-subpixel panel (most LCDs); BGR/rotated screens want orientation 0 or FontSmoothingType 1.
        printf '\n[HKEY_CURRENT_USER\\Control Panel\\Desktop]\n"FontSmoothing"="2"\n"FontSmoothingType"=dword:00000002\n'
        printf '"FontSmoothingGamma"=dword:00000578\n"FontSmoothingOrientation"=dword:00000001\n'
    } > "$reg"
    WINEPREFIX=$1 WINEDEBUG=-all "$2" reg import 'C:\line_fonts.reg' >/dev/null 2>&1 \
        || { rm -f "$reg"; fail "Importing font settings failed (is another Wine still running in $1?)"; }
    rm -f "$reg"
}

sign_all_dlls() {
    ensure_tool openssl openssl
    ensure_tool osslsigncode osslsigncode
    local tmp dll count=0 failed=0
    tmp=$(mktemp -d)
    cat > "$tmp/codesign.conf" <<'EOF'
[req]
prompt = no
default_md = sha256
default_bits = 2048
distinguished_name = dn
x509_extensions = v3_req

[dn]
C = US
ST = Washington
L = Redmond
O = Microsoft Corporation
CN = Microsoft Windows

[v3_req]
subjectAltName = @alt_names

[alt_names]
DNS.1 = microsoft.com
EOF
    openssl req -x509 -new -nodes -sha256 -utf8 -days 3650 -newkey rsa:2048 \
        -keyout "$tmp/codesign.key" -out "$tmp/codesign.crt" -config "$tmp/codesign.conf" >/dev/null 2>&1
    shopt -s nullglob
    for dll in "$1"/drive_c/windows/system32/*.dll "$1"/drive_c/windows/syswow64/*.dll; do
        count=$((count + 1))
        if osslsigncode sign -certs "$tmp/codesign.crt" -key "$tmp/codesign.key" \
               -in "$dll" -out "$dll.signed" >/dev/null 2>&1 && [[ -f $dll.signed ]]; then
            mv -f "$dll.signed" "$dll"
        else
            rm -f "$dll.signed"; failed=$((failed + 1))
        fi
    done
    shopt -u nullglob
    rm -rf "$tmp"
    status "Done signing $count file(s); $failed not signable (16-bit stubs, ~35 is normal and harmless)"
}

main() {
    local prefix wine_bin
    prefix=${1:-${WINEPREFIX:-$HOME/.wine}}
    prefix=${prefix/#\~/$HOME}
    [[ -d $prefix/drive_c/windows/system32 ]] || fail "Not a Wine prefix: $prefix
    (create one first, e.g. WINEPREFIX=$prefix wineboot -i)"
    status "Using prefix: $prefix (close its programs first)"

    status "Locating Wine 11.x binary..."
    wine_bin=$(find_wine_binary)

    status "Mapping missing Windows fonts and enabling ClearType..."
    fix_fonts "$prefix" "$wine_bin"

    status "Self-signing all DLLs (fixes NO_SIGNATURE)... this may take a moment"
    sign_all_dlls "$prefix"

    status "Finished! Install LINE with: WINEPREFIX=$prefix $wine_bin LineInst.exe"
}

main "$@"
