#!/bin/bash

scale_out_checks_enabled() {
    [[ "${CLUSTERMAX_AUDIT_HARNESS:-}" != "standalone" ]]
}

security_checks_only() {
    [[ "${CLUSTERMAX_AUDIT_SCOPE:-full}" == "security" ]]
}

echo "WORKER_HOSTNAME=$(hostname)"
echo "WORKER_ARCH=$(uname -m 2>/dev/null || echo unknown)"

# --- OS / Image identification ---
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    echo "WORKER_OS_ID=${ID:-unknown}"
    echo "WORKER_OS_VERSION_ID=${VERSION_ID:-unknown}"
    echo "WORKER_OS_PRETTY_NAME=${PRETTY_NAME:-unknown}"
else
    echo "WORKER_OS_ID=unknown"
    echo "WORKER_OS_VERSION_ID=unknown"
    echo "WORKER_OS_PRETTY_NAME=unknown"
fi
echo "WORKER_KERNEL=$(uname -r 2>/dev/null || echo unknown)"

if ! security_checks_only; then
# --- External IP and geolocation ---
collect_worker_geolocation() {
    local geo_json="" geo_lines=""
    if ! command -v curl >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
        echo "WORKER_GEO_CHECK_STATUS=unavailable"
        return
    fi
    geo_json=$(curl -sf --max-time 10 "https://ipinfo.io/json" 2>/dev/null) || {
        echo "WORKER_GEO_CHECK_STATUS=unavailable"
        return
    }
    if geo_lines=$(printf '%s' "$geo_json" | python3 -c '
import json
import sys

try:
    body = json.load(sys.stdin)
except (json.JSONDecodeError, OSError):
    raise SystemExit(1)
if not isinstance(body, dict) or not body.get("ip"):
    raise SystemExit(1)
for source, target in (
    ("ip", "IP"),
    ("city", "CITY"),
    ("region", "REGION"),
    ("country", "COUNTRY"),
    ("org", "ORG"),
    ("loc", "LOC"),
):
    value = str(body.get(source) or "").replace("\n", " ").replace("\r", " ")
    print(f"WORKER_GEO_{target}={value}")
'); then
        echo "WORKER_GEO_CHECK_STATUS=success"
        printf '%s\n' "$geo_lines"
    else
        echo "WORKER_GEO_CHECK_STATUS=invalid-response"
    fi
}
collect_worker_geolocation

# --- Ubuntu package mirror ---
# Hosts of the apt entries that serve the Ubuntu archive, found by the
# restricted, universe or multiverse component, so snapshot suites such as
# noble-20260710 count and single-component third-party repos do not. Canonical's public
# and country hosts read as default; any other host is a provider mirror,
# including cloud hosts such as azure.archive.ubuntu.com. A DNS-based mirror
# keeps the default hostnames, so the auditor asks the provider about it.
collect_ubuntu_mirror() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}" os_id hosts="" status=default host file files=()
    os_id=$(. "${root}/etc/os-release" 2>/dev/null; echo "${ID:-}")
    if [[ "$os_id" != ubuntu ]]; then
        echo "WORKER_APT_MIRROR=not_applicable"
        return
    fi
    for file in "$root"/etc/apt/sources.list "$root"/etc/apt/sources.list.d/*.list "$root"/etc/apt/sources.list.d/*.sources; do
        [[ -r "$file" ]] && files+=("$file")
    done
    [[ ${#files[@]} -gt 0 ]] && hosts=$(awk '
        function emit(uris, comps,   n, i, u, h) {
            if (comps !~ /(^| )(restricted|universe|multiverse)( |$)/) return
            n = split(uris, u, " ")
            for (i = 1; i <= n; i++) {
                if (u[i] !~ /:\/\//) continue
                h = tolower(u[i]); sub(/^[^:]*:\/\//, "", h); sub(/^[^\/]*@/, "", h); sub(/[\/:].*/, "", h)
                if (h ~ /^[a-z0-9.-]+$/) print h
            }
        }
        function flush() {
            if (types ~ /(^| )deb( |$)/ && enabled != "no") emit(uris, comps)
            types = uris = comps = enabled = ""
        }
        FNR == 1 { flush() }
        /^[[:space:]]*#/ { next }
        /^[[:space:]]*$/ { flush(); next }
        $1 == "deb" { line = $0; sub(/\[[^]]*\]/, "", line); n = split(line, f, " "); c = ""
            for (i = 4; i <= n; i++) c = c " " f[i]
            emit(f[2], c); next }
        { key = tolower($1); $1 = "" }
        key == "types:" { types = $0 } key == "uris:" { uris = $0 }
        key == "components:" { comps = $0 } key == "enabled:" { enabled = tolower($2) }
        END { flush() }
    ' "${files[@]}" | sort -u)
    [[ -z "$hosts" ]] && status=unknown
    for host in $hosts; do
        [[ "$host" =~ ^(([a-z]{2}\.)?(archive|ports)|security)\.ubuntu\.com$ ]] || status=custom
    done
    echo "WORKER_APT_MIRROR=${status}"
    echo "WORKER_APT_ARCHIVE_HOSTS=$(printf '%s\n' "$hosts" | paste -sd, -)"
}
collect_ubuntu_mirror

# --- CPU inventory (model, topology, clocks, power limit) ---
# Best-effort reads; CLUSTERMAX_AUDIT_ROOT re-roots /proc and /sys for tests.
collect_cpu_inventory() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}"
    local cpuinfo="${root}/proc/cpuinfo"
    local model=unknown sockets=unknown cores_per_socket=unknown
    local threads=unknown threads_per_core=unknown

    if [[ -r "$cpuinfo" ]]; then
        model=$(awk -F': ' '/^model name/ {print $2; exit}' "$cpuinfo" 2>/dev/null)
        local thread_count socket_count
        thread_count=$(grep -c '^processor' "$cpuinfo" 2>/dev/null || true)
        [[ "$thread_count" =~ ^[0-9]+$ && "$thread_count" -gt 0 ]] && threads="$thread_count"
        socket_count=$(awk -F':' '/^physical id/ {value=$2; gsub(/^[[:space:]]+|[[:space:]]+$/, "", value); print value}' "$cpuinfo" 2>/dev/null \
            | sort -u | awk 'END {print NR}')
        [[ "$socket_count" -gt 0 ]] && sockets="$socket_count"
    fi
    # Fallback to lscpu for ARM (Grace/Neoverse) where /proc/cpuinfo lacks model/physical id.
    if command -v lscpu >/dev/null 2>&1; then
        local lscpu_out
        lscpu_out=$(lscpu 2>/dev/null)
        if [[ -z "$model" || "$model" == unknown ]]; then
            model=$(printf '%s\n' "$lscpu_out" \
                | awk -F':[[:space:]]*' '/^Model name/ {print $2; exit}')
        fi
        if [[ "$sockets" == unknown ]]; then
            sockets=$(printf '%s\n' "$lscpu_out" \
                | awk -F':[[:space:]]*' '/^Socket\(s\)/ {print $2; exit}')
        fi
        cores_per_socket=$(printf '%s\n' "$lscpu_out" \
            | awk -F':[[:space:]]*' '/^Core\(s\) per socket/ {print $2; exit}')
        threads_per_core=$(printf '%s\n' "$lscpu_out" \
            | awk -F':[[:space:]]*' '/^Thread\(s\) per core/ {print $2; exit}')
    fi
    [[ -n "$model" ]] || model=unknown
    [[ -n "$sockets" ]] || sockets=unknown
    [[ -n "$cores_per_socket" ]] || cores_per_socket=unknown
    [[ -n "$threads" ]] || threads=unknown
    [[ -n "$threads_per_core" ]] || threads_per_core=unknown

    local cpu0="${root}/sys/devices/system/cpu/cpu0/cpufreq"
    local base_mhz=unknown max_mhz=unknown cur_mhz=unknown
    local khz
    if khz=$(cat "${cpu0}/base_frequency" 2>/dev/null) && [[ "$khz" =~ ^[0-9]+$ ]]; then
        base_mhz=$((khz / 1000))
    fi
    if khz=$(cat "${cpu0}/cpuinfo_max_freq" 2>/dev/null) && [[ "$khz" =~ ^[0-9]+$ ]]; then
        max_mhz=$((khz / 1000))
    fi
    if khz=$(cat "${cpu0}/scaling_cur_freq" 2>/dev/null) && [[ "$khz" =~ ^[0-9]+$ ]]; then
        cur_mhz=$((khz / 1000))
    fi

    local governors=unknown gov_list
    gov_list=$(cat "${root}"/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor \
        2>/dev/null | sort -u | paste -sd, -)
    [[ -n "$gov_list" ]] && governors="$gov_list"

    # RAPL package power limit (long_term constraint, fallback constraint_0) in watts.
    local rapl_packages=0 limits="" domain name idx limit_uw limit_w
    for domain in "${root}"/sys/class/powercap/intel-rapl:*; do
        [[ -d "$domain" ]] || continue
        [[ "$domain" == *:*:* ]] && continue  # skip sub-domains (dram, core)
        name=$(cat "${domain}/name" 2>/dev/null) || continue
        [[ "$name" == package* ]] || continue
        rapl_packages=$((rapl_packages + 1))
        limit_uw=""
        for idx in 0 1 2; do
            [[ -r "${domain}/constraint_${idx}_name" ]] || continue
            if [[ "$(cat "${domain}/constraint_${idx}_name" 2>/dev/null)" == long_term ]]; then
                limit_uw=$(cat "${domain}/constraint_${idx}_power_limit_uw" 2>/dev/null)
                break
            fi
        done
        [[ -z "$limit_uw" ]] \
            && limit_uw=$(cat "${domain}/constraint_0_power_limit_uw" 2>/dev/null)
        if [[ "$limit_uw" =~ ^[0-9]+$ ]]; then
            limit_w=$((limit_uw / 1000000))
            case ",${limits}," in
                *",${limit_w},"*) ;;
                *) limits="${limits:+${limits},}${limit_w}" ;;
            esac
        fi
    done
    [[ -n "$limits" ]] || limits=unknown

    echo "WORKER_CPU_MODEL=${model}"
    echo "WORKER_CPU_SOCKETS=${sockets}"
    echo "WORKER_CPU_CORES_PER_SOCKET=${cores_per_socket}"
    echo "WORKER_CPU_THREADS=${threads}"
    echo "WORKER_CPU_THREADS_PER_CORE=${threads_per_core}"
    echo "WORKER_CPU_BASE_MHZ=${base_mhz}"
    echo "WORKER_CPU_MAX_MHZ=${max_mhz}"
    echo "WORKER_CPU_CUR_MHZ=${cur_mhz}"
    echo "WORKER_CPU_GOVERNOR=${governors}"
    echo "WORKER_CPU_RAPL_PACKAGES=${rapl_packages}"
    echo "WORKER_CPU_PACKAGE_POWER_LIMIT_W=${limits}"
}
CPU_INVENTORY_FACTS=$(collect_cpu_inventory)
printf '%s\n' "$CPU_INVENTORY_FACTS"

# --- Memory inventory (DIMM count, speed, effective bandwidth ceiling) ---
collect_memory_inventory() {
    local sockets="${1:-}"
    local threads="${2:-}"
    local root="${CLUSTERMAX_AUDIT_ROOT:-}"
    local dimms=unknown sizes=unknown types=unknown
    local rated=unknown configured=unknown mem_source=unknown

    local dmi=""
    if command -v dmidecode >/dev/null 2>&1; then
        dmi=$(dmidecode -t 17 2>/dev/null) || dmi=""
        if [[ -z "$dmi" ]] && sudo -n true 2>/dev/null; then
            dmi=$(sudo -n dmidecode -t 17 2>/dev/null) || dmi=""
        fi
    fi
    if [[ -n "$dmi" ]]; then
        # Exclude empty slots and Flash/ROM entries; dmidecode 3.1 renamed Configured Clock Speed.
        local devices
        devices=$(printf '%s\n' "$dmi" | awk '
            function flush() {
                if (indev && gb != "" && \
                    type !~ /^(Flash|ROM|EEPROM|EPROM|FEPROM|NVRAM|CMOS)$/)
                    print gb "|" type "|" rated "|" conf
                indev = 0
            }
            /^Memory Device$/ {
                flush(); indev = 1; gb = ""; type = ""; rated = ""; conf = ""
                next
            }
            /^Handle / { flush(); next }
            indev && /^[ \t]+Size: [0-9]+ MB$/ { gb = $2 / 1024 }
            indev && /^[ \t]+Size: [0-9]+ GB$/ { gb = $2 }
            indev && /^[ \t]+Size: [0-9]+ TB$/ { gb = $2 * 1024 }
            indev && /^[ \t]+Type: / { type = $2 }
            indev && /^[ \t]+Speed: [0-9]/ { rated = $2 }
            indev && /^[ \t]+Configured (Memory|Clock) Speed: [0-9]/ {
                conf = $(NF - 1)
            }
            END { flush() }')
    fi
    if [[ -n "${devices:-}" ]]; then
        local dimm_count size_list type_list rated_list conf_list
        dimm_count=$(printf '%s\n' "$devices" | awk 'NF { n++ } END { print n + 0 }')
        size_list=$(printf '%s\n' "$devices" | cut -d'|' -f1 \
            | sort -un | paste -sd, -)
        type_list=$(printf '%s\n' "$devices" | cut -d'|' -f2 \
            | awk 'length && $0 != "Unknown" && $0 != "Other" && $0 != "None"' \
            | sort -u | paste -sd, -)
        rated_list=$(printf '%s\n' "$devices" | cut -d'|' -f3 \
            | awk '/^[0-9]+$/' | sort -un | paste -sd, -)
        conf_list=$(printf '%s\n' "$devices" | cut -d'|' -f4 \
            | awk '/^[0-9]+$/' | sort -un | paste -sd, -)
        if [[ "$dimm_count" =~ ^[0-9]+$ && "$dimm_count" -gt 0 ]]; then
            dimms="$dimm_count"
            mem_source=dmidecode
            [[ -n "$size_list" ]] && sizes="$size_list"
            [[ -n "$type_list" ]] && types="$type_list"
            [[ -n "$rated_list" ]] && rated="$rated_list"
            [[ -n "$conf_list" ]] && configured="$conf_list"
        fi
    fi

    # Rootless EDAC fallback (count/size/type only, no speed).
    if [[ "$dimms" == unknown ]]; then
        local edac_count=0 edac_sizes="" edac_types="" d size_mb gb mem_type
        for d in "${root}"/sys/devices/system/edac/mc/mc*/dimm*; do
            [[ -d "$d" ]] || continue
            size_mb=$(cat "${d}/size" 2>/dev/null)
            [[ "$size_mb" =~ ^[0-9]+$ && "$size_mb" -gt 0 ]] || continue
            edac_count=$((edac_count + 1))
            gb=$((size_mb / 1024))
            case ",${edac_sizes}," in
                *",${gb},"*) ;;
                *) edac_sizes="${edac_sizes:+${edac_sizes},}${gb}" ;;
            esac
            mem_type=$(cat "${d}/dimm_mem_type" 2>/dev/null)
            if [[ -n "$mem_type" && "$mem_type" != Unknown ]]; then
                case ",${edac_types}," in
                    *",${mem_type},"*) ;;
                    *) edac_types="${edac_types:+${edac_types},}${mem_type}" ;;
                esac
            fi
        done
        if [[ "$edac_count" -gt 0 ]]; then
            dimms="$edac_count"
            mem_source=edac
            [[ -n "$edac_sizes" ]] && sizes="$edac_sizes"
            [[ -n "$edac_types" ]] && types="$edac_types"
        fi
    fi

    # Effective bandwidth: DIMMs * min_configured MT/s * 8 B / 1000, per socket and per thread.
    local bw=unknown bw_core=unknown
    local min_configured="${configured%%,*}"
    if [[ "$dimms" =~ ^[0-9]+$ && "$min_configured" =~ ^[0-9]+$ ]]; then
        if [[ "$sockets" =~ ^[0-9]+$ && "$sockets" -gt 0 ]]; then
            bw=$(awk -v d="$dimms" -v s="$sockets" -v m="$min_configured" \
                'BEGIN { printf "%.1f", d * m * 8 / 1000 / s }')
        fi
        if [[ "$threads" =~ ^[0-9]+$ && "$threads" -gt 0 ]]; then
            bw_core=$(awk -v d="$dimms" -v t="$threads" -v m="$min_configured" \
                'BEGIN { printf "%.2f", d * m * 8 / 1000 / t }')
        fi
    fi

    echo "WORKER_MEM_DIMMS=${dimms}"
    echo "WORKER_MEM_DIMM_SIZES_GB=${sizes}"
    echo "WORKER_MEM_TYPES=${types}"
    echo "WORKER_MEM_RATED_SPEED_MTS=${rated}"
    echo "WORKER_MEM_CONFIGURED_SPEED_MTS=${configured}"
    echo "WORKER_MEM_BW_PER_SOCKET_GBS=${bw}"
    echo "WORKER_MEM_BW_PER_CORE_GBS=${bw_core}"
    echo "WORKER_MEM_SOURCE=${mem_source}"
}
collect_memory_inventory \
    "$(printf '%s\n' "$CPU_INVENTORY_FACTS" | sed -n 's/^WORKER_CPU_SOCKETS=//p')" \
    "$(printf '%s\n' "$CPU_INVENTORY_FACTS" | sed -n 's/^WORKER_CPU_THREADS=//p')"
fi

# Detect when a newer kernel package is installed than the running kernel (reboot pending).
WORKER_GUEST_KERNEL_RUNNING=$(uname -r 2>/dev/null || echo unknown)
WORKER_GUEST_KERNEL_NEWEST_INSTALLED=unknown
WORKER_GUEST_KERNEL_NEWER_INSTALLED=false
WORKER_GUEST_REBOOT_REQUIRED=false
WORKER_GUEST_KERNEL_FLAVOR=$(printf '%s\n' "$WORKER_GUEST_KERNEL_RUNNING" \
    | sed -E 's/^[0-9]+(\.[0-9]+)*-[0-9]+-//')
if [[ -e /var/run/reboot-required ]]; then
    WORKER_GUEST_REBOOT_REQUIRED=true
fi
if command -v dpkg-query >/dev/null 2>&1; then
    WORKER_GUEST_KERNEL_NEWEST_INSTALLED=$(
        # Second char of Status-Abbrev is package state ("i" matches both "ii" and held "hi").
        dpkg-query -W -f='${db:Status-Abbrev} ${Package}\n' 'linux-image-[0-9]*' 2>/dev/null \
            | awk -v suffix="-${WORKER_GUEST_KERNEL_FLAVOR}" \
                'substr($1, 2, 1) == "i" && index($2, suffix) == length($2) - length(suffix) + 1 {
                    sub(/^linux-image-/, "", $2); print $2
                }' \
            | sort -V | tail -1
    )
    [[ -z "$WORKER_GUEST_KERNEL_NEWEST_INSTALLED" ]] \
        && WORKER_GUEST_KERNEL_NEWEST_INSTALLED=unknown
elif command -v rpm >/dev/null 2>&1; then
    WORKER_GUEST_KERNEL_NEWEST_INSTALLED=$(
        rpm -q --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n' kernel-core kernel 2>/dev/null \
            | grep -v '^package ' | sort -V | tail -1
    )
    [[ -z "$WORKER_GUEST_KERNEL_NEWEST_INSTALLED" ]] \
        && WORKER_GUEST_KERNEL_NEWEST_INSTALLED=unknown
fi
if [[ "$WORKER_GUEST_KERNEL_RUNNING" != unknown \
        && "$WORKER_GUEST_KERNEL_NEWEST_INSTALLED" != unknown \
        && "$WORKER_GUEST_KERNEL_RUNNING" != "$WORKER_GUEST_KERNEL_NEWEST_INSTALLED" ]]; then
    WORKER_GUEST_KERNEL_OLDEST=$(
        printf '%s\n%s\n' "$WORKER_GUEST_KERNEL_RUNNING" \
            "$WORKER_GUEST_KERNEL_NEWEST_INSTALLED" | sort -V | head -1
    )
    if [[ "$WORKER_GUEST_KERNEL_OLDEST" == "$WORKER_GUEST_KERNEL_RUNNING" ]]; then
        WORKER_GUEST_KERNEL_NEWER_INSTALLED=true
    fi
fi
echo "WORKER_GUEST_KERNEL_RUNNING=${WORKER_GUEST_KERNEL_RUNNING}"
# Bad Epoll identity evidence. Read-only /proc and dpkg facts.
WORKER_BAD_EPOLL_SIGNATURE=$(cat "${CLUSTERMAX_AUDIT_ROOT:-}/proc/version_signature" 2>/dev/null || echo unknown)
WORKER_BAD_EPOLL_PACKAGE=unknown
if command -v dpkg-query >/dev/null 2>&1; then
    WORKER_BAD_EPOLL_PACKAGE=$(dpkg-query -W \
        -f='${db:Status-Abbrev}|${source:Package}|${source:Version}' \
        "linux-image-${WORKER_GUEST_KERNEL_RUNNING}" 2>/dev/null) \
        || WORKER_BAD_EPOLL_PACKAGE=unknown
fi
WORKER_BAD_EPOLL_LIVEPATCH=unknown
bad_epoll_livepatch_dir="${CLUSTERMAX_AUDIT_ROOT:-}/sys/kernel/livepatch"
if [[ -d "$bad_epoll_livepatch_dir" && -r "$bad_epoll_livepatch_dir" && -x "$bad_epoll_livepatch_dir" ]]; then
    WORKER_BAD_EPOLL_LIVEPATCH=none
    for bad_epoll_patch in "$bad_epoll_livepatch_dir"/*; do
        [[ -e "$bad_epoll_patch" ]] || continue
        bad_epoll_enabled=$(cat "$bad_epoll_patch/enabled" 2>/dev/null || echo unknown)
        if [[ "$bad_epoll_enabled" == 1 ]]; then
            WORKER_BAD_EPOLL_LIVEPATCH=active
            break
        elif [[ "$bad_epoll_enabled" != 0 ]]; then
            WORKER_BAD_EPOLL_LIVEPATCH=unknown
        fi
    done
fi
echo "WORKER_BAD_EPOLL_SIGNATURE=${WORKER_BAD_EPOLL_SIGNATURE}"
echo "WORKER_BAD_EPOLL_PACKAGE=${WORKER_BAD_EPOLL_PACKAGE}"
echo "WORKER_BAD_EPOLL_LIVEPATCH=${WORKER_BAD_EPOLL_LIVEPATCH}"
# End Bad Epoll identity evidence.
echo "WORKER_GUEST_KERNEL_NEWEST_INSTALLED=${WORKER_GUEST_KERNEL_NEWEST_INSTALLED}"
echo "WORKER_GUEST_KERNEL_NEWER_INSTALLED=${WORKER_GUEST_KERNEL_NEWER_INSTALLED}"
echo "WORKER_GUEST_REBOOT_REQUIRED=${WORKER_GUEST_REBOOT_REQUIRED}"


# Ubuntu's CVE-2026-46300 (Fragnesia) Noble 6.8 fixed package carries a minimum
# kernel ABI from env or minimum_versions.py; unresolved stays "unknown".
WORKER_FRAGNESIA_ABI_FLOOR="${CLUSTERMAX_FRAGNESIA_ABI_MINIMUM:-}"
if [[ ! "$WORKER_FRAGNESIA_ABI_FLOOR" =~ ^[0-9]+$ ]]; then
    WORKER_FRAGNESIA_ABI_FLOOR=""
    fragnesia_check_dir=""
    if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
        fragnesia_check_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd) \
            || fragnesia_check_dir=""
    fi
    fragnesia_readers=()
    [[ -n "$fragnesia_check_dir" ]] \
        && fragnesia_readers+=("$fragnesia_check_dir/minimum_versions.py")
    [[ -n "${CLUSTERMAX_MINIMUM_VERSIONS_READER:-}" ]] \
        && fragnesia_readers+=("$CLUSTERMAX_MINIMUM_VERSIONS_READER")
    if command -v python3 >/dev/null 2>&1; then
        for fragnesia_reader in "${fragnesia_readers[@]}"; do
            [[ -f "$fragnesia_reader" ]] || continue
            WORKER_FRAGNESIA_ABI_FLOOR=$(python3 "$fragnesia_reader" \
                --get components.ubuntuNoble.packages.linuxFragnesia.abi 2>/dev/null) \
                || WORKER_FRAGNESIA_ABI_FLOOR=""
            [[ -n "$WORKER_FRAGNESIA_ABI_FLOOR" ]] && break
        done
    fi
fi
[[ "$WORKER_FRAGNESIA_ABI_FLOOR" =~ ^[0-9]+$ ]] || WORKER_FRAGNESIA_ABI_FLOOR=unknown

WORKER_FRAGNESIA_ABI=unknown
WORKER_FRAGNESIA_STATUS=not-applicable
if [[ "${ID:-unknown}" == ubuntu && "${VERSION_ID:-unknown}" == 24.04 \
        && "$WORKER_GUEST_KERNEL_RUNNING" == 6.8.* ]]; then
    WORKER_FRAGNESIA_ABI=$(printf '%s\n' "$WORKER_GUEST_KERNEL_RUNNING" \
        | sed -nE 's/^6\.8\.0-([0-9]+).*/\1/p')
    [[ -n "$WORKER_FRAGNESIA_ABI" ]] || WORKER_FRAGNESIA_ABI=unknown
    WORKER_FRAGNESIA_STATUS=unknown
    if [[ "$WORKER_FRAGNESIA_ABI" =~ ^[0-9]+$ \
            && "$WORKER_FRAGNESIA_ABI_FLOOR" =~ ^[0-9]+$ ]]; then
        if (( WORKER_FRAGNESIA_ABI >= WORKER_FRAGNESIA_ABI_FLOOR )); then
            WORKER_FRAGNESIA_STATUS=pass
        else
            WORKER_FRAGNESIA_STATUS=fail
        fi
    fi
fi
echo "WORKER_FRAGNESIA_ABI=${WORKER_FRAGNESIA_ABI}"
echo "WORKER_FRAGNESIA_ABI_FLOOR=${WORKER_FRAGNESIA_ABI_FLOOR}"
echo "WORKER_FRAGNESIA_STATUS=${WORKER_FRAGNESIA_STATUS}"

# The package-wide Ubuntu Noble kernel floor is derived from every matching
# Canonical USN and graded separately from named CVE checks above.
WORKER_UBUNTU_KERNEL_ABI_FLOOR="${CLUSTERMAX_UBUNTU_KERNEL_ABI_MINIMUM:-}"
if [[ ! "$WORKER_UBUNTU_KERNEL_ABI_FLOOR" =~ ^[0-9]+$ ]]; then
    WORKER_UBUNTU_KERNEL_ABI_FLOOR=""
    ubuntu_kernel_check_dir=""
    if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
        ubuntu_kernel_check_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd) \
            || ubuntu_kernel_check_dir=""
    fi
    ubuntu_kernel_readers=()
    [[ -n "$ubuntu_kernel_check_dir" ]] \
        && ubuntu_kernel_readers+=("$ubuntu_kernel_check_dir/minimum_versions.py")
    [[ -n "${CLUSTERMAX_MINIMUM_VERSIONS_READER:-}" ]] \
        && ubuntu_kernel_readers+=("$CLUSTERMAX_MINIMUM_VERSIONS_READER")
    if command -v python3 >/dev/null 2>&1; then
        for ubuntu_kernel_reader in "${ubuntu_kernel_readers[@]}"; do
            [[ -f "$ubuntu_kernel_reader" ]] || continue
            WORKER_UBUNTU_KERNEL_ABI_FLOOR=$(python3 "$ubuntu_kernel_reader" \
                --get components.ubuntuNoble.packages.linux.abi 2>/dev/null) \
                || WORKER_UBUNTU_KERNEL_ABI_FLOOR=""
            [[ -n "$WORKER_UBUNTU_KERNEL_ABI_FLOOR" ]] && break
        done
    fi
fi
[[ "$WORKER_UBUNTU_KERNEL_ABI_FLOOR" =~ ^[0-9]+$ ]] \
    || WORKER_UBUNTU_KERNEL_ABI_FLOOR=unknown

WORKER_UBUNTU_KERNEL_ABI=unknown
WORKER_UBUNTU_KERNEL_MINIMUM_STATUS=not-applicable
if [[ "${ID:-unknown}" == ubuntu && "${VERSION_ID:-unknown}" == 24.04 ]]; then
    WORKER_UBUNTU_KERNEL_MINIMUM_STATUS=unknown
    if [[ "$WORKER_GUEST_KERNEL_RUNNING" == 6.8.* ]]; then
        WORKER_UBUNTU_KERNEL_ABI=$(printf '%s\n' "$WORKER_GUEST_KERNEL_RUNNING" \
            | sed -nE 's/^6\.8\.0-([0-9]+).*/\1/p')
        [[ -n "$WORKER_UBUNTU_KERNEL_ABI" ]] || WORKER_UBUNTU_KERNEL_ABI=unknown
        if [[ "$WORKER_UBUNTU_KERNEL_ABI" =~ ^[0-9]+$ \
                && "$WORKER_UBUNTU_KERNEL_ABI_FLOOR" =~ ^[0-9]+$ ]]; then
            if (( WORKER_UBUNTU_KERNEL_ABI >= WORKER_UBUNTU_KERNEL_ABI_FLOOR )); then
                WORKER_UBUNTU_KERNEL_MINIMUM_STATUS=pass
            else
                WORKER_UBUNTU_KERNEL_MINIMUM_STATUS=fail
            fi
        fi
    fi
fi
echo "WORKER_UBUNTU_KERNEL_ABI=${WORKER_UBUNTU_KERNEL_ABI}"
echo "WORKER_UBUNTU_KERNEL_ABI_FLOOR=${WORKER_UBUNTU_KERNEL_ABI_FLOOR}"
echo "WORKER_UBUNTU_KERNEL_MINIMUM_STATUS=${WORKER_UBUNTU_KERNEL_MINIMUM_STATUS}"

# --- Hypervisor security bulletins (read-only, never triggers a PoC) ---
# Missing systemd-detect-virt or unreadable signals stay "unknown" (never bare-metal "none").
# /proc/cpuinfo hypervisor flag proves guest when present, proves nothing when absent.
VIRT_AUDIT_ROOT="${CLUSTERMAX_AUDIT_ROOT:-}"
WORKER_VIRT_TYPE=unknown
WORKER_VIRT_GUEST=unknown
WORKER_VIRT_DETECTION=none
if command -v systemd-detect-virt >/dev/null 2>&1; then
    # --vm classifies the machine/VM rather than a container cgroup.
    virt_reading=$(systemd-detect-virt --vm 2>/dev/null)
    virt_rc=$?
    virt_reading="${virt_reading//[[:space:]]/}"
    if [[ "$virt_rc" -eq 0 && -n "$virt_reading" && "$virt_reading" != none ]]; then
        WORKER_VIRT_TYPE="$virt_reading"
        WORKER_VIRT_GUEST=true
        WORKER_VIRT_DETECTION=systemd-detect-virt
    elif [[ "$virt_reading" == none && ( "$virt_rc" -eq 0 || "$virt_rc" -eq 1 ) ]]; then
        WORKER_VIRT_TYPE=none
        WORKER_VIRT_GUEST=false
        WORKER_VIRT_DETECTION=systemd-detect-virt
    fi
fi
if [[ "$WORKER_VIRT_GUEST" == unknown ]] && grep -qm1 -E \
        '(^|[[:space:]])hypervisor([[:space:]]|$)' \
        "${VIRT_AUDIT_ROOT}/proc/cpuinfo" 2>/dev/null; then
    WORKER_VIRT_GUEST=true
    WORKER_VIRT_DETECTION=cpuinfo-hypervisor
fi

virt_kvm_scope=no
case "$WORKER_VIRT_TYPE" in
    kvm|qemu) virt_kvm_scope=yes ;;
    unknown)  virt_kvm_scope=unknown ;;
esac

WORKER_QEMU_MACHINE=unknown
if command -v dmidecode >/dev/null 2>&1; then
    if [[ "$(id -u)" -eq 0 ]]; then
        WORKER_QEMU_MACHINE=$(dmidecode -s system-version 2>/dev/null || echo unknown)
    elif sudo -n true 2>/dev/null; then
        WORKER_QEMU_MACHINE=$(sudo -n dmidecode -s system-version 2>/dev/null || echo unknown)
    fi
fi
[[ -z "$WORKER_QEMU_MACHINE" ]] && WORKER_QEMU_MACHINE=unknown

WORKER_NESTED_CPU_EXPOSED=false
grep -qm1 -E '(^|[[:space:]])(svm|vmx)([[:space:]]|$)' \
    "${VIRT_AUDIT_ROOT}/proc/cpuinfo" 2>/dev/null \
    && WORKER_NESTED_CPU_EXPOSED=true
WORKER_KVM_DEVICE=false
[[ -e "${VIRT_AUDIT_ROOT}/dev/kvm" ]] && WORKER_KVM_DEVICE=true
WORKER_NESTED_MODULE=none
WORKER_NESTED_ENABLED=unknown
for kvm_mod in kvm_amd kvm_intel; do
    nested_file="${VIRT_AUDIT_ROOT}/sys/module/${kvm_mod}/parameters/nested"
    if [[ -r "$nested_file" ]]; then
        WORKER_NESTED_MODULE="$kvm_mod"
        nested_value=$(cat "$nested_file" 2>/dev/null || echo unknown)
        case "$nested_value" in
            1|Y|y) WORKER_NESTED_ENABLED=true ;;
            0|N|n) WORKER_NESTED_ENABLED=false ;;
            *) WORKER_NESTED_ENABLED=unknown ;;
        esac
        break
    fi
done
WORKER_JANUSCAPE_EXPOSED=false
WORKER_JANUSCAPE_STATUS=not-exposed
if [[ "$virt_kvm_scope" == yes ]] \
        && [[ "$WORKER_NESTED_CPU_EXPOSED" == true ]] \
        && [[ "$WORKER_KVM_DEVICE" == true ]] \
        && [[ "$WORKER_NESTED_ENABLED" == true ]]; then
    WORKER_JANUSCAPE_EXPOSED=true
    WORKER_JANUSCAPE_STATUS=host-patch-required
elif [[ "$virt_kvm_scope" != no ]] \
        && [[ "$WORKER_NESTED_CPU_EXPOSED" == true ]] \
        && [[ "$WORKER_KVM_DEVICE" == true ]] \
        && [[ "$WORKER_NESTED_ENABLED" != false ]]; then
    WORKER_JANUSCAPE_EXPOSED=unknown
    WORKER_JANUSCAPE_STATUS=unknown
fi

WORKER_VIRTIO_SERIAL=false
[[ -e "${VIRT_AUDIT_ROOT}/dev/virtio-ports/org.qemu.guest_agent.0" ]] \
    && WORKER_VIRTIO_SERIAL=true
WORKER_QEMU_CVE_2024_3446_STATUS=not-applicable
if [[ "$virt_kvm_scope" == yes && "$WORKER_VIRTIO_SERIAL" == true ]]; then
    WORKER_QEMU_CVE_2024_3446_STATUS=host-version-required
elif [[ "$virt_kvm_scope" == unknown ]]; then
    WORKER_QEMU_CVE_2024_3446_STATUS=unknown
fi
WORKER_VMSCAPE_STATUS=not-applicable
if [[ "$virt_kvm_scope" == yes ]] && [[ "$(uname -m)" == x86_64 ]]; then
    WORKER_VMSCAPE_STATUS=host-mitigation-required
elif [[ "$virt_kvm_scope" == unknown ]] && [[ "$(uname -m)" == x86_64 ]]; then
    WORKER_VMSCAPE_STATUS=unknown
fi
WORKER_IOMMU_GROUPS=0
if [[ -d /sys/kernel/iommu_groups ]]; then
    WORKER_IOMMU_GROUPS=$(find -L /sys/kernel/iommu_groups -mindepth 1 -maxdepth 1 -type d 2>/dev/null | wc -l | tr -d '[:space:]')
fi

echo "WORKER_VIRT_TYPE=${WORKER_VIRT_TYPE}"
echo "WORKER_VIRT_GUEST=${WORKER_VIRT_GUEST}"
echo "WORKER_VIRT_DETECTION=${WORKER_VIRT_DETECTION}"
echo "WORKER_QEMU_MACHINE=${WORKER_QEMU_MACHINE}"
echo "WORKER_NESTED_CPU_EXPOSED=${WORKER_NESTED_CPU_EXPOSED}"
echo "WORKER_KVM_DEVICE=${WORKER_KVM_DEVICE}"
echo "WORKER_NESTED_MODULE=${WORKER_NESTED_MODULE}"
echo "WORKER_NESTED_ENABLED=${WORKER_NESTED_ENABLED}"

# CPU vendor and AMD KVM module facts for the CVE-2026-99312 host kernel check.
# Keep this function identical to the one in pwnescape-host-facts.sh.
# tests/audit/test_kvm_svm.py compares the two definitions.
collect_kvm_svm_facts() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}" cpu=unknown loaded=unknown
    cpu=$(awk -F ': *' '/^vendor_id[[:space:]]*:/ { print $2; exit }' \
        "${root}/proc/cpuinfo" 2>/dev/null) || cpu=unknown
    if [[ -d "${root}/sys/module/kvm_amd" ]]; then
        loaded=true
    elif [[ -r "${root}/sys/module" && -x "${root}/sys/module" \
        && -r "${root}/dev" && -x "${root}/dev" \
        && ! -e "${root}/dev/kvm" && ! -L "${root}/dev/kvm" ]]; then
        loaded=false
    fi
    printf 'WORKER_CPU_VENDOR=%s\n' "${cpu:-unknown}"
    printf 'WORKER_KVM_AMD_LOADED=%s\n' "$loaded"
}
collect_kvm_svm_facts

echo "WORKER_JANUSCAPE_EXPOSED=${WORKER_JANUSCAPE_EXPOSED}"
echo "WORKER_JANUSCAPE_STATUS=${WORKER_JANUSCAPE_STATUS}"
echo "WORKER_VIRTIO_SERIAL=${WORKER_VIRTIO_SERIAL}"
echo "WORKER_QEMU_CVE_2024_3446_STATUS=${WORKER_QEMU_CVE_2024_3446_STATUS}"
echo "WORKER_VMSCAPE_STATUS=${WORKER_VMSCAPE_STATUS}"
echo "WORKER_IOMMU_GROUPS=${WORKER_IOMMU_GROUPS}"
# Direct host PCI assignment evidence. Guest observations cannot attest the
# provider's IOMMU, and a missing/unreadable sysfs tree never means no VFIO.
WORKER_PCIE_SCAN_COMPLETE=false
WORKER_PCIE_VFIO_DEVICES=0
WORKER_PCIE_UNSAFE_GROUPS=0
pcie_root="${CLUSTERMAX_AUDIT_ROOT:-}/sys/bus/pci/devices"
if [[ -d "$pcie_root" && -r "$pcie_root" && -x "$pcie_root" ]]; then
    WORKER_PCIE_SCAN_COMPLETE=true
    pcie_seen=0
    for pcie_dev in "$pcie_root"/*; do
        [[ -d "$pcie_dev" ]] || continue
        pcie_seen=$((pcie_seen + 1))
        [[ -r "$pcie_dev/vendor" && -r "$pcie_dev/device" ]] \
            || WORKER_PCIE_SCAN_COMPLETE=false
        pcie_driver=$(readlink "$pcie_dev/driver" 2>/dev/null || true)
        [[ "${pcie_driver##*/}" == vfio-pci ]] || continue
        WORKER_PCIE_VFIO_DEVICES=$((WORKER_PCIE_VFIO_DEVICES + 1))
        if [[ ! -d "$pcie_dev/iommu_group/devices" ]]; then
            WORKER_PCIE_UNSAFE_GROUPS=$((WORKER_PCIE_UNSAFE_GROUPS + 1))
            continue
        fi
        for group_peer in "$pcie_dev/iommu_group/devices"/*; do
            peer_driver=$(readlink "$group_peer/driver" 2>/dev/null || true)
            if [[ -n "$peer_driver" && "${peer_driver##*/}" != vfio-pci ]]; then
                WORKER_PCIE_UNSAFE_GROUPS=$((WORKER_PCIE_UNSAFE_GROUPS + 1))
                break
            fi
        done
    done
    (( pcie_seen > 0 )) || WORKER_PCIE_SCAN_COMPLETE=false
fi
echo "WORKER_PCIE_SCAN_COMPLETE=$WORKER_PCIE_SCAN_COMPLETE"
echo "WORKER_PCIE_VFIO_DEVICES=$WORKER_PCIE_VFIO_DEVICES"
echo "WORKER_PCIE_UNSAFE_GROUPS=$WORKER_PCIE_UNSAFE_GROUPS"

# PwnEscape facts are passive observations. No device is opened, no network
# setting is changed, and absence of a device never proves this CVE is fixed.
collect_pwnescape_facts() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}"
    local livepatch=unknown tun=unknown virtio=unknown userns=unknown
    local entry enabled running package=unknown signature=unknown
    running=$(uname -r 2>/dev/null) || running=unknown
    signature=$(cat "${root}/proc/version_signature" 2>/dev/null) || signature=unknown
    if command -v dpkg-query >/dev/null 2>&1; then
        package=$(dpkg-query -W \
            -f='${db:Status-Abbrev}|${source:Package}|${source:Version}' \
            "linux-image-${running}" 2>/dev/null) || package=unknown
    fi
    if [[ -d "${root}/sys/kernel/livepatch" && -r "${root}/sys/kernel/livepatch" \
          && -x "${root}/sys/kernel/livepatch" ]]; then
        livepatch=none
        for entry in "${root}"/sys/kernel/livepatch/*; do
            [[ -e "$entry" ]] || continue
            enabled=$(cat "$entry/enabled" 2>/dev/null) || enabled=unknown
            if [[ "$enabled" != 0 ]]; then
                livepatch=active-or-unreadable
            fi
        done
    elif [[ -d "${root}/sys/kernel" && -r "${root}/sys/kernel" \
            && -x "${root}/sys/kernel" && ! -e "${root}/sys/kernel/livepatch" \
            && ! -L "${root}/sys/kernel/livepatch" ]]; then
        livepatch=not-supported
    fi
    if [[ -d "${root}/dev/net" && -r "${root}/dev/net" && -x "${root}/dev/net" ]]; then
        tun=false
        [[ -c "${root}/dev/net/tun" ]] && tun=true
    fi
    if [[ -r "${root}/sys/class/net" && -x "${root}/sys/class/net" ]]; then
        virtio=false
        for entry in "${root}"/sys/class/net/*/device/driver; do
            [[ -L "$entry" ]] || continue
            [[ "$(readlink "$entry" 2>/dev/null)" == */virtio_net ]] && virtio=true
        done
    fi
    userns=$(cat "${root}/proc/sys/user/max_user_namespaces" 2>/dev/null) || userns=unknown
    [[ "$userns" =~ ^[0-9]+$ ]] || userns=unknown
    printf 'WORKER_PWNESCAPE_LIVEPATCH=%s\n' "$livepatch"
    printf 'WORKER_PWNESCAPE_SIGNATURE=%s\n' "$signature"
    printf 'WORKER_PWNESCAPE_PACKAGE=%s\n' "$package"
    printf 'WORKER_PWNESCAPE_TUN_PRESENT=%s\n' "$tun"
    printf 'WORKER_PWNESCAPE_VIRTIO_NET=%s\n' "$virtio"
    printf 'WORKER_PWNESCAPE_USERNS_MAX=%s\n' "$userns"
}
collect_pwnescape_facts

# Keep identical to pwnescape-host-facts.sh (tested by test_pwnescape.py).
collect_kernel_identity_facts() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}"
    local running flavor="" abi="" distribution=unknown signature=unknown
    local source_package=unknown image_package row=""
    running=$(uname -r 2>/dev/null) || running=unknown
    [[ -n "$running" ]] || running=unknown
    if [[ "$running" =~ ^[0-9]+(\.[0-9]+)*\-([0-9]+)\-(.+)$ ]]; then
        abi="${BASH_REMATCH[2]}"
        flavor="${BASH_REMATCH[3]}"
    fi
    if [[ -r "${root}/etc/os-release" ]]; then
        distribution=$(
            awk -F= '
                $1 == "ID" { id = $2 }
                $1 == "VERSION_ID" { version = $2 }
                END {
                    gsub(/"/, "", id); gsub(/"/, "", version)
                    if (id == "" && version == "") print "unknown"
                    else print id " " version
                }
            ' "${root}/etc/os-release" 2>/dev/null
        ) || distribution=unknown
        [[ -n "$distribution" ]] || distribution=unknown
    fi
    if [[ -r "${root}/proc/version_signature" ]]; then
        signature=$(cat "${root}/proc/version_signature" 2>/dev/null) || signature=unknown
    fi
    [[ -n "$signature" ]] || signature=unknown
    image_package="linux-image-${running}"
    if command -v dpkg-query >/dev/null 2>&1; then
        row=$(dpkg-query -W -f='${Source} ${Version}' "$image_package" 2>/dev/null) || row=""
    fi
    [[ -n "$row" ]] && source_package="$row"
    printf 'WORKER_KERNEL_DISTRIBUTION=%s\n' "$distribution"
    printf 'WORKER_KERNEL_VERSION_SIGNATURE=%s\n' "$signature"
    printf 'WORKER_KERNEL_FLAVOR=%s\n' "${flavor:-unknown}"
    printf 'WORKER_KERNEL_ABI=%s\n' "${abi:-unknown}"
    printf 'WORKER_KERNEL_SOURCE_PACKAGE=%s\n' "$source_package"
}
collect_kernel_identity_facts

collect_sctp_sendall_facts() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}"
    local livepatch=unknown sctp=unknown userns=unknown
    local entry enabled
    if [[ -d "${root}/sys/kernel/livepatch" && -r "${root}/sys/kernel/livepatch" \
          && -x "${root}/sys/kernel/livepatch" ]]; then
        livepatch=none
        for entry in "${root}"/sys/kernel/livepatch/*; do
            [[ -e "$entry" ]] || continue
            enabled=$(cat "$entry/enabled" 2>/dev/null) || enabled=unknown
            if [[ "$enabled" != 0 ]]; then
                livepatch=active-or-unreadable
            fi
        done
    elif [[ -d "${root}/sys/kernel" && -r "${root}/sys/kernel" \
            && -x "${root}/sys/kernel" && ! -e "${root}/sys/kernel/livepatch" \
            && ! -L "${root}/sys/kernel/livepatch" ]]; then
        livepatch=not-supported
    fi
    if [[ -d "${root}/sys/module" && -r "${root}/sys/module" && -x "${root}/sys/module" ]]; then
        sctp=false
        [[ -d "${root}/sys/module/sctp" ]] && sctp=true
    fi
    userns=$(cat "${root}/proc/sys/user/max_user_namespaces" 2>/dev/null) || userns=unknown
    [[ "$userns" =~ ^[0-9]+$ ]] || userns=unknown
    printf 'WORKER_SCTP_SENDALL_LIVEPATCH=%s\n' "$livepatch"
    printf 'WORKER_SCTP_SENDALL_SCTP_LOADED=%s\n' "$sctp"
    printf 'WORKER_SCTP_SENDALL_USERNS_MAX=%s\n' "$userns"
}
collect_sctp_sendall_facts

# --- GPU ---
# GPU Operator mounts the driver root separately. The loaded kernel module
# is stronger evidence than a DaemonSet image tag or a node label.
module_driver=$(sed -nE 's/^NVRM version:.*[[:space:]]([0-9]{3}\.[0-9]+\.[0-9]+)[[:space:]].*/\1/p' \
    "${CLUSTERMAX_AUDIT_ROOT:-}/proc/driver/nvidia/version" 2>/dev/null | head -1)
# GPU PCI functions (NVIDIA or AMD display/accelerator class), driver or not.
WORKER_GPU_PCI_COUNT=unknown
if [[ -d "${CLUSTERMAX_AUDIT_ROOT:-}/sys/bus/pci/devices" ]]; then
    WORKER_GPU_PCI_COUNT=0
    for _gpu_pci in "${CLUSTERMAX_AUDIT_ROOT:-}"/sys/bus/pci/devices/*; do
        case "$(cat "$_gpu_pci/vendor" 2>/dev/null):$(cat "$_gpu_pci/class" 2>/dev/null)" in
            0x10de:0x030[02]*|0x1002:0x030[028]*|0x1002:0x12*) WORKER_GPU_PCI_COUNT=$((WORKER_GPU_PCI_COUNT + 1)) ;;
        esac
    done
fi
echo "WORKER_GPU_PCI_COUNT=${WORKER_GPU_PCI_COUNT}"
if command -v nvidia-smi &>/dev/null; then
    echo "WORKER_GPU_MODEL=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | head -1 | tr ' ' '-' || echo unknown)"
    # nvidia-smi prints its errors on stdout; keep only a version-shaped value.
    smi_driver=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1)
    [[ "$smi_driver" =~ ^[0-9]+\.[0-9]+ ]] || smi_driver="$module_driver"
    echo "WORKER_DRIVER_VERSION=${smi_driver:-unknown}"
    echo "WORKER_CUDA_VERSION=$(nvidia-smi 2>/dev/null | grep -oP 'CUDA Version: \K[0-9.]+' || echo unknown)"
    echo "WORKER_GPU_MEMORY=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits 2>/dev/null | head -1 || echo 0)"
    echo "WORKER_GPU_COUNT=$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null | wc -l || echo 0)"
else
    echo "WORKER_GPU_MODEL=no-nvidia-smi"
    echo "WORKER_DRIVER_VERSION=${module_driver:-unknown}"
    echo "WORKER_CUDA_VERSION=unknown"
    echo "WORKER_GPU_MEMORY=0"
    echo "WORKER_GPU_COUNT=0"
fi

WORKER_NVIDIA_MAY_2026_PATCHED=unknown
WORKER_NVLINK_EXPOSED=unknown
WORKER_NVLINK_TOPOLOGY_CHECKED=false
if command -v nvidia-smi >/dev/null 2>&1; then
    nvidia_driver=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader 2>/dev/null | head -1)
    # Compare driver version against branch floors injected via CLUSTERMAX_NVIDIA_BRANCH_FLOORS.
    if [[ "$nvidia_driver" =~ ([0-9]+(\.[0-9]+){0,3}) && -n "${CLUSTERMAX_NVIDIA_BRANCH_FLOORS:-}" ]]; then
        nvidia_version_numbers=${BASH_REMATCH[1]}
        branch=${nvidia_version_numbers%%.*}
        nvidia_min=""
        for entry in $CLUSTERMAX_NVIDIA_BRANCH_FLOORS; do
            if [[ "${entry%%=*}" == "$branch" ]]; then
                nvidia_min=${entry#*=}
            fi
        done
        if [[ -n "$nvidia_min" ]]; then
            version_tuple() {
                local comp
                local IFS="."
                comp=($1)
                printf "%d.%d.%d.%d\n" "$((10#${comp[0]:-0}))" "$((10#${comp[1]:-0}))" "$((10#${comp[2]:-0}))" "$((10#${comp[3]:-0}))"
            }
            nvidia_min_tuple=$(version_tuple "$nvidia_min")
            nvidia_version_tuple=$(version_tuple "$nvidia_version_numbers")
            if [[ "$(printf '%s\n%s\n' "$nvidia_min_tuple" "$nvidia_version_tuple" | sort -V | head -1)" == "$nvidia_min_tuple" ]]; then
                WORKER_NVIDIA_MAY_2026_PATCHED=true
            else
                WORKER_NVIDIA_MAY_2026_PATCHED=false
            fi
        fi
    fi
    # Require a GPU row in the topo matrix before treating NVLink as checked.
    if nvlink_topology=$(nvidia-smi topo -m 2>/dev/null) \
            && grep -qE '^[^[:alnum:]]*GPU[0-9]+[[:space:]]' <<< "$nvlink_topology"; then
        WORKER_NVLINK_TOPOLOGY_CHECKED=true
        WORKER_NVLINK_EXPOSED=false
        if grep -qE '(^|[[:space:]])NV[0-9]+([[:space:]]|$)' <<< "$nvlink_topology"; then
            WORKER_NVLINK_EXPOSED=true
        fi
    fi
fi
echo "WORKER_NVIDIA_MAY_2026_PATCHED=${WORKER_NVIDIA_MAY_2026_PATCHED}"
echo "WORKER_NVLINK_EXPOSED=${WORKER_NVLINK_EXPOSED}"
echo "WORKER_NVLINK_TOPOLOGY_CHECKED=${WORKER_NVLINK_TOPOLOGY_CHECKED}"
# Compare un-namespaced PCI GPU count against nvidia-smi visible count to detect partial GPU allocation.
WORKER_NVLINK_HOST_GPU_COUNT=unknown
WORKER_NVLINK_VISIBLE_GPU_COUNT=unknown
WORKER_NVLINK_ALL_HOST_GPUS_VISIBLE=unknown
if [[ "$WORKER_NVLINK_TOPOLOGY_CHECKED" == true && -d /sys/bus/pci/devices ]]; then
    host_gpus=0
    for pci_dev in /sys/bus/pci/devices/*; do
        [[ "$(cat "$pci_dev/vendor" 2>/dev/null)" == 0x10de ]] || continue
        case "$(cat "$pci_dev/class" 2>/dev/null)" in
            0x0300*|0x0302*) host_gpus=$((host_gpus + 1)) ;;
        esac
    done
    visible_gpus=$(nvidia-smi --query-gpu=pci.bus_id --format=csv,noheader 2>/dev/null | grep -c . || true)
    if [[ "$visible_gpus" =~ ^[0-9]+$ ]] && (( host_gpus > 0 && visible_gpus > 0 )); then
        WORKER_NVLINK_HOST_GPU_COUNT=$host_gpus
        WORKER_NVLINK_VISIBLE_GPU_COUNT=$visible_gpus
        WORKER_NVLINK_ALL_HOST_GPUS_VISIBLE=true
        (( visible_gpus < host_gpus )) && WORKER_NVLINK_ALL_HOST_GPUS_VISIBLE=false
    fi
fi
echo "WORKER_NVLINK_HOST_GPU_COUNT=${WORKER_NVLINK_HOST_GPU_COUNT}"
echo "WORKER_NVLINK_VISIBLE_GPU_COUNT=${WORKER_NVLINK_VISIBLE_GPU_COUNT}"
echo "WORKER_NVLINK_ALL_HOST_GPUS_VISIBLE=${WORKER_NVLINK_ALL_HOST_GPUS_VISIBLE}"

if ! security_checks_only; then
# --- GPUDirect RDMA ---
if scale_out_checks_enabled; then
# Accept either legacy nvidia_peermem or in-tree dma_buf (nvidia-open / driver >= 565).
WORKER_PEERMEM_LEGACY=false
WORKER_NVIDIA_OPEN=false
WORKER_NVIDIA_DMABUF=false

if lsmod 2>/dev/null | grep -q '^nvidia_peermem '; then
    WORKER_PEERMEM_LEGACY=true
fi
if [[ -r /proc/driver/nvidia/version ]] && \
        grep -qi "open kernel" /proc/driver/nvidia/version 2>/dev/null; then
    WORKER_NVIDIA_OPEN=true
fi
if [[ -d /sys/module/nvidia/drivers ]] && \
        find /sys/module/nvidia -maxdepth 4 -name 'dma_buf*' 2>/dev/null | grep -q .; then
    WORKER_NVIDIA_DMABUF=true
fi

echo "WORKER_PEERMEM_LEGACY=${WORKER_PEERMEM_LEGACY}"
echo "WORKER_NVIDIA_OPEN=${WORKER_NVIDIA_OPEN}"
echo "WORKER_NVIDIA_DMABUF=${WORKER_NVIDIA_DMABUF}"
if [[ "${WORKER_PEERMEM_LEGACY}" == "true" \
        || "${WORKER_NVIDIA_OPEN}" == "true" \
        || "${WORKER_NVIDIA_DMABUF}" == "true" ]]; then
    echo "WORKER_PEERMEM=true"
else
    echo "WORKER_PEERMEM=false"
fi

# --- PCIe ACS (scoped to GPU<->backend-NIC path bridges) ---
# Check ACSCtl only on the nearest shared PCIe switch between each GPU and backend RDMA NIC.
WORKER_ACS_CHECK_OK=false
WORKER_ACS_SUPPORTED=false
WORKER_ACS_BRIDGES=0
WORKER_ACS_ENABLED_COUNT=0
WORKER_ACS_ENABLED=unknown
WORKER_ACS_TOTAL_BRIDGES=0
WORKER_ACS_SCOPED=false
WORKER_ACS_VIRTUALIZED=false

# Detect VMs / SR-IOV guests where physical switches live on the hypervisor.
_acs_virt=$(systemd-detect-virt 2>/dev/null || echo none)
case "$_acs_virt" in
    qemu|kvm|vmware|microsoft|xen|amazon|oracle|bochs|parallels) WORKER_ACS_VIRTUALIZED=true ;;
esac
if [[ "$WORKER_ACS_VIRTUALIZED" != true ]] && command -v lspci >/dev/null 2>&1; then
    if lspci 2>/dev/null | grep -qiE 'QEMU PCIe|QEMU PCI|Virtual Function'; then
        WORKER_ACS_VIRTUALIZED=true
    fi
fi

# Helper: given a PCI endpoint sysfs dir, emit ancestor bridge BDFs deepest-first.
acs_path_bridges() {
    local dir cur parent bdf
    dir=$(readlink -f "$1" 2>/dev/null) || return 0
    cur="$dir"
    while true; do
        parent=$(dirname "$cur")
        bdf=$(basename "$parent")
        if [[ "$bdf" =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-9a-fA-F]$ ]]; then
            echo "$bdf"
            cur="$parent"
        else
            break
        fi
    done
}

if command -v lspci >/dev/null 2>&1; then
    # Extended PCIe config space (ACSCtl) requires root; try direct, sudo -n, then plain.
    ACS_LSPCI=""
    if [[ "$(id -u)" -eq 0 ]]; then
        ACS_LSPCI=$(lspci -vvv 2>/dev/null)
    elif sudo -n true 2>/dev/null; then
        ACS_LSPCI=$(sudo -n lspci -vvv 2>/dev/null)
    else
        ACS_LSPCI=$(lspci -vvv 2>/dev/null)
    fi

    if [[ -n "$ACS_LSPCI" ]]; then
        ACS_CTL_ALL=$(printf '%s\n' "$ACS_LSPCI" | grep -E 'ACSCtl:' || true)
        if [[ -n "$ACS_CTL_ALL" ]]; then
            WORKER_ACS_CHECK_OK=true
            WORKER_ACS_TOTAL_BRIDGES=$(printf '%s\n' "$ACS_CTL_ALL" | grep -c 'ACSCtl:' | tr -d '[:space:]')

            GPU_BDFS=""
            NIC_BDFS=""
            for d in /sys/bus/pci/devices/*; do
                [[ -e "$d/class" && -e "$d/vendor" ]] || continue
                cls=$(cat "$d/class" 2>/dev/null)
                ven=$(cat "$d/vendor" 2>/dev/null)
                case "$cls" in
                    0x0300*|0x0302*)
                        if [[ "$ven" == "0x10de" || "$ven" == "0x1002" ]]; then
                            GPU_BDFS+="$(basename "$d")"$'\n'
                        fi
                        ;;
                esac
            done
            for ibd in /sys/class/infiniband/*; do
                [[ -e "$ibd/device" ]] || continue
                nic=$(basename "$(readlink -f "$ibd/device" 2>/dev/null)")
                [[ -n "$nic" ]] && NIC_BDFS+="$nic"$'\n'
            done

            NIC_BRIDGES=""
            for n in $NIC_BDFS; do
                [[ -n "$n" ]] || continue
                NIC_BRIDGES+="$(acs_path_bridges "/sys/bus/pci/devices/$n")"$'\n'
            done
            NIC_BRIDGES_ALL=$(printf '%s\n' "$NIC_BRIDGES" | grep . | sort -u)

            # Take only the nearest (deepest) bridge shared by each GPU and any backend NIC.
            PATH_BRIDGES=""
            if [[ -n "$NIC_BRIDGES_ALL" ]]; then
                for g in $GPU_BDFS; do
                    [[ -n "$g" ]] || continue
                    while IFS= read -r gb; do
                        [[ -n "$gb" ]] || continue
                        if printf '%s\n' "$NIC_BRIDGES_ALL" | grep -qxF "$gb"; then
                            PATH_BRIDGES+="$gb"$'\n'
                            break
                        fi
                    done < <(acs_path_bridges "/sys/bus/pci/devices/$g")
                done
                PATH_BRIDGES=$(printf '%s\n' "$PATH_BRIDGES" | grep . | sort -u)
            fi

            if [[ -n "$PATH_BRIDGES" ]]; then
                WORKER_ACS_SCOPED=true
                path_total=0
                path_enabled=0
                path_found=0
                while IFS= read -r b; do
                    [[ -n "$b" ]] || continue
                    short="${b#0000:}"
                    stanza=$(printf '%s\n' "$ACS_LSPCI" \
                        | grep -A40 -iE "^${short} |^${b} " 2>/dev/null || true)
                    [[ -z "$stanza" ]] && continue
                    path_found=$((path_found + 1))
                    line=$(printf '%s\n' "$stanza" | grep -m1 'ACSCtl:' || true)
                    [[ -z "$line" ]] && continue
                    path_total=$((path_total + 1))
                    if printf '%s\n' "$line" | grep -qE 'ACSCtl:[^#]*[A-Za-z]+\+'; then
                        path_enabled=$((path_enabled + 1))
                    fi
                done <<< "$PATH_BRIDGES"

                WORKER_ACS_BRIDGES="$path_total"
                WORKER_ACS_ENABLED_COUNT="$path_enabled"
                if [[ "$path_total" -gt 0 ]]; then
                    WORKER_ACS_SUPPORTED=true
                    if [[ "$path_enabled" -gt 0 ]]; then
                        WORKER_ACS_ENABLED=true
                    else
                        WORKER_ACS_ENABLED=false
                    fi
                elif [[ "$path_found" -gt 0 ]]; then
                    WORKER_ACS_SUPPORTED=false
                    WORKER_ACS_ENABLED=false
                else
                    WORKER_ACS_SUPPORTED=false
                    WORKER_ACS_ENABLED=unknown
                fi
            else
                # Unscoped fallback: surface counts without asserting path ACS state.
                WORKER_ACS_SCOPED=false
                WORKER_ACS_BRIDGES="$WORKER_ACS_TOTAL_BRIDGES"
                if [[ "$WORKER_ACS_TOTAL_BRIDGES" -gt 0 ]]; then
                    WORKER_ACS_SUPPORTED=true
                fi
                hostwide_enabled=$(printf '%s\n' "$ACS_CTL_ALL" \
                    | grep -cE 'ACSCtl:[^#]*[A-Za-z]+\+' | tr -d '[:space:]')
                WORKER_ACS_ENABLED_COUNT="$hostwide_enabled"
                WORKER_ACS_ENABLED=unknown
            fi
        else
            WORKER_ACS_CHECK_OK=true
        fi
    fi
fi
# --- Functional ACS fallback (rootless ib_write_bw PIX GPU-vs-host probe) ---
WORKER_ACS_METHOD=config
WORKER_ACS_FUNCTIONAL_PAIR=none
WORKER_ACS_FUNCTIONAL_SYNDROME=
ACS_IB_HELP="$(ib_write_bw --help 2>&1 || true)"
if [[ "${WORKER_ACS_ENABLED}" == "unknown" ]] \
        && command -v ib_write_bw >/dev/null 2>&1 \
        && command -v nvidia-smi >/dev/null 2>&1 \
        && printf '%s\n' "$ACS_IB_HELP" | grep -q -- '--use_cuda'; then
    acs_topo="$(nvidia-smi topo -m 2>/dev/null)"
    declare -a acs_nicmap
    while IFS= read -r ln; do
        if [[ "$ln" =~ NIC([0-9]+):[[:space:]]*([A-Za-z0-9_]+) ]]; then
            acs_nicmap[${BASH_REMATCH[1]}]="${BASH_REMATCH[2]}"
        fi
    done <<< "$acs_topo"
    acs_gpu=""; acs_dev=""
    acs_cols="$(printf '%s\n' "$acs_topo" | grep -m1 -E '[[:space:]]GPU0[[:space:]].*(NIC[0-9]+|mlx5_)')"
    [[ -z "$acs_cols" ]] && acs_cols="$(printf '%s\n' "$acs_topo" | grep -m1 -E '^[[:space:]]+GPU0[[:space:]]')"
    if [[ -n "$acs_cols" ]]; then
        declare -a acs_labels; read -r -a acs_labels <<< "$acs_cols"
        while IFS= read -r ln; do
            [[ "$ln" =~ ^[[:space:]]*GPU([0-9]+) ]] || continue
            acs_g="${BASH_REMATCH[1]}"; declare -a acs_cells; read -r -a acs_cells <<< "$ln"
            for ((acs_ci=1; acs_ci<${#acs_cells[@]}; acs_ci++)); do
                [[ "${acs_cells[$acs_ci]}" == "PIX" ]] || continue
                acs_lbl="${acs_labels[$((acs_ci-1))]}"; acs_d=""
                if [[ "$acs_lbl" =~ ^NIC([0-9]+)$ ]]; then
                    acs_d="${acs_nicmap[${BASH_REMATCH[1]}]:-}"
                elif [[ "$acs_lbl" =~ ^mlx5_[0-9]+$ ]]; then
                    acs_d="$acs_lbl"
                fi
                [[ -n "$acs_d" && -e "/sys/class/infiniband/$acs_d" ]] || continue
                acs_gpu="$acs_g"; acs_dev="$acs_d"; break
            done
            [[ -n "$acs_dev" ]] && break
        done < <(printf '%s\n' "$acs_topo" | grep -E '^[[:space:]]*GPU[0-9]+')
    fi
    if [[ -n "$acs_gpu" && -n "$acs_dev" ]]; then
        WORKER_ACS_FUNCTIONAL_PAIR="gpu${acs_gpu}/${acs_dev}"
        WORKER_ACS_METHOD=functional
        acs_tmo=""; command -v timeout >/dev/null 2>&1 && acs_tmo="timeout 60"
        acs_loop() {
            local sl cl; sl="$(mktemp)"; cl="$(mktemp)"
            $acs_tmo ib_write_bw -d "$acs_dev" -p 18796 $1 -s 65536 -n 100 -F >"$sl" 2>&1 &
            local sp=$!; sleep 3
            $acs_tmo ib_write_bw -d "$acs_dev" -p 18796 $1 -s 65536 -n 100 -F 127.0.0.1 >"$cl" 2>&1
            wait "$sp" 2>/dev/null; cat "$sl" "$cl"; rm -f "$sl" "$cl"
        }
        acs_gdr="$(acs_loop "--use_cuda=${acs_gpu} --use_cuda_dmabuf")"
        if printf '%s\n' "$acs_gdr" | grep -qiE 'syndrom|completion with error|failed to (complete|exchange)'; then
            WORKER_ACS_FUNCTIONAL_SYNDROME="$(printf '%s\n' "$acs_gdr" | grep -oiE 'syndrom 0x[0-9a-f]+' | head -1 | grep -oiE '0x[0-9a-f]+')"
            acs_host="$(acs_loop "")"
            if printf '%s\n' "$acs_host" | grep -qE '^[[:space:]]*65536[[:space:]]'; then
                WORKER_ACS_ENABLED=true
                WORKER_ACS_SUPPORTED=true
            else
                WORKER_ACS_ENABLED=unknown
            fi
        elif printf '%s\n' "$acs_gdr" | grep -qE '^[[:space:]]*65536[[:space:]]'; then
            WORKER_ACS_ENABLED=false
        else
            WORKER_ACS_ENABLED=unknown
        fi
    fi
fi

echo "WORKER_ACS_CHECK_OK=${WORKER_ACS_CHECK_OK}"
echo "WORKER_ACS_SUPPORTED=${WORKER_ACS_SUPPORTED}"
echo "WORKER_ACS_BRIDGES=${WORKER_ACS_BRIDGES}"
echo "WORKER_ACS_ENABLED_COUNT=${WORKER_ACS_ENABLED_COUNT}"
echo "WORKER_ACS_ENABLED=${WORKER_ACS_ENABLED}"
echo "WORKER_ACS_TOTAL_BRIDGES=${WORKER_ACS_TOTAL_BRIDGES}"
echo "WORKER_ACS_SCOPED=${WORKER_ACS_SCOPED}"
echo "WORKER_ACS_VIRTUALIZED=${WORKER_ACS_VIRTUALIZED}"
echo "WORKER_ACS_METHOD=${WORKER_ACS_METHOD}"
echo "WORKER_ACS_FUNCTIONAL_PAIR=${WORKER_ACS_FUNCTIONAL_PAIR}"
echo "WORKER_ACS_FUNCTIONAL_SYNDROME=${WORKER_ACS_FUNCTIONAL_SYNDROME}"

# AMD GPUDirect RDMA: accept either legacy amd_peermem or in-tree amdgpu dma_buf.
if lsmod 2>/dev/null | grep -qE "amdgpu|amd_peermem|amdkfd"; then
    WORKER_AMD_PEERMEM_LEGACY=false
    WORKER_AMD_DMABUF=false
    if lsmod 2>/dev/null | grep -q '^amd_peermem '; then
        WORKER_AMD_PEERMEM_LEGACY=true
    fi
    if [[ -d /sys/module/amdgpu ]] && \
            find /sys/module/amdgpu -maxdepth 4 -name 'dma_buf*' 2>/dev/null | grep -q .; then
        WORKER_AMD_DMABUF=true
    fi
    echo "WORKER_AMD_PEERMEM_LEGACY=${WORKER_AMD_PEERMEM_LEGACY}"
    echo "WORKER_AMD_DMABUF=${WORKER_AMD_DMABUF}"
    if [[ "${WORKER_AMD_PEERMEM_LEGACY}" == "true" || "${WORKER_AMD_DMABUF}" == "true" ]]; then
        echo "WORKER_AMD_PEERMEM=true"
    else
        echo "WORKER_AMD_PEERMEM=false"
    fi
fi
else
cat <<'EOF'
WORKER_PEERMEM_LEGACY=false
WORKER_NVIDIA_OPEN=false
WORKER_NVIDIA_DMABUF=false
WORKER_PEERMEM=false
WORKER_ACS_CHECK_OK=false
WORKER_ACS_SUPPORTED=false
WORKER_ACS_BRIDGES=0
WORKER_ACS_ENABLED_COUNT=0
WORKER_ACS_ENABLED=unknown
WORKER_ACS_TOTAL_BRIDGES=0
WORKER_ACS_SCOPED=false
WORKER_ACS_VIRTUALIZED=false
WORKER_ACS_METHOD=skipped
WORKER_ACS_FUNCTIONAL_PAIR=none
WORKER_ACS_FUNCTIONAL_SYNDROME=
WORKER_AMD_PEERMEM_LEGACY=false
WORKER_AMD_DMABUF=false
WORKER_AMD_PEERMEM=false
EOF
fi

# --- GDRCopy ---
GDR_LIB=$(ldconfig -p 2>/dev/null | awk '/libgdrapi/{print $NF; exit}')
if [[ -z "$GDR_LIB" ]]; then
    GDR_LIB=$(find /usr/lib /usr/local/lib /opt -maxdepth 4 -name "libgdrapi.so*" 2>/dev/null | head -1)
fi
echo "WORKER_GDRCOPY_LIB=${GDR_LIB:-not-found}"
if lsmod 2>/dev/null | grep -q '^gdrdrv'; then
    echo "WORKER_GDRCOPY_GDRDRV=true"
else
    echo "WORKER_GDRCOPY_GDRDRV=false"
fi
[[ -c /dev/gdrdrv ]] && echo "WORKER_GDRCOPY_DEV=true" || echo "WORKER_GDRCOPY_DEV=false"
fi

# --- RDMA fabric devices (/sys/class/infiniband) ---
if scale_out_checks_enabled && [[ -d /sys/class/infiniband ]]; then
    _rdma_total=0; _rdma_active=0; _rdma_drivers=""; _rdma_layers=""; _rdma_rate_max=0
    for _ibd in /sys/class/infiniband/*; do
        [[ -e "$_ibd" ]] || continue
        _rdma_total=$((_rdma_total+1))
        _drv=$(basename "$(readlink -f "$_ibd/device/driver" 2>/dev/null)" 2>/dev/null)
        [[ -n "$_drv" && "$_drv" != "." ]] && _rdma_drivers="$_rdma_drivers $_drv"
        for _p in "$_ibd"/ports/*; do
            [[ -e "$_p" ]] || continue
            [[ "$(cat "$_p/state" 2>/dev/null)" == *ACTIVE* ]] && _rdma_active=$((_rdma_active+1))
            _ll=$(cat "$_p/link_layer" 2>/dev/null); [[ -n "$_ll" ]] && _rdma_layers="$_rdma_layers $_ll"
            _r=$(cat "$_p/rate" 2>/dev/null | grep -oE '^[0-9]+' | head -1)
            [[ -n "$_r" ]] && (( _r > _rdma_rate_max )) && _rdma_rate_max=$_r
        done
    done
    echo "WORKER_RDMA_DEVICES=${_rdma_total}"
    echo "WORKER_RDMA_ACTIVE_PORTS=${_rdma_active}"
    echo "WORKER_RDMA_DRIVERS=$(echo $_rdma_drivers | tr ' ' '\n' | grep . | sort -u | paste -sd, -)"
    echo "WORKER_RDMA_LINK_LAYERS=$(echo $_rdma_layers | tr ' ' '\n' | grep . | sort -u | paste -sd, -)"
    echo "WORKER_RDMA_MAX_RATE_GBPS=${_rdma_rate_max}"
elif ! scale_out_checks_enabled; then
    echo "WORKER_RDMA_DEVICES=0"
    echo "WORKER_RDMA_ACTIVE_PORTS=0"
    echo "WORKER_RDMA_DRIVERS="
    echo "WORKER_RDMA_LINK_LAYERS="
    echo "WORKER_RDMA_MAX_RATE_GBPS=0"
fi

# --- AMD GPU stack (rocm-smi, amd-smi, sysfs fallback) ---
detect_amd_gpu_model_without_cli() {
    python3 - <<'PY'
import os
import re
import shlex
import subprocess
from pathlib import Path

def read(path):
    try:
        return path.read_text().strip()
    except OSError:
        return ""

root = Path(os.environ.get("CLUSTERMAX_AUDIT_ROOT", "") or "/")
models = set()
for device in (root / "sys/bus/pci/devices").glob("*"):
    if read(device / "vendor").lower() != "0x1002":
        continue
    # Display controllers and processing accelerators, not AMD chipset devices.
    if read(device / "class").lower()[:4] not in ("0x03", "0x12"):
        continue
    name = read(device / "product_name")
    products = set(re.findall(r"\bMI\d+[A-Z]*\b", name.upper()))
    if not products:
        # Look up this exact device, never a model from another GPU or a
        # subsystem field. Numeric IDs/codenames alone cannot establish a SKU.
        try:
            output = subprocess.check_output(
                ["lspci", "-D", "-s", device.name, "-mm"], text=True,
                stderr=subprocess.DEVNULL, timeout=5,
                env={**os.environ, "LC_ALL": "C"},
            )
            fields = shlex.split(output)
            if len(output.splitlines()) == 1 and len(fields) >= 4 and fields[0] == device.name:
                products = set(re.findall(r"\bMI\d+[A-Z]*\b", fields[3].upper()))
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
    # Preserve unidentified devices in a mixed inventory instead of silently
    # treating the one identifiable device as the whole host.
    models.add(next(iter(products)) if len(products) == 1 else "unknown")
print(" ".join(sorted(models)) or "unknown")
PY
}

detect_amd_gpu_model() {
    local model=""
    if command -v rocm-smi &>/dev/null; then
        model=$(rocm-smi --showproductname 2>/dev/null \
            | sed -nE 's/.*[Cc][Aa][Rr][Dd] [Ss][Ee][Rr][Ii][Ee][Ss]:[[:space:]]*//p' \
            | head -1)
    fi
    case "${model,,}" in
        ""|"n/a"|"unknown"|"not-found"|"none")
            model=""
            if command -v amd-smi &>/dev/null; then
                model=$(amd-smi static --asic --csv 2>/dev/null \
                    | awk -F, 'NR==1{for(i=1;i<=NF;i++) if(tolower($i) ~ /market[ _]?name/) c=i} NR==2 && c{print $c}' \
                    | tr -d '"')
                [[ -z "$model" ]] && model=$(amd-smi static --asic 2>/dev/null \
                    | sed -nE 's/.*[Mm][Aa][Rr][Kk][Ee][Tt][ _][Nn][Aa][Mm][Ee][[:space:]]*[:=]?[[:space:]]*//p' \
                    | head -1)
            fi
            ;;
    esac
    case "${model,,}" in
        ""|"n/a"|"unknown"|"not-found"|"none")
            model=$(detect_amd_gpu_model_without_cli)
            ;;
    esac
    model=$(printf '%s\n' "$model" \
        | sed 's/[[:space:]]\+/ /g;s/^ //;s/ $//' \
        | tr ' ' '-')
    printf '%s\n' "${model:-unknown}"
}

_amd_drv=""
if command -v rocm-smi &>/dev/null; then
    echo "WORKER_ROCM_SMI_PATH=$(which rocm-smi)"
    _amd_drv=$(rocm-smi --showdriverversion 2>/dev/null | grep -ioP 'Driver version:\s*\K.+' | head -1)
    # Count unique GPU[n] indices (rocm-smi emits multiple lines per GPU).
    echo "WORKER_AMD_GPU_COUNT=$(rocm-smi --showid 2>/dev/null | grep -oE '^GPU\[[0-9]+\]' | sort -u | wc -l | tr -d ' ' || echo 0)"
    _amd_vram_b=$(rocm-smi --showmeminfo vram 2>/dev/null | grep -m1 -oP 'VRAM Total Memory \(B\):\s*\K[0-9]+')
    [[ -n "$_amd_vram_b" ]] && echo "WORKER_AMD_GPU_MEMORY=$(( _amd_vram_b / 1048576 ))"
elif command -v amd-smi &>/dev/null; then
    echo "WORKER_ROCM_SMI_PATH="
    _amd_drv=$(amd-smi static --driver --csv 2>/dev/null | awk -F, 'NR==1{for(i=1;i<=NF;i++) if($i ~ /version/) c=i} NR==2 && c{print $c}' | tr -d '"')
    [[ -z "$_amd_drv" ]] && _amd_drv=$(amd-smi static --driver 2>/dev/null | grep -m1 -ioP 'version\s*[:=]?\s*\K.+')
    _amd_count=$(amd-smi list --csv 2>/dev/null | awk 'NR>1 && NF' | wc -l | tr -d ' ')
    if [[ -z "$_amd_count" || "$_amd_count" == "0" ]]; then
        _amd_count=$(amd-smi list 2>/dev/null | grep -cE '^GPU[: ]' || true)
    fi
    echo "WORKER_AMD_GPU_COUNT=${_amd_count:-0}"
else
    echo "WORKER_ROCM_SMI_PATH="
fi
echo "WORKER_AMD_GPU_MODEL=$(detect_amd_gpu_model)"
# Tool-free fallback: read amdgpu driver version from sysfs or modinfo.
if [[ -z "$_amd_drv" ]]; then
    _amd_drv=$(cat /sys/module/amdgpu/version 2>/dev/null | head -1)
    [[ -z "$_amd_drv" ]] && _amd_drv=$(modinfo amdgpu 2>/dev/null | awk -F': +' '/^version:/{print $2; exit}')
fi
echo "WORKER_AMD_DRIVER_VERSION=${_amd_drv:-unknown}"
# Keep this collector inline: remote workers receive host-check.sh on stdin.
# Read-only Debian/Ubuntu provenance. Unsupported package layouts remain unknown.
collect_amd_driver_evidence() {
    python3 - <<'PY'
import glob
import json
import os
import re
import subprocess
from pathlib import Path

def run(*args):
    try:
        return subprocess.check_output(args, text=True, stderr=subprocess.DEVNULL,
                                       timeout=5, env={**os.environ, "LC_ALL": "C"}).strip()
    except (OSError, subprocess.SubprocessError):
        return ""

def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return ""

root = os.environ.get("CLUSTERMAX_AUDIT_ROOT", "")
e = {
    "loadedVersion": read(root + "/sys/module/amdgpu/version"),
    "loadedSrcversion": read(root + "/sys/module/amdgpu/srcversion"),
    "installedVersion": run("modinfo", "-F", "version", "amdgpu"),
    "installedSrcversion": run("modinfo", "-F", "srcversion", "amdgpu"),
    "modulePath": run("modinfo", "-F", "filename", "amdgpu"),
    "packageBoundToModule": False,
}
package = ""
if e["loadedSrcversion"] and e["loadedSrcversion"] == e["installedSrcversion"]:
    owner = run("dpkg-query", "-S", e["modulePath"])
    # Prebuilt vendor module package owns the exact module on disk.
    if owner and ": " in owner and "\n" not in owner:
        package = owner.split(": ", 1)[0]
    elif "/updates/dkms/" in e["modulePath"]:
        # DKMS output is not package-owned. Bind it through the packaged source
        # and the built module for this exact kernel, not the installer package.
        kernel = run("uname", "-r")
        for line in run("dkms", "status", "-m", "amdgpu").splitlines():
            m = re.fullmatch(
                r"amdgpu/([^,]+), ([^,]+), ([^:]+): installed"
                r"(?:\s+\([^()\r\n]*\))*\s*", line)
            if not m or m[2] != kernel:
                continue
            owner = run("dpkg-query", "-S", f"/usr/src/amdgpu-{m[1]}/dkms.conf")
            if not re.fullmatch(r"amdgpu-dkms(?::[a-z0-9]+)?: .+", owner):
                continue
            built = glob.glob(root + f"/var/lib/dkms/amdgpu/{m[1]}/{kernel}/{m[3]}/module/amdgpu.ko*")
            if len(built) == 1 and run("modinfo", "-F", "srcversion", built[0]) == e["loadedSrcversion"]:
                package = owner.split(": ", 1)[0]
                break
if package:
    info = run("dpkg-query", "-W", "-f=${Status}\t${Version}", package).split("\t")
    if len(info) == 2 and info[0] == "install ok installed":
        e["package"] = package
        e["packageVersion"] = info[1]
        # Only origins of the *installed* version count. Candidate/newer
        # repository versions must never clear an older loaded driver.
        active = False
        origins = []
        for line in run("apt-cache", "policy", package).splitlines():
            header = re.fullmatch(r"\s*(?:\*\*\*\s+)?(\S+)\s+\d+\s*", line)
            if header:
                active = header[1] == info[1]
            elif active:
                origin = re.search(r"https?://\S+", line)
                if origin:
                    origins.append(origin[0])
        origins = sorted(set(origins))
        if len(origins) == 1:
            match = re.fullmatch(r"https://repo\.radeon\.com/amdgpu/(\d+\.\d+(?:\.\d+)?)/ubuntu/?", origins[0])
            if match:
                e.update(packageOrigin=origins[0], packageRelease=match[1],
                         packageBoundToModule=True)
print(json.dumps(e, separators=(",", ":")))
PY
}
if [[ -d /sys/module/amdgpu ]]; then
    _amd_evidence=$(collect_amd_driver_evidence 2>/dev/null) || _amd_evidence='{}'
    [[ -n "$_amd_evidence" ]] || _amd_evidence='{}'
    echo "WORKER_AMD_DRIVER_EVIDENCE=$_amd_evidence"
fi
if ! security_checks_only; then
if command -v amd-smi &>/dev/null; then
    echo "WORKER_AMD_SMI_PATH=$(which amd-smi)"
    echo "WORKER_AMD_SMI_VERSION=$(amd-smi version 2>/dev/null | grep -oP 'AMDSMI[^ ]* \K[0-9.]+' | head -1 || echo unknown)"
else
    echo "WORKER_AMD_SMI_PATH="
fi
# Prefer /opt/rocm/.info/version over directory name.
_rocm_ver=$(cat /opt/rocm/.info/version /opt/rocm-*/.info/version 2>/dev/null | head -1 | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
if [[ -z "$_rocm_ver" ]]; then
    ROCM_DIR=$(ls -d /opt/rocm-* /opt/rocm 2>/dev/null | head -1)
    [[ -n "$ROCM_DIR" ]] && _rocm_ver=$(basename "$ROCM_DIR" | sed 's/^rocm-//;s/^rocm$/installed/')
fi
[[ -n "$_rocm_ver" ]] && echo "WORKER_ROCM_VERSION=${_rocm_ver}"
if command -v amd-container-toolkit &>/dev/null; then
    echo "WORKER_ROCM_CT_PATH=$(which amd-container-toolkit)"
elif command -v rocm-container-toolkit &>/dev/null; then
    echo "WORKER_ROCM_CT_PATH=$(which rocm-container-toolkit)"
elif [[ -d /etc/amd-container-runtime ]] || dpkg -l 2>/dev/null | grep -q amd-container-toolkit; then
    echo "WORKER_ROCM_CT_PATH=installed"
fi

find_rocm_binary() {
    local rocm_bin_dir=${ROCM_BIN_DIR:-/opt/rocm/bin}
    local tool resolved
    for tool in "$@"; do
        resolved=$(command -v "$tool" 2>/dev/null || true)
        if [[ -n "$resolved" ]]; then
            echo "$resolved"
            return 0
        fi
        if [[ -x "$rocm_bin_dir/$tool" ]]; then
            echo "$rocm_bin_dir/$tool"
            return 0
        fi
    done
    return 1
}

RDC_P=$(find_rocm_binary rdci rdc || echo "")
if [[ -n "$RDC_P" ]]; then
    echo "WORKER_RDC_PATH=$RDC_P"
    RDC_VER=$("$RDC_P" --version 2>/dev/null | head -1 || echo unknown)
    echo "WORKER_RDC_VERSION=${RDC_VER:-unknown}"
    _rdc_args=(--help)
    [[ "$(basename "$RDC_P")" == "rdci" ]] && _rdc_args=(discovery -l)
    if timeout 10 "$RDC_P" "${_rdc_args[@]}" >/dev/null 2>&1; then
        echo "WORKER_RDC_SMOKE=pass"
    else
        echo "WORKER_RDC_SMOKE=fail"
    fi
else
    echo "WORKER_RDC_PATH="
    echo "WORKER_RDC_VERSION=not-found"
    echo "WORKER_RDC_SMOKE=not-found"
fi

ROCM_BW_P=$(find_rocm_binary rocm-bandwidth-test rocm_bandwidth_test || echo "")
echo "WORKER_ROCM_BANDWIDTH_TEST_PATH=${ROCM_BW_P}"

find_transferbench_binary() {
    local rocm_bin_dir=${ROCM_BIN_DIR:-/opt/rocm/bin}
    local rocm_root=${ROCM_ROOT_DIR:-${rocm_bin_dir%/bin}}
    local tool candidate search_dir

    for tool in TransferBench transferbench; do
        candidate=$(command -v "$tool" 2>/dev/null || true)
        if [[ -n "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    for search_dir in "$rocm_bin_dir" "$rocm_root"/extras-*/bin; do
        for tool in TransferBench transferbench; do
            if [[ -x "$search_dir/$tool" ]]; then
                echo "$search_dir/$tool"
                return 0
            fi
        done
    done
    return 1
}

ROCPROF_P=$(find_rocm_binary rocprofv3 rocprof-compute rocprof || echo "")
if [[ -n "$ROCPROF_P" ]]; then
    echo "WORKER_ROCPROF_PATH=$ROCPROF_P"
    _rocprof_ver=$("$ROCPROF_P" --version 2>/dev/null | grep -m1 -oE '[0-9]+\.[0-9]+(\.[0-9]+)?')
    echo "WORKER_ROCPROF_VERSION=${_rocprof_ver:-unknown}"
else
    echo "WORKER_ROCPROF_PATH="
    echo "WORKER_ROCPROF_VERSION=not-found"
fi

# Counter-access proxy for rocprofv3 (/dev/kfd + /dev/dri/renderD* + render/video groups).
if [[ -e /dev/kfd ]]; then
    if [[ -r /dev/kfd && -w /dev/kfd ]]; then
        echo "WORKER_ROCM_KFD_ACCESS=allowed"
    else
        echo "WORKER_ROCM_KFD_ACCESS=denied"
    fi
else
    echo "WORKER_ROCM_KFD_ACCESS=absent"
fi
_render_node=$(ls /dev/dri/renderD* 2>/dev/null | head -1)
if [[ -n "$_render_node" && -r "$_render_node" && -w "$_render_node" ]]; then
    echo "WORKER_ROCM_RENDER_ACCESS=allowed"
elif [[ -n "$_render_node" ]]; then
    echo "WORKER_ROCM_RENDER_ACCESS=denied"
else
    echo "WORKER_ROCM_RENDER_ACCESS=absent"
fi
_rocm_groups=$(id -nG 2>/dev/null | tr ' ' '\n' | grep -xE 'render|video' | paste -sd, -)
echo "WORKER_ROCM_PROFILING_GROUPS=${_rocm_groups:-none}"

amd_gpu_pci_present() {
    local pci_root="${CLUSTERMAX_AUDIT_ROOT:-}/sys/bus/pci/devices" device vendor class
    for device in "$pci_root"/*; do
        [[ -r "$device/vendor" && -r "$device/class" ]] || continue
        read -r vendor < "$device/vendor"
        read -r class < "$device/class"
        if [[ "$vendor" == "0x1002" && ( "$class" == 0x03* || "$class" == 0x1200* ) ]]; then
            return 0
        fi
    done
    return 1
}

rvs_level1_result() {
    awk '
    function finish() {
        if (!kind) return
        if (installed == "" || missing == "" || installed <= 0) incomplete=1
        if (kind == "meta") {
            if (total == "" || mismatch == "" || total <= 0) incomplete=1
            if (total != "" && installed != "" && total != installed) failed=1
            meta++
        } else list++
    }
    {
        gsub(/\033\[[0-9;]*m/, "")
        line=tolower($0)
        if (line ~ /(^|[^[:alnum:]_-])(error|failed)([^[:alnum:]_-]|$)|not installed|no dependencies present|no packages in the list/ ||
            line ~ /\|[[:space:]]*fail[[:space:]]*\|/) failed=1
        if (line ~ /meta package validation complete|packages install validation complete/) {
            finish()
            kind=(line ~ /meta package/) ? "meta" : "list"
            installed=missing=total=mismatch=""
        }
        if (line ~ /^[[:space:]]*total packages validated[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*$/) {
            if (total != "") incomplete=1
            split(line, fields, ":"); total=fields[2]+0
        }
        if (line ~ /^[[:space:]]*installed packages[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*$/) {
            if (installed != "") incomplete=1
            split(line, fields, ":"); installed=fields[2]+0
        }
        if (line ~ /^[[:space:]]*missing packages[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*$/) {
            split(line, fields, ":"); missing=fields[2]+0
            if (missing) failed=1
        }
        if (line ~ /^[[:space:]]*version mismatch packages[[:space:]]*:[[:space:]]*[0-9]+[[:space:]]*$/) {
            split(line, fields, ":"); mismatch=fields[2]+0
            if (mismatch) failed=1
        }
        if (line ~ /\|[[:space:]]*metapackage-validation[[:space:]]*\|[[:space:]]*rcqt[[:space:]]*\|[[:space:]]*pass[[:space:]]*\|/) meta_pass=1
        if (line ~ /\|[[:space:]]*packagelist-install-validation[[:space:]]*\|[[:space:]]*rcqt[[:space:]]*\|[[:space:]]*pass[[:space:]]*\|/) list_pass=1
    }
    END {
        finish()
        if (failed) print "fail"
        else if (!incomplete && meta && list && meta_pass && list_pass) print "pass"
        else print "inconclusive"
    }'
}

collect_rvs_readiness() {
    local rvs version="unknown" conf="none" status detail output="" rc="" help
    rvs=$(find_rocm_binary rvs || true)
    if [[ -n "$rvs" ]]; then
        rvs=$(readlink -f "$rvs")
        conf="${rvs%/*/*}/share/rocm-validation-suite/conf"
        [[ -d "$conf" ]] || conf="${rvs%/*}/conf"
        [[ -d "$conf" ]] || conf=none
    fi
    if ! amd_gpu_pci_present; then
        status="not-applicable"; detail="No AMD GPU PCI device was detected."
    elif [[ -z "$rvs" ]]; then
        status="missing"; detail="RVS is not installed."
        version="not-found"
    elif ! command -v timeout >/dev/null 2>&1; then
        status="unsupported"; detail="The timeout command is unavailable; RVS was not started."
    else
        version=$(timeout --kill-after=2s 5s "$rvs" --version 2>/dev/null \
            | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | sed -n '1p') || version=unknown
        rc=0
        help=$(timeout --kill-after=2s 5s "$rvs" --help 2>&1) || rc=$?
        if [[ "$rc" == 124 || "$rc" == 137 ]]; then
            status="timeout"; detail="The RVS help probe timed out."; output="$help"
        elif [[ "$rc" != 0 ]] || ! grep -qiE '^[[:space:]]*-r[[:space:]]+--run[[:space:]]+.*test level' <<< "$help"; then
            status="unsupported"; detail="RVS does not advertise the level-based diagnostic interface."
            output="$help"
        else
            rc=0
            output=$(timeout --kill-after=5s 60s "$rvs" -r 1 2>&1) || rc=$?
            if [[ "$rc" == 124 || "$rc" == 137 ]]; then
                status="timeout"; detail="RVS level 1 exceeded the 60-second limit."
            elif grep -qiE 'No test levels support|rvs_level_1\.conf.*(missing|not found)' <<< "$output"; then
                status="unsupported"; detail="RVS has no level-1 configuration for this GPU."
            elif [[ "$rc" != 0 ]]; then
                status="fail"; detail="RVS level 1 returned a nonzero exit code."
            else
                status=$(printf '%s\n' "$output" | rvs_level1_result)
                case "$status" in
                    pass) detail="Both RCQT actions completed with installed packages and no missing or mismatched packages." ;;
                    fail) detail="RVS reported a package validation failure or an execution error." ;;
                    *) detail="RVS did not provide complete level-1 package-check evidence." ;;
                esac
            fi
        fi
    fi
    echo "WORKER_RVS_PATH=$rvs"
    echo "WORKER_RVS_VERSION=${version:-unknown}"
    echo "WORKER_RVS_CONF_DIR=${conf:-none}"
    echo "WORKER_RVS_DIAG_R1_DETAIL=$detail"
    echo "WORKER_RVS_DIAG_R1_EXIT_CODE=$rc"
    echo "WORKER_RVS_DIAG_R1_OUTPUT_B64=$(printf '%s' "$output" | tail -c 16384 | base64 | tr -d '\n')"
    echo "WORKER_RVS_DIAG_R1=$status"
}
collect_rvs_readiness </dev/null

TRANSFERBENCH_P=$(find_transferbench_binary || echo "")
echo "WORKER_TRANSFERBENCH_PATH=${TRANSFERBENCH_P}"
fi

# In-band BMC probe: two read-only commands per identity, plus device node and driver facts.
# security-fleet.sh sends this function alone to each Kubernetes node.
# CLUSTERMAX_AUDIT_ROOT re-roots the /dev, /run, /proc, and /sys reads for tests.
bmc_ipmi_probe() {
    local root="${CLUSTERMAX_AUDIT_ROOT:-}"
    local tool uid node name devices="" device="" openable=false drivers="" interfaces
    local container=false sudo_state=not-needed
    local mc=not-run chassis=not-run sudo_mc=not-run sudo_chassis=not-run
    # Usage: ipmi_outcome CAN_OPEN_DEVICE COMMAND... Prints OUTCOME or OUTCOME:REASON.
    ipmi_outcome() {
        local can_open="$1" out rc
        shift
        out=$(timeout 5 "$@" 2>&1)
        rc=$?
        if [[ "$rc" -eq 0 ]]; then echo allowed
        elif [[ "$rc" -eq 124 ]]; then echo timeout
        elif grep -qiE '^sudo: .*(password|terminal) is required|is not allowed to (execute|run)' <<< "$out"; then
            echo not-run:sudo-refused-command
        # ipmitool prints the errno of the last path that it tries, so the device nodes decide.
        elif grep -qi 'could not open device' <<< "$out"; then
            if [[ -z "$device" ]]; then echo no-device
            elif [[ "$can_open" == true ]]; then echo unknown
            else echo blocked:device-node-mode
            fi
        elif grep -qiE 'permission denied|operation not permitted|access denied' <<< "$out"; then echo blocked
        elif grep -qiE '(Get Device ID command failed|Get Chassis Status failed|Unable to get Chassis Status): 0xff Unspecified error' <<< "$out"; then echo error-response
        else echo unknown
        fi
    }
    tool=$(command -v ipmitool 2>/dev/null || true)
    uid=$(id -u 2>/dev/null || echo unknown)
    for node in /dev/ipmi0 /dev/ipmi/0 /dev/ipmidev/0; do
        [[ -e "${root}${node}" ]] || continue
        devices+="${node},$(stat -L -c '%U,%G,%a' "${root}${node}" 2>/dev/null || echo 'unknown,unknown,unknown')"
        if [[ -c "${root}${node}" ]]; then
            devices+=",char;"
            [[ -n "$device" ]] || device="${root}${node}"
        else
            devices+=",other;"
        fi
    done
    [[ -n "$device" && -r "$device" && -w "$device" ]] && openable=true
    for name in ipmi_devintf ipmi_si ipmi_ssif; do
        [[ -d "${root}/sys/module/${name}" ]] && drivers+="${name},"
    done
    interfaces=$(find "${root}/sys/class/ipmi" -mindepth 1 -maxdepth 1 -name 'ipmi*' 2>/dev/null | wc -l)
    if [[ -f "${root}/.dockerenv" || -f "${root}/run/.containerenv" ]] \
        || grep -qE 'docker|containerd|kubepods|libpod|lxc' "${root}/proc/1/cgroup" 2>/dev/null; then
        container=true
    fi
    if [[ "$uid" != 0 ]]; then
        sudo_state=no-passwordless-sudo
        command -v sudo >/dev/null 2>&1 && sudo -n true >/dev/null 2>&1 && sudo_state=available
    fi
    if [[ -n "$tool" ]]; then
        mc=$(ipmi_outcome "$openable" "$tool" mc info)
        chassis=$(ipmi_outcome "$openable" "$tool" chassis status)
        if [[ "$sudo_state" == available ]]; then
            # The device node mode does not refuse root.
            sudo_mc=$(ipmi_outcome true sudo -n "$tool" mc info)
            sudo_chassis=$(ipmi_outcome true sudo -n "$tool" chassis status)
        fi
    fi
    echo "WORKER_IPMITOOL_PATH=$tool"
    echo "WORKER_IPMI_PROBE_UID=$uid"
    echo "WORKER_IPMI_PROBE_USER=$(id -un 2>/dev/null || echo unknown)"
    echo "WORKER_IPMI_CONTAINER=$container"
    echo "WORKER_IPMI_DEVICES=${devices:-none}"
    echo "WORKER_IPMI_KERNEL_DRIVERS=${drivers:-none}"
    echo "WORKER_IPMI_KERNEL_INTERFACES=${interfaces//[[:space:]]/}"
    echo "WORKER_IPMI_MC_INFO=$mc"
    echo "WORKER_IPMI_CHASSIS_STATUS=$chassis"
    echo "WORKER_IPMI_SUDO=$sudo_state"
    echo "WORKER_IPMI_SUDO_MC_INFO=$sudo_mc"
    echo "WORKER_IPMI_SUDO_CHASSIS_STATUS=$sudo_chassis"
    # Older fact names: mc info as the probe identity, chassis status through sudo.
    mc="${mc%%:*}"
    sudo_chassis="${sudo_chassis%%:*}"
    if [[ -z "$tool" ]]; then
        mc=not-installed
        sudo_chassis=not-installed
    elif [[ "$sudo_state" == no-passwordless-sudo ]]; then
        sudo_chassis=no-passwordless-sudo
    fi
    echo "WORKER_IPMI_USER_ACCESS=$mc"
    echo "WORKER_IPMI_SUDO_ACCESS=$sudo_chassis"
}
bmc_ipmi_probe

if ! security_checks_only; then
# --- GPU idle thermal/power snapshot ---
IDLE_TEMP_MAX=""
IDLE_POWER_MAX=""
IDLE_BUSY=""
ROCM_SMI_BIN=$(command -v rocm-smi 2>/dev/null || { [[ -x /opt/rocm/bin/rocm-smi ]] && echo /opt/rocm/bin/rocm-smi; } || echo "")
AMD_SMI_BIN=$(command -v amd-smi 2>/dev/null || { [[ -x /opt/rocm/bin/amd-smi ]] && echo /opt/rocm/bin/amd-smi; } || echo "")
if command -v nvidia-smi &>/dev/null; then
    IDLE_TEMP_MAX=$(nvidia-smi --query-gpu=temperature.gpu --format=csv,noheader,nounits 2>/dev/null | sort -n | tail -1)
    IDLE_POWER_MAX=$(nvidia-smi --query-gpu=power.draw --format=csv,noheader,nounits 2>/dev/null | sort -n | tail -1)
    IDLE_BUSY=$(nvidia-smi --query-gpu=utilization.gpu --format=csv,noheader,nounits 2>/dev/null | awk '$1+0 > 5' | wc -l)
elif [[ -n "$ROCM_SMI_BIN" ]]; then
    _rocm_temp=$("$ROCM_SMI_BIN" --showtemp 2>/dev/null)
    IDLE_TEMP_MAX=$(printf '%s\n' "$_rocm_temp" | grep -oP 'Temperature \(Sensor edge\)[^:]*: \K[0-9.]+' | sort -n | tail -1)
    # CDNA3/4 (MI300/MI350) report edge as N/A; fall back to junction/memory.
    [[ -z "$IDLE_TEMP_MAX" ]] && IDLE_TEMP_MAX=$(printf '%s\n' "$_rocm_temp" | grep -oP 'Temperature \(Sensor (junction|memory)\)[^:]*: \K[0-9.]+' | sort -n | tail -1)
    IDLE_POWER_MAX=$("$ROCM_SMI_BIN" --showpower 2>/dev/null | grep -oiP '(Average Graphics Package Power|Current Socket Graphics Package Power|Socket Graphics Package Power) \(W\):\s*\K[0-9.]+' | sort -n | tail -1)
fi
if [[ -n "$AMD_SMI_BIN" && ( -z "$IDLE_TEMP_MAX" || -z "$IDLE_POWER_MAX" ) ]]; then
    _amd_metric=$("$AMD_SMI_BIN" metric 2>/dev/null)
    if [[ -z "$IDLE_TEMP_MAX" ]]; then
        IDLE_TEMP_MAX=$(printf '%s\n' "$_amd_metric" | grep -E 'HOTSPOT:|JUNCTION:' | grep -oE '[0-9]+(\.[0-9]+)?' | sort -n | tail -1)
        [[ -z "$IDLE_TEMP_MAX" ]] && IDLE_TEMP_MAX=$(printf '%s\n' "$_amd_metric" | grep -E '\bEDGE:' | grep -oE '[0-9]+(\.[0-9]+)?' | sort -n | tail -1)
    fi
    [[ -z "$IDLE_POWER_MAX" ]] && IDLE_POWER_MAX=$(printf '%s\n' "$_amd_metric" | grep -E 'SOCKET_POWER:' | grep -oE '[0-9]+(\.[0-9]+)?' | sort -n | tail -1)
fi
if command -v nvidia-smi &>/dev/null || [[ -n "$ROCM_SMI_BIN" || -n "$AMD_SMI_BIN" ]]; then
    echo "WORKER_GPU_IDLE_TEMP_MAX=${IDLE_TEMP_MAX:-unknown}"
    echo "WORKER_GPU_IDLE_POWER_MAX=${IDLE_POWER_MAX:-unknown}"
    echo "WORKER_GPU_BUSY_COUNT=${IDLE_BUSY:-unknown}"
fi

# --- dmesg error scan (Xids for NVIDIA, amdgpu errors for AMD) ---
if _dmesg_out=$(dmesg -T 2>/dev/null) && [[ -n "$_dmesg_out" ]]; then
    XID_LINES=$(grep -iE "NVRM: Xid" <<< "$_dmesg_out" || true)
    XID_COUNT=$(printf '%s' "$XID_LINES" | grep -c . || true)
    LAST_XID=$(printf '%s\n' "$XID_LINES" | tail -1 | grep -oE 'Xid \(PCI:[^)]*\): [0-9]+' | grep -oE '[0-9]+$' || true)
    echo "WORKER_DMESG_XIDS_COUNT=${XID_COUNT:-0}"
    echo "WORKER_DMESG_XID_LAST=${LAST_XID:-none}"
    AMDGPU_ERR_COUNT=$(grep -cE "amdgpu:.*(error|fault|fail)" <<< "$_dmesg_out" || true)
    echo "WORKER_DMESG_AMDGPU_ERRORS_COUNT=${AMDGPU_ERR_COUNT:-0}"
else
    echo "WORKER_DMESG_XIDS_COUNT=unavailable"
    echo "WORKER_DMESG_XID_LAST=unavailable"
    echo "WORKER_DMESG_AMDGPU_ERRORS_COUNT=unavailable"
fi

# --- NCU ---
NCU_P=$(which ncu 2>/dev/null || echo "")
if [[ -n "$NCU_P" ]]; then
    echo "WORKER_NCU_PATH=$NCU_P"
    echo "WORKER_NCU_VERSION=$(ncu --version 2>/dev/null | grep -oiP 'version\s+\K[0-9.]+' | head -1 || echo unknown)"

    # Live counter-access probe (driver config can pass while counters stay blocked until reload).
    NVCC_T=$(which nvcc 2>/dev/null || echo "")
    if [[ -n "$NVCC_T" ]]; then
        NCU_TEST_SRC=$(mktemp /tmp/ncu_counter_test_XXXX.cu)
        NCU_TEST_BIN="${NCU_TEST_SRC%.cu}"
        cat > "$NCU_TEST_SRC" <<'CUDA_EOF'
__global__ void ncu_counter_test_kernel() { }
int main() { ncu_counter_test_kernel<<<1,1>>>(); cudaDeviceSynchronize(); return 0; }
CUDA_EOF
        if nvcc -o "$NCU_TEST_BIN" "$NCU_TEST_SRC" 2>/dev/null; then
            NCU_COUNTER_TIMEOUT_S="${AUDIT_NCU_COUNTER_TIMEOUT_S:-60}"
            NCU_COUNTER_OUT=$(timeout -k 5 "$NCU_COUNTER_TIMEOUT_S" \
                "$NCU_P" --target-processes all --metrics sm__cycles_elapsed.avg \
                "$NCU_TEST_BIN" 2>&1)
            NCU_COUNTER_RC=$?
            if [[ "$NCU_COUNTER_RC" -eq 124 || "$NCU_COUNTER_RC" -eq 137 ]]; then
                echo "WORKER_NCU_COUNTER_ACCESS=timeout"
            elif echo "$NCU_COUNTER_OUT" | grep -q "ERR_NVGPUCTRPERM"; then
                echo "WORKER_NCU_COUNTER_ACCESS=denied"
            elif [[ "$NCU_COUNTER_RC" -ne 0 ]]; then
                echo "WORKER_NCU_COUNTER_ACCESS=error"
            else
                echo "WORKER_NCU_COUNTER_ACCESS=granted"
            fi
            rm -f "$NCU_TEST_BIN"
        else
            echo "WORKER_NCU_COUNTER_ACCESS=compile-failed"
        fi
        rm -f "$NCU_TEST_SRC"
    else
        echo "WORKER_NCU_COUNTER_ACCESS=no-nvcc"
    fi
else
    echo "WORKER_NCU_PATH="
    echo "WORKER_NCU_VERSION=not-found"
    echo "WORKER_NCU_COUNTER_ACCESS=no-ncu"
fi

# --- NCU profiling permission config (NVreg_RestrictProfilingToAdminUsers) ---
WORKER_NCU_PROFILING_ENABLED=unknown
WORKER_NCU_PROFILING_SOURCE=none
if [[ -r /proc/driver/nvidia/params ]]; then
    WORKER_NCU_PROFILING_SOURCE=/proc/driver/nvidia/params
    if grep -q "RmProfilingAdminOnly: 0" /proc/driver/nvidia/params 2>/dev/null; then
        WORKER_NCU_PROFILING_ENABLED=true
    else
        WORKER_NCU_PROFILING_ENABLED=false
    fi
else
    for conf_file in /etc/modprobe.d/*.conf /etc/modprobe.conf; do
        [[ -f "$conf_file" ]] || continue
        if grep -q "NVreg_RestrictProfilingToAdminUsers=" "$conf_file" 2>/dev/null; then
            WORKER_NCU_PROFILING_ENABLED=false
            WORKER_NCU_PROFILING_SOURCE="$conf_file"
            if grep -q "NVreg_RestrictProfilingToAdminUsers=0" "$conf_file" 2>/dev/null; then
                WORKER_NCU_PROFILING_ENABLED=true
            fi
            break
        fi
    done
fi
echo "WORKER_NCU_PROFILING_ENABLED=${WORKER_NCU_PROFILING_ENABLED}"
echo "WORKER_NCU_PROFILING_SOURCE=${WORKER_NCU_PROFILING_SOURCE}"

# --- perf (Linux performance counters) ---
PERF_P=$(which perf 2>/dev/null || echo "")
PARANOID=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo "unknown")
KPTR=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null || echo "unknown")
echo "WORKER_PERF_EVENT_PARANOID=$PARANOID"
echo "WORKER_KPTR_RESTRICT=$KPTR"
if [[ -n "$PERF_P" ]]; then
    echo "WORKER_PERF_PATH=$PERF_P"

    # Live test: perf stat on a trivial workload
    PERF_STAT_OUT=$(perf stat -e cycles,instructions -- sleep 0.1 2>&1 || true)
    if echo "$PERF_STAT_OUT" | grep -qE "cycles|instructions"; then
        if echo "$PERF_STAT_OUT" | grep -q "<not supported>\|<not counted>"; then
            echo "WORKER_PERF_STAT_ACCESS=partial"
        else
            echo "WORKER_PERF_STAT_ACCESS=granted"
        fi
    else
        echo "WORKER_PERF_STAT_ACCESS=denied"
    fi

    # Live test: perf top (non-interactive snapshot)
    PERF_TOP_OUT=$(timeout 5 perf top --no-tui --stdio -n 1 2>&1 || true)
    if echo "$PERF_TOP_OUT" | grep -qiE "permission denied|Access denied|perf_event_open|Operation not permitted"; then
        echo "WORKER_PERF_TOP_ACCESS=denied"
    elif echo "$PERF_TOP_OUT" | grep -qiE "Error|WARNING|paranoid"; then
        echo "WORKER_PERF_TOP_ACCESS=warning"
    elif [[ -n "$PERF_TOP_OUT" ]]; then
        echo "WORKER_PERF_TOP_ACCESS=granted"
    else
        echo "WORKER_PERF_TOP_ACCESS=denied"
    fi
else
    echo "WORKER_PERF_PATH="
    echo "WORKER_PERF_STAT_ACCESS=no-perf"
    echo "WORKER_PERF_TOP_ACCESS=no-perf"
fi
fi

# --- NVCC ---
collect_worker_cuda_home() {
    local canonical="${CLUSTERMAX_CUDA_CANONICAL_DIR:-/usr/local/cuda}"
    local value="${CUDA_HOME:-}"
    local source="environment"
    local exists=false
    if [[ -z "$value" && -d "$canonical" ]]; then
        value="$canonical"
        source="canonical-path"
    elif [[ -z "$value" ]]; then
        value="none"
        source="not-found"
    fi
    [[ "$value" != "none" && -d "$value" ]] && exists=true
    value=$(printf '%s' "$value" | tr '\r\n' '  ')
    echo "WORKER_CUDA_HOME=$value"
    echo "WORKER_CUDA_HOME_SOURCE=$source"
    echo "WORKER_CUDA_HOME_EXISTS=$exists"
}
collect_worker_cuda_home

NVCC_P=$(which nvcc 2>/dev/null || echo "")
if [[ -n "$NVCC_P" ]]; then
    echo "WORKER_NVCC_PATH=$NVCC_P"
    echo "WORKER_NVCC_VERSION=$($NVCC_P --version 2>/dev/null | grep -oP 'release \K[0-9.]+(, V\K[0-9.]+)?' || echo unknown)"
elif [[ -x /usr/local/cuda/bin/nvcc ]]; then
    # Keep PATH availability distinct from an installed toolkit version. The
    # security policy still needs the latter when an image omitted PATH setup.
    echo "WORKER_NVCC_PATH="
    echo "WORKER_NVCC_VERSION=$(/usr/local/cuda/bin/nvcc --version 2>/dev/null | grep -oP 'release \K[0-9.]+(, V\K[0-9.]+)?' || echo unknown)"
else
    echo "WORKER_NVCC_PATH="
    echo "WORKER_NVCC_VERSION=not-found"
fi

if ! security_checks_only; then
# --- MPI / HPC-X ---
echo "WORKER_CUDA_VISIBLE_DEVICES=${CUDA_VISIBLE_DEVICES:-unset}"
echo "WORKER_NVIDIA_VISIBLE_DEVICES=${NVIDIA_VISIBLE_DEVICES:-unset}"

MPIRUN_P=""
if scale_out_checks_enabled; then
    MPIRUN_P=$(which mpirun 2>/dev/null || echo "")
fi
if [[ -n "$MPIRUN_P" ]]; then
    echo "WORKER_MPIRUN_PATH=$MPIRUN_P"
    MPI_VER=$(mpirun --version 2>/dev/null | head -1 || echo unknown)
    echo "WORKER_MPIRUN_VERSION=${MPI_VER}"
    if echo "$MPI_VER" | grep -qi "hpcx\|hpc-x"; then
        echo "WORKER_HPCX_DETECTED=true"
    elif ompi_info --version 2>/dev/null | grep -qi "hpcx\|hpc.x"; then
        echo "WORKER_HPCX_DETECTED=true"
    elif ompi_info 2>/dev/null | grep -qiE 'MCA (pml|spml): *ucx|MCA coll: *hcoll'; then
        # HPC-X Open MPI ships UCX/HCOLL MCA components even when version lacks "hpcx".
        echo "WORKER_HPCX_DETECTED=true"
    elif [[ "$(readlink -f "$MPIRUN_P" 2>/dev/null)" == *hpcx* ]]; then
        echo "WORKER_HPCX_DETECTED=true"
    else
        echo "WORKER_HPCX_DETECTED=false"
    fi
else
    echo "WORKER_MPIRUN_PATH="
    echo "WORKER_MPIRUN_VERSION=not-found"
    echo "WORKER_HPCX_DETECTED=false"
fi

# --- NCCL ---
# Prune Enroot/Pyxis data trees (partial image imports are not host NCCL).
find_host_nccl_candidates() {
    find /usr /opt /lib /lib64 \
        \( -path '*/enroot-data' -o -path '*/enroot-data/*' \
           -o -path '*/enroot-cache' -o -path '*/enroot-cache/*' \) -prune \
        -o -name 'libnccl.so*' -print 2>/dev/null
}
NCCL_L=$(find_host_nccl_candidates | head -1 || echo "")
if [[ -n "$NCCL_L" ]]; then
    echo "WORKER_NCCL_LIB=$NCCL_L"
    NCCL_V=$(strings "$NCCL_L" 2>/dev/null | grep -oP 'NCCL version \K[0-9.]+' | head -1 || echo "")
    [[ -z "$NCCL_V" ]] && NCCL_V=$(strings "$NCCL_L" 2>/dev/null | grep -oP '^[0-9]+\.[0-9]+\.[0-9]+$' | head -1 || echo installed)
    echo "WORKER_NCCL_VERSION=$NCCL_V"
else
    echo "WORKER_NCCL_LIB="
    echo "WORKER_NCCL_VERSION=not-found"
fi

# --- /etc/nccl.conf overrides ---
if scale_out_checks_enabled \
        && [[ -f /etc/nccl.conf ]] \
        && grep -qE "NCCL_MIN_NCHANNELS|NCCL_PROTO|NCCL_ALGO" /etc/nccl.conf 2>/dev/null; then
    echo "WORKER_NCCL_CONF_OVERRIDES=true"
else
    echo "WORKER_NCCL_CONF_OVERRIDES=false"
fi

NCCL_GID_VAL=""
if scale_out_checks_enabled && [[ -f /etc/nccl.conf ]]; then
    NCCL_GID_VAL=$(grep -oP '^\s*NCCL_IB_GID_INDEX\s*=\s*\K\d+' /etc/nccl.conf 2>/dev/null | head -1)
fi
echo "WORKER_NCCL_GID_INDEX=${NCCL_GID_VAL:-unset}"

# --- MOFED / DOCA-OFED version ---
_mofed_mlx5_path="${CLUSTERMAX_MLX5_VERSION_PATH:-/sys/module/mlx5_core/version}"
_mofed_opt_dir="${CLUSTERMAX_OPT_MELLANOX_DIR:-/opt/mellanox}"
WORKER_MOFED_VERSION=none
WORKER_MOFED_FLAVOR=none
WORKER_MLX5_DRIVER_VERSION=unknown
if ! scale_out_checks_enabled; then
    :
elif command -v ofed_info &>/dev/null; then
    WORKER_MLX5_DRIVER_VERSION=$(cat "$_mofed_mlx5_path" 2>/dev/null || echo unknown)
    WORKER_MOFED_VERSION=$(ofed_info -s 2>/dev/null | grep -oP 'MLNX_OFED_LINUX-\K[0-9.-]+' || echo "unknown")
    WORKER_MOFED_FLAVOR=mlnx-ofed
elif [[ -f /etc/mlnx-release ]]; then
    WORKER_MLX5_DRIVER_VERSION=$(cat "$_mofed_mlx5_path" 2>/dev/null || echo unknown)
    WORKER_MOFED_VERSION=$(head -1 /etc/mlnx-release 2>/dev/null || echo "unknown")
    WORKER_MOFED_FLAVOR=mlnx-ofed
else
    WORKER_MLX5_DRIVER_VERSION=$(cat "$_mofed_mlx5_path" 2>/dev/null || echo unknown)
    _rc_ver=""
    if command -v dpkg-query &>/dev/null; then
        _rc_ver=$(dpkg-query -W -f='${Version}' rdma-core 2>/dev/null || echo "")
    elif command -v rpm &>/dev/null; then
        _rc_ver=$(rpm -q --qf '%{VERSION}-%{RELEASE}' rdma-core 2>/dev/null | grep -vi 'not installed' || echo "")
    fi
    if [[ "$_rc_ver" == *mlnx* ]]; then
        WORKER_MOFED_VERSION="DOCA-OFED rdma-core ${_rc_ver}"
        WORKER_MOFED_FLAVOR=doca-ofed
    elif [[ -d "$_mofed_opt_dir" && "$WORKER_MLX5_DRIVER_VERSION" != unknown ]]; then
        WORKER_MOFED_VERSION="DOCA-OFED mlx5_core ${WORKER_MLX5_DRIVER_VERSION}"
        WORKER_MOFED_FLAVOR=doca-ofed
    fi
fi
echo "WORKER_MOFED_VERSION=${WORKER_MOFED_VERSION}"
echo "WORKER_MOFED_FLAVOR=${WORKER_MOFED_FLAVOR}"
echo "WORKER_MLX5_DRIVER_VERSION=${WORKER_MLX5_DRIVER_VERSION}"

# --- NVIDIA HPC SDK ---
WORKER_NVHPC_INSTALLED=false
WORKER_NVHPC_PATH=
WORKER_NVHPC_VERSION=unknown
WORKER_NVHPC_NVC_VERSION=not-found
WORKER_NVHPC_NVCXX_VERSION=not-found
WORKER_NVHPC_NVFORTRAN_VERSION=not-found
WORKER_NVHPC_COMPILERS_OK=false
WORKER_NVHPC_COMPONENTS_OK=false
WORKER_NVHPC_COMPONENTS_MISSING=not-checked
NVHPC_CONFIGURED_ROOT="${CLUSTERMAX_NVHPC_ROOT:-/opt/nvidia/hpc_sdk}"
if [[ -d "$NVHPC_CONFIGURED_ROOT" ]]; then
    WORKER_NVHPC_PATH="$NVHPC_CONFIGURED_ROOT"
else
    NVHPC_ALT=
    if [[ -z "${CLUSTERMAX_NVHPC_ROOT:-}" ]]; then
        NVHPC_ALT=$(find /opt -maxdepth 4 -type d -name "hpc_sdk" 2>/dev/null | head -1)
    fi
    if [[ -n "$NVHPC_ALT" ]]; then
        WORKER_NVHPC_PATH="$NVHPC_ALT"
    fi
fi
if [[ -n "$WORKER_NVHPC_PATH" ]]; then
    WORKER_NVHPC_RELEASE_ROOT=$(find "$WORKER_NVHPC_PATH" -mindepth 2 -maxdepth 2 \
        -type d 2>/dev/null \
        | awk -F/ '$NF ~ /^[0-9]+\.[0-9]+$/ {print}' | sort -V | tail -1)
    if [[ -n "$WORKER_NVHPC_RELEASE_ROOT" ]]; then
        WORKER_NVHPC_INSTALLED=true
        WORKER_NVHPC_VERSION="${WORKER_NVHPC_RELEASE_ROOT##*/}"
        NVHPC_COMPILER_BIN="$WORKER_NVHPC_RELEASE_ROOT/compilers/bin"
        nvhpc_tool_version() {
            local tool="$1"
            [[ -x "$tool" ]] || { printf '%s\n' not-found; return; }
            "$tool" --version 2>/dev/null \
                | grep -oE '[0-9]{2}\.[0-9]{1,2}' | head -1 \
                || printf '%s\n' unknown
        }
        WORKER_NVHPC_NVC_VERSION=$(nvhpc_tool_version "$NVHPC_COMPILER_BIN/nvc")
        WORKER_NVHPC_NVCXX_VERSION=$(nvhpc_tool_version "$NVHPC_COMPILER_BIN/nvc++")
        WORKER_NVHPC_NVFORTRAN_VERSION=$(nvhpc_tool_version "$NVHPC_COMPILER_BIN/nvfortran")
        if [[ "$WORKER_NVHPC_NVC_VERSION" == "$WORKER_NVHPC_VERSION" \
                && "$WORKER_NVHPC_NVCXX_VERSION" == "$WORKER_NVHPC_VERSION" \
                && "$WORKER_NVHPC_NVFORTRAN_VERSION" == "$WORKER_NVHPC_VERSION" ]]; then
            WORKER_NVHPC_COMPILERS_OK=true
        fi

        NVHPC_MISSING=()
        nvhpc_require_file() {
            local label="$1" pattern="$2"
            find "$WORKER_NVHPC_RELEASE_ROOT" \( -type f -o -type l \) \
                -name "$pattern" -print -quit \
                2>/dev/null | grep -q . || NVHPC_MISSING+=("$label")
        }
        nvhpc_require_dir() {
            local label="$1" pattern="$2"
            find "$WORKER_NVHPC_RELEASE_ROOT" -type d -name "$pattern" -print -quit \
                2>/dev/null | grep -q . || NVHPC_MISSING+=("$label")
        }
        nvhpc_require_file nccl 'libnccl.so*'
        nvhpc_require_dir hpcx 'hpcx*'
        nvhpc_require_file nvshmem 'libnvshmem*.so*'
        nvhpc_require_file cublas 'libcublas.so*'
        nvhpc_require_file cufft 'libcufft.so*'
        nvhpc_require_file curand 'libcurand.so*'
        nvhpc_require_file cusolver 'libcusolver.so*'
        nvhpc_require_file cusparse 'libcusparse.so*'
        nvhpc_require_file cutensor 'libcutensor.so*'
        nvhpc_require_file ncu ncu
        nvhpc_require_file nsys nsys
        nvhpc_require_file cuda-gdb cuda-gdb
        nvhpc_require_dir thrust thrust
        nvhpc_require_dir cub cub
        nvhpc_require_file scalapack 'libscalapack.so*'
        # aarch64 SDK ships NVPL instead of OpenBLAS.
        if [[ "$(uname -m 2>/dev/null)" == aarch64 ]]; then
            nvhpc_require_file nvpl 'libnvpl*.so*'
        else
            nvhpc_require_file openblas 'libopenblas.so*'
        fi
        if [[ ${#NVHPC_MISSING[@]} -eq 0 ]]; then
            WORKER_NVHPC_COMPONENTS_OK=true
            WORKER_NVHPC_COMPONENTS_MISSING=none
        else
            WORKER_NVHPC_COMPONENTS_MISSING=$(IFS=,; printf '%s' "${NVHPC_MISSING[*]}")
        fi
    fi
fi
echo "WORKER_NVHPC_INSTALLED=${WORKER_NVHPC_INSTALLED}"
echo "WORKER_NVHPC_PATH=${WORKER_NVHPC_PATH}"
echo "WORKER_NVHPC_VERSION=${WORKER_NVHPC_VERSION}"
echo "WORKER_NVHPC_NVC_VERSION=${WORKER_NVHPC_NVC_VERSION}"
echo "WORKER_NVHPC_NVCXX_VERSION=${WORKER_NVHPC_NVCXX_VERSION}"
echo "WORKER_NVHPC_NVFORTRAN_VERSION=${WORKER_NVHPC_NVFORTRAN_VERSION}"
echo "WORKER_NVHPC_COMPILERS_OK=${WORKER_NVHPC_COMPILERS_OK}"
echo "WORKER_NVHPC_COMPONENTS_OK=${WORKER_NVHPC_COMPONENTS_OK}"
echo "WORKER_NVHPC_COMPONENTS_MISSING=${WORKER_NVHPC_COMPONENTS_MISSING}"

# --- HPC-X install tree under /opt ---
WORKER_HPCX_OPT_PATH=""
if scale_out_checks_enabled; then
    WORKER_HPCX_OPT_PATH=$(find /opt -maxdepth 3 -type d -name "hpcx*" 2>/dev/null | head -1)
fi
echo "WORKER_HPCX_OPT_PATH=${WORKER_HPCX_OPT_PATH}"

# --- SHARP (in-network reductions) ---
WORKER_SHARP_HELLO_PATH=""
WORKER_SHARP_ENV=false
if scale_out_checks_enabled; then
    WORKER_SHARP_HELLO_PATH=$(command -v sharp_hello 2>/dev/null || find /opt /usr -name "sharp_hello" 2>/dev/null | head -1 || echo "")
    [[ -n "${SHARP_HOME:-}" || -n "${HPCX_SHARP_DIR:-}" ]] && WORKER_SHARP_ENV=true
fi
echo "WORKER_SHARP_HELLO_PATH=${WORKER_SHARP_HELLO_PATH}"
echo "WORKER_SHARP_ENV=${WORKER_SHARP_ENV}"
WORKER_SHARP_AM_KEY_CONFIGURED=false
WORKER_SHARP_CONF=
if scale_out_checks_enabled; then
    for SHARP_CONF in /etc/sharp/sharp_am_auth.conf /opt/mellanox/sharp/share/sharp/conf/sharp_am.cfg; do
        if [[ -f "$SHARP_CONF" ]]; then
            WORKER_SHARP_CONF="$SHARP_CONF"
            AM_KEY=$(grep -iE "am_key|amkey|key" "$SHARP_CONF" 2>/dev/null | grep -v "^#" | head -1 || echo "")
            [[ -n "$AM_KEY" ]] && WORKER_SHARP_AM_KEY_CONFIGURED=true
            break
        fi
    done
fi
echo "WORKER_SHARP_AM_KEY_CONFIGURED=${WORKER_SHARP_AM_KEY_CONFIGURED}"
echo "WORKER_SHARP_CONF=${WORKER_SHARP_CONF}"
fi

if ! security_checks_only; then
# --- Slurm worker daemon ---
WORKER_SLURMD_RUNNING=false
if command -v pgrep >/dev/null 2>&1 && pgrep -x slurmd >/dev/null 2>&1; then
    WORKER_SLURMD_RUNNING=true
fi
echo "WORKER_SLURMD_RUNNING=${WORKER_SLURMD_RUNNING}"

# --- Monitoring services ---
WORKER_MONITORING_CHECK_OK=false
WORKER_DCGM_EXPORTER_DETECTED=false
WORKER_NODE_EXPORTER_DETECTED=false
WORKER_GRAFANA_DETECTED=false
WORKER_MONITORING_LISTENING=""

if command -v ss >/dev/null 2>&1; then
    if monitoring_output=$(ss -tln 2>/dev/null); then
        WORKER_MONITORING_LISTENING=$(awk 'NR>1 {print $4}' <<< "$monitoring_output")
        WORKER_MONITORING_CHECK_OK=true
    fi
elif command -v netstat >/dev/null 2>&1; then
    if monitoring_output=$(netstat -tln 2>/dev/null); then
        WORKER_MONITORING_LISTENING=$(awk 'NR>2 {print $4}' <<< "$monitoring_output")
        WORKER_MONITORING_CHECK_OK=true
    fi
fi

grep -qE ':9400([[:space:]]|$)' <<< "$WORKER_MONITORING_LISTENING" && WORKER_DCGM_EXPORTER_DETECTED=true
grep -qE ':9100([[:space:]]|$)' <<< "$WORKER_MONITORING_LISTENING" && WORKER_NODE_EXPORTER_DETECTED=true
grep -qE ':3000([[:space:]]|$)' <<< "$WORKER_MONITORING_LISTENING" && WORKER_GRAFANA_DETECTED=true

if command -v systemctl >/dev/null 2>&1; then
    systemctl is-active dcgm-exporter >/dev/null 2>&1 && WORKER_DCGM_EXPORTER_DETECTED=true
    systemctl is-active grafana-server >/dev/null 2>&1 && WORKER_GRAFANA_DETECTED=true
    if systemctl is-active node-exporter >/dev/null 2>&1 \
            || systemctl is-active prometheus-node-exporter >/dev/null 2>&1; then
        WORKER_NODE_EXPORTER_DETECTED=true
    fi
fi

if command -v pgrep >/dev/null 2>&1; then
    pgrep -x dcgm-exporter >/dev/null 2>&1 && WORKER_DCGM_EXPORTER_DETECTED=true
    pgrep -x 'node_exporter|prometheus-node' >/dev/null 2>&1 && WORKER_NODE_EXPORTER_DETECTED=true
    if pgrep -x grafana >/dev/null 2>&1 \
            || pgrep -x grafana-server >/dev/null 2>&1; then
        WORKER_GRAFANA_DETECTED=true
    fi
fi

echo "WORKER_MONITORING_CHECK_OK=${WORKER_MONITORING_CHECK_OK}"
echo "WORKER_DCGM_EXPORTER_DETECTED=${WORKER_DCGM_EXPORTER_DETECTED}"
echo "WORKER_NODE_EXPORTER_DETECTED=${WORKER_NODE_EXPORTER_DETECTED}"
echo "WORKER_GRAFANA_DETECTED=${WORKER_GRAFANA_DETECTED}"
echo "WORKER_MONITORING_LISTENING=$(printf '%s' "$WORKER_MONITORING_LISTENING" | tr '\n' '|')"

# --- DCGM ---
WORKER_HEALTH_PROGRAM_DCGM=false
WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE=none
if command -v scontrol &>/dev/null; then
    WORKER_HEALTH_PROGRAM=$(scontrol show config 2>/dev/null \
        | awk '$1 == "HealthCheckProgram" {print $3; exit}')
    if [[ -r "$WORKER_HEALTH_PROGRAM" ]]; then
        if grep -qiE 'dcgm|dcgmi|nv-hostengine' "$WORKER_HEALTH_PROGRAM" 2>/dev/null; then
            WORKER_HEALTH_PROGRAM_DCGM=true
            WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE="$WORKER_HEALTH_PROGRAM"
        else
            WORKER_HEALTH_DIR=$(dirname "$WORKER_HEALTH_PROGRAM")
            for WORKER_HEALTH_PLUGIN_DIR in \
                    "$WORKER_HEALTH_DIR/checks.d" \
                    "$WORKER_HEALTH_DIR/checks.d.custom"; do
                [[ -d "$WORKER_HEALTH_PLUGIN_DIR" ]] || continue
                while IFS= read -r WORKER_HEALTH_PLUGIN; do
                    if grep -qiE 'dcgm|dcgmi|nv-hostengine' "$WORKER_HEALTH_PLUGIN" 2>/dev/null; then
                        WORKER_HEALTH_PROGRAM_DCGM=true
                        WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE="$WORKER_HEALTH_PLUGIN"
                        break 2
                    fi
                done < <(find -L "$WORKER_HEALTH_PLUGIN_DIR" -maxdepth 1 \
                    -type f -perm -u+x 2>/dev/null | sort)
            done
        fi
    fi
fi
echo "WORKER_HEALTH_PROGRAM_DCGM=${WORKER_HEALTH_PROGRAM_DCGM}"
echo "WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE=${WORKER_HEALTH_PROGRAM_DCGM_EVIDENCE}"

# --- NHC (Node Health Check) ---
WORKER_NHC_INSTALLED=false
WORKER_NHC_PATH=none
if command -v nhc &>/dev/null; then
    WORKER_NHC_INSTALLED=true
    WORKER_NHC_PATH=$(command -v nhc)
elif [[ -x /usr/sbin/nhc || -x /usr/local/sbin/nhc ]]; then
    WORKER_NHC_INSTALLED=true
    WORKER_NHC_PATH=$(ls /usr/sbin/nhc /usr/local/sbin/nhc 2>/dev/null | head -1)
fi
WORKER_NHC_CONF_CHECKS=0
if [[ -f /etc/nhc/nhc.conf ]]; then
    WORKER_NHC_CONF_CHECKS=$(grep -cv -E '^\s*(#|$)' /etc/nhc/nhc.conf 2>/dev/null || true)
    WORKER_NHC_CONF_CHECKS=${WORKER_NHC_CONF_CHECKS:-0}
fi
echo "WORKER_NHC_INSTALLED=${WORKER_NHC_INSTALLED}"
echo "WORKER_NHC_PATH=${WORKER_NHC_PATH}"
echo "WORKER_NHC_CONF_CHECKS=${WORKER_NHC_CONF_CHECKS}"
fi

# Query DCGM health watches across all GPU-holding groups (sets DCGM_WATCH_*).
dcgm_watch_state() {
    local groups gid ents out all="" seen="" read_any=false
    DCGM_WATCH_QUERY=failed DCGM_WATCH_GROUPS="" DCGM_WATCH_GPUS=""
    groups=$("$@" group -l 2>/dev/null) || return 0
    while IFS=$'\t' read -r gid ents; do
        all+="$ents,"
        out=$("$@" health -g "$gid" -f 2>/dev/null) || continue
        read_any=true
        grep -qE '\|[[:space:]]*On[[:space:]]*\|' <<< "$out" \
            && seen+="$ents," DCGM_WATCH_GROUPS+="${DCGM_WATCH_GROUPS:+,}$gid"
    done < <(awk -F'|' 'function out() { if (id != "" && ents ~ /GPU [0-9]/) print id "\t" ents; id = ""; ents = "" }
        /-> Group ID/ { out(); id = $3; gsub(/[[:space:]]/, "", id); cont = 0; next }
        /-> Entities/ { ents = $3; cont = 1; next }
        cont && NF >= 3 && $2 ~ /^[[:space:]]*$/ { ents = ents "," $3; next }
        { cont = 0 } END { out() }' <<< "$groups")
    $read_any || return 0
    all=$(grep -oE 'GPU [0-9]+' <<< "$all" | sort -u | wc -l)
    seen=$(grep -oE 'GPU [0-9]+' <<< "$seen" | sort -u | wc -l)
    DCGM_WATCH_GPUS="${seen}/${all}"
    if (( all > 0 && seen == all )); then DCGM_WATCH_QUERY=active-watches; else DCGM_WATCH_QUERY=no-watches; fi
}

if ! security_checks_only && (systemctl is-active dcgm &>/dev/null || pgrep nv-hostengine &>/dev/null); then
    echo "WORKER_DCGM_ACTIVE=true"
else
    echo "WORKER_DCGM_ACTIVE=false"
fi
if command -v dcgmi &>/dev/null; then
    echo "WORKER_DCGM_VERSION=$(dcgmi --version 2>/dev/null | grep -m1 -v '^[[:space:]]*$' || echo unknown)"
    if ! security_checks_only; then
    # Read-only DCGM health-watches probe (never mutate watches; enabling watches can trigger site drains).
    dcgm_watch_state dcgmi
    echo "WORKER_DCGM_HEALTH_OK=$([[ $DCGM_WATCH_QUERY == active-watches ]] && echo true || echo false)"
    echo "WORKER_DCGM_HEALTH_QUERY=${DCGM_WATCH_QUERY}"
    echo "WORKER_DCGM_HEALTH_GROUPS=${DCGM_WATCH_GROUPS}"
    echo "WORKER_DCGM_HEALTH_GPUS=${DCGM_WATCH_GPUS}"
    timeout 60 dcgmi diag -r 1 >/dev/null 2>&1
    DCGM_DIAG_R1_RC=$?
    if [[ $DCGM_DIAG_R1_RC -eq 0 ]]; then
        echo "WORKER_DCGM_DIAG_R1=pass"
    elif [[ $DCGM_DIAG_R1_RC -eq 124 ]]; then
        echo "WORKER_DCGM_DIAG_R1=timeout"
    else
        echo "WORKER_DCGM_DIAG_R1=fail"
    fi

    if [[ "${AUDIT_DCGM_DIAG_R2:-false}" == "true" || "${AUDIT_DCGM_DIAG_R2:-0}" == "1" ]]; then
        # Level 2 can take over ten minutes on an eight-GPU Hopper system.
        timeout 900 dcgmi diag -r 2 >/dev/null 2>&1
        DCGM_DIAG_R2_RC=$?
        if [[ $DCGM_DIAG_R2_RC -eq 0 ]]; then
            echo "WORKER_DCGM_DIAG_R2=pass"
        elif [[ $DCGM_DIAG_R2_RC -eq 124 ]]; then
            echo "WORKER_DCGM_DIAG_R2=timeout"
        else
            echo "WORKER_DCGM_DIAG_R2=fail"
        fi
    else
        echo "WORKER_DCGM_DIAG_R2=skipped"
    fi
    else
        echo "WORKER_DCGM_HEALTH_OK=skipped"
        echo "WORKER_DCGM_HEALTH_QUERY=skipped"
        echo "WORKER_DCGM_DIAG_R1=skipped"
        echo "WORKER_DCGM_DIAG_R2=skipped"
    fi
else
    echo "WORKER_DCGM_VERSION=not-found"
    echo "WORKER_DCGM_HEALTH_OK=false"
    echo "WORKER_DCGM_HEALTH_QUERY=no-dcgmi"
    echo "WORKER_DCGM_DIAG_R1=no-dcgmi"
    echo "WORKER_DCGM_DIAG_R2=no-dcgmi"
fi

# Local PCI security inventory is independent of the scale-out fabric.
# Confirm empty lspci against a readable empty sysfs PCI dir to distinguish empty VMs from broken lspci.
SECURITY_PCI_SYSFS="${CLUSTERMAX_AUDIT_ROOT:-}/sys/bus/pci/devices"
security_pci_bus_confirmed_empty() {
    local listing
    [[ -d "$SECURITY_PCI_SYSFS" ]] || return 1
    listing=$(ls -A "$SECURITY_PCI_SYSFS" 2>/dev/null) || return 1
    [[ -z "$listing" ]]
}

# NVIDIA PCI presence (any 10de vendor entry) for security version applicability.
WORKER_SECURITY_GPU_INVENTORY_COMPLETE=false
WORKER_SECURITY_NVIDIA_GPU_PRESENT=unknown
if command -v lspci >/dev/null 2>&1; then
    if SECURITY_GPU_PCI_LISTING=$(lspci -n 2>/dev/null); then
        if [[ -n "$SECURITY_GPU_PCI_LISTING" ]]; then
            WORKER_SECURITY_GPU_INVENTORY_COMPLETE=true
            if grep -qiE '(^| )10de:' <<< "$SECURITY_GPU_PCI_LISTING"; then
                WORKER_SECURITY_NVIDIA_GPU_PRESENT=true
            else
                WORKER_SECURITY_NVIDIA_GPU_PRESENT=false
            fi
        elif security_pci_bus_confirmed_empty; then
            WORKER_SECURITY_GPU_INVENTORY_COMPLETE=true
            WORKER_SECURITY_NVIDIA_GPU_PRESENT=false
        fi
    fi
fi
echo "WORKER_SECURITY_GPU_INVENTORY_COMPLETE=${WORKER_SECURITY_GPU_INVENTORY_COMPLETE}"
echo "WORKER_SECURITY_NVIDIA_GPU_PRESENT=${WORKER_SECURITY_NVIDIA_GPU_PRESENT}"

# --- InfiniBand devices ---
if scale_out_checks_enabled; then
IB_DEVS=$(ls /sys/class/infiniband/ 2>/dev/null | grep -v bond | tr '\n' ',' | sed 's/,$//')
echo "WORKER_IB_DEVICES=$IB_DEVS"

for dev in $(ls /sys/class/infiniband/ 2>/dev/null | grep -v bond); do
    rate=$(cat /sys/class/infiniband/${dev}/ports/1/rate 2>/dev/null || echo unknown)
    state=$(cat /sys/class/infiniband/${dev}/ports/1/state 2>/dev/null | grep -oP '\d+: \K\w+' || echo unknown)
    link_layer=$(cat /sys/class/infiniband/${dev}/ports/1/link_layer 2>/dev/null || echo unknown)
    pci_vendor=$(cat /sys/class/infiniband/${dev}/device/vendor 2>/dev/null || echo unknown)
    pci_device=$(cat /sys/class/infiniband/${dev}/device/device 2>/dev/null || echo unknown)
    hca_type=$(cat /sys/class/infiniband/${dev}/hca_type 2>/dev/null || echo unknown)
    fw_ver=$(cat /sys/class/infiniband/${dev}/fw_ver 2>/dev/null || echo unknown)
    echo "WORKER_IB_RATE_${dev}=${rate}"
    echo "WORKER_IB_STATE_${dev}=${state}"
    echo "WORKER_IB_LINK_LAYER_${dev}=${link_layer}"
    echo "WORKER_IB_PCI_VENDOR_${dev}=${pci_vendor}"
    echo "WORKER_IB_PCI_DEVICE_${dev}=${pci_device}"
    echo "WORKER_IB_HCA_TYPE_${dev}=${hca_type}"
    echo "WORKER_IB_FW_VER_${dev}=${fw_ver}"

    # PKeys. A port can expose 128 slots, and a few sysfs reads can block.
    # Read slots 0..15 by index on active ports (globbing sorts lexicographically).
    pkeys=""
    if [[ "$state" == "ACTIVE" ]]; then
        ib_pkey_dir="${CLUSTERMAX_AUDIT_ROOT:-}/sys/class/infiniband/${dev}/ports/1/pkeys"
        for ((idx=0; idx<=15; idx++)); do
            pf="${ib_pkey_dir}/${idx}"
            [[ -e "$pf" ]] || continue
            v=$(timeout 1s cat "$pf" 2>/dev/null | tr -d '[:space:]' || true)
            [[ "$v" != "0x0000" && -n "$v" ]] && pkeys="${pkeys}${v},"
        done
    fi
    pkeys="${pkeys%,}"
    echo "WORKER_PKEYS_${dev}=${pkeys}"

    if grep -rl "RoCE v2\|roce_v2\|RoCEv2" /sys/class/infiniband/${dev}/ports/1/gid_attrs/types/ 2>/dev/null | grep -q .; then
        echo "WORKER_ROCE_${dev}=true"
    else
        echo "WORKER_ROCE_${dev}=false"
    fi
done

# Security inventory includes logical/bonded devices (excluded from benchmark rails above).
# Mark complete only if sysfs lists an HCA or lspci confirms no NVIDIA (15b3) NIC on the PCI bus.
SECURITY_NIC_SYSFS="${CLUSTERMAX_AUDIT_ROOT:-}/sys/class/infiniband"
WORKER_SECURITY_NIC_INVENTORY_COMPLETE=false
SECURITY_NIC_DEVICES_SEEN=false
if [[ -d "$SECURITY_NIC_SYSFS" ]]; then
    for ib_path in "$SECURITY_NIC_SYSFS"/*; do
        [[ -e "$ib_path" ]] || continue
        SECURITY_NIC_DEVICES_SEEN=true
        dev=$(basename "$ib_path")
        pci_vendor=$(cat "$ib_path/device/vendor" 2>/dev/null || echo unknown)
        fw_ver=$(cat "$ib_path/fw_ver" 2>/dev/null || echo unknown)
        echo "WORKER_SECURITY_NIC_PCI_VENDOR_${dev}=${pci_vendor}"
        echo "WORKER_SECURITY_NIC_FW_VER_${dev}=${fw_ver}"
    done
fi
if [[ "$SECURITY_NIC_DEVICES_SEEN" == true ]]; then
    WORKER_SECURITY_NIC_INVENTORY_COMPLETE=true
elif command -v lspci >/dev/null 2>&1; then
    if SECURITY_NIC_PCI_LISTING=$(lspci -n 2>/dev/null); then
        if [[ -n "$SECURITY_NIC_PCI_LISTING" ]] \
            && ! grep -qiE '(^| )15b3:' <<< "$SECURITY_NIC_PCI_LISTING"; then
            WORKER_SECURITY_NIC_INVENTORY_COMPLETE=true
        elif [[ -z "$SECURITY_NIC_PCI_LISTING" ]] \
            && security_pci_bus_confirmed_empty; then
            WORKER_SECURITY_NIC_INVENTORY_COMPLETE=true
        fi
    fi
fi
echo "WORKER_SECURITY_NIC_INVENTORY_COMPLETE=${WORKER_SECURITY_NIC_INVENTORY_COMPLETE}"

if ! security_checks_only; then
# AWS EFA detection (PCI vendor 0x1d0f).
EFA_DEVS=""
if [[ -d /sys/class/infiniband ]]; then
    for d in /sys/class/infiniband/*; do
        [[ -d "$d" ]] || continue
        v=$(cat "$d/device/vendor" 2>/dev/null || echo "")
        if [[ "$v" == "0x1d0f" ]]; then
            EFA_DEVS="${EFA_DEVS}$(basename "$d"),"
        fi
    done
fi
EFA_DEVS="${EFA_DEVS%,}"
echo "WORKER_EFA_DEVICES=${EFA_DEVS}"
if [[ -x /opt/amazon/efa/bin/fi_info ]] || command -v fi_info &>/dev/null; then
    echo "WORKER_EFA_LIBFABRIC=true"
else
    echo "WORKER_EFA_LIBFABRIC=false"
fi

check_netutil() {
    key="$1"
    binary="$2"
    shift 2
    path=$(command -v "$binary" 2>/dev/null || echo "")
    echo "WORKER_NETUTIL_${key}_PATH=$path"
    if [[ -z "$path" ]]; then
        echo "WORKER_NETUTIL_${key}_STATUS=not-found"
        return
    fi
    timeout 10 "$binary" "$@" >/dev/null 2>&1
    rc=$?
    if [[ $rc -eq 0 ]]; then
        echo "WORKER_NETUTIL_${key}_STATUS=pass"
    elif [[ $rc -eq 124 ]]; then
        echo "WORKER_NETUTIL_${key}_STATUS=timeout"
    else
        echo "WORKER_NETUTIL_${key}_STATUS=fail"
    fi
}

check_netutil IBDEV2NETDEV ibdev2netdev -v
check_netutil IBV_DEVICES ibv_devices
check_netutil RDMA_LINK_SHOW rdma link show
check_netutil RDMA_DEV_SHOW rdma dev show
check_netutil IBSTAT ibstat
check_netutil IBSTATUS ibstatus
check_netutil LSPCI lspci -D

# --- ibhosts for tenant isolation ---
if command -v ibhosts &>/dev/null; then
    _ibhosts_out=$(ibhosts 2>/dev/null || true)
    if [[ -n "$_ibhosts_out" ]]; then
        CNT=$(printf '%s\n' "$_ibhosts_out" | wc -l | tr -d '[:space:]')
        SAMPLE=$(printf '%s\n' "$_ibhosts_out" | head -5 | tr '\n' '|' | sed "s/'//g")
    else
        CNT=0
        SAMPLE=""
    fi
    echo "WORKER_IBHOSTS_COUNT=${CNT:-0}"
    echo "WORKER_IBHOSTS_SAMPLE=$SAMPLE"
fi
fi
else
    echo "WORKER_IB_DEVICES="
    echo "WORKER_SECURITY_NIC_INVENTORY_COMPLETE=false"
    echo "WORKER_EFA_DEVICES="
    echo "WORKER_EFA_LIBFABRIC=false"
    echo "WORKER_IBHOSTS_COUNT=0"
    echo "WORKER_IBHOSTS_SAMPLE="
fi

if ! security_checks_only; then
# --- InfiniBand control-plane queries ---
WORKER_SAQUERY_STATUS=not-found
WORKER_SAQUERY_NODE_RECORDS=0
WORKER_SAQUERY_ACCESS=unverified
WORKER_SAQUERY_RC=127
if command -v saquery >/dev/null 2>&1; then
    WORKER_SAQUERY_OUTPUT=$(timeout 15 saquery NodeRecord 2>/dev/null)
    WORKER_SAQUERY_RC=$?
    [[ "$WORKER_SAQUERY_RC" -eq 0 ]] && WORKER_SAQUERY_ACCESS=current-user
fi
if [[ "$WORKER_SAQUERY_RC" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
    WORKER_SAQUERY_OUTPUT=$(timeout 15 sudo -n saquery NodeRecord 2>/dev/null)
    WORKER_SAQUERY_RC=$?
    [[ "$WORKER_SAQUERY_RC" -eq 0 ]] && WORKER_SAQUERY_ACCESS=sudo
fi
if [[ "$WORKER_SAQUERY_RC" -eq 0 ]]; then
    WORKER_SAQUERY_STATUS=pass
    WORKER_SAQUERY_NODE_RECORDS=$(printf '%s\n' "$WORKER_SAQUERY_OUTPUT" \
        | grep -c 'NodeDescription' | tr -d '[:space:]' || true)
elif [[ "$WORKER_SAQUERY_RC" -eq 124 ]]; then
    WORKER_SAQUERY_STATUS=timeout
elif [[ "$WORKER_SAQUERY_RC" -ne 127 ]]; then
    WORKER_SAQUERY_STATUS=fail
fi
echo "WORKER_SAQUERY_ACCESS=${WORKER_SAQUERY_ACCESS}"

WORKER_SMINFO_STATUS=not-found
WORKER_SM_LID=unknown
if command -v sminfo >/dev/null 2>&1; then
    WORKER_SMINFO_OUTPUT=$(timeout 15 sminfo 2>/dev/null)
    WORKER_SMINFO_RC=$?
    if [[ "$WORKER_SMINFO_RC" -eq 0 && -n "$WORKER_SMINFO_OUTPUT" ]]; then
        WORKER_SMINFO_STATUS=pass
        WORKER_SM_LID=$(printf '%s\n' "$WORKER_SMINFO_OUTPUT" \
            | sed -nE 's/.*[Ss][Mm][[:space:]_-]*[Ll][Ii][Dd][[:space:]:]*([0-9]+).*/\1/p' \
            | head -1)
        [[ -n "$WORKER_SM_LID" ]] || WORKER_SM_LID=unknown
    elif [[ "$WORKER_SMINFO_RC" -eq 124 ]]; then
        WORKER_SMINFO_STATUS=timeout
    else
        WORKER_SMINFO_STATUS=fail
    fi
fi

WORKER_OPENSM_RUNNING=false
WORKER_IB_SM_KEY_CONFIGURED=unknown
WORKER_IB_SM_KEY_STATUS=unverified
WORKER_IB_SM_KEY_CHECK_SCOPE=remote-sm-unavailable
if command -v pgrep >/dev/null 2>&1 && pgrep -x opensm >/dev/null 2>&1; then
    WORKER_OPENSM_RUNNING=true
    WORKER_OPENSM_CONF="${CLUSTERMAX_OPENSM_CONF:-/etc/opensm/opensm.conf}"
    WORKER_IB_SM_KEY_CHECK_SCOPE=local-subnet-manager
    if [[ -r "$WORKER_OPENSM_CONF" ]]; then
        WORKER_SM_KEY_VAL=$(grep -E '^[[:space:]]*sm_key[[:space:]]+' \
            "$WORKER_OPENSM_CONF" 2>/dev/null | awk '{print $2}' | head -1)
        if [[ -n "$WORKER_SM_KEY_VAL" \
                && "$WORKER_SM_KEY_VAL" != "0x0000000000000000" \
                && "$WORKER_SM_KEY_VAL" != "0" ]]; then
            WORKER_IB_SM_KEY_CONFIGURED=true
            WORKER_IB_SM_KEY_STATUS=configured
        else
            WORKER_IB_SM_KEY_CONFIGURED=false
            WORKER_IB_SM_KEY_STATUS=unsecured
        fi
    else
        WORKER_IB_SM_KEY_STATUS=config-unreadable
    fi
fi

echo "WORKER_SAQUERY_STATUS=${WORKER_SAQUERY_STATUS}"
echo "WORKER_SAQUERY_NODE_RECORDS=${WORKER_SAQUERY_NODE_RECORDS}"
echo "WORKER_SMINFO_STATUS=${WORKER_SMINFO_STATUS}"
echo "WORKER_SM_LID=${WORKER_SM_LID}"
echo "WORKER_OPENSM_RUNNING=${WORKER_OPENSM_RUNNING}"
echo "WORKER_IB_SM_KEY_CONFIGURED=${WORKER_IB_SM_KEY_CONFIGURED}"
echo "WORKER_IB_SM_KEY_STATUS=${WORKER_IB_SM_KEY_STATUS}"
echo "WORKER_IB_SM_KEY_CHECK_SCOPE=${WORKER_IB_SM_KEY_CHECK_SCOPE}"

# --- Storage / Drive Config ---
collect_slurm_mount_namespace() {
    local mounts="null"
    if command -v findmnt >/dev/null 2>&1; then
        mounts=$(findmnt -J -l -o SOURCE,TARGET,FSTYPE,OPTIONS 2>/dev/null \
            | tr -d '\n' || true)
    fi
    printf 'WORKER_MOUNTS_JSON=%s\n' "${mounts:-null}"
}
if [[ -n "${SLURM_JOB_ID:-}" ]]; then
    collect_slurm_mount_namespace
fi

# Boot device
W_BOOT_DEV=$(findmnt -n -o SOURCE / 2>/dev/null || df / 2>/dev/null | tail -1 | awk '{print $1}')
W_BOOT_FSTYPE=$(findmnt -n -o FSTYPE / 2>/dev/null || df -T / 2>/dev/null | tail -1 | awk '{print $2}')
W_BOOT_SIZE=$(df -h / 2>/dev/null | tail -1 | awk '{print $2}')
echo "WORKER_BOOT_DEVICE=${W_BOOT_DEV:-unknown}"
echo "WORKER_BOOT_FSTYPE=${W_BOOT_FSTYPE:-unknown}"
echo "WORKER_BOOT_SIZE=${W_BOOT_SIZE:-unknown}"

# Block devices (WORKER_BLKDEV_<name>=<type>|<sizeBytes>|<mountpoint>|<fstype>|<transport>) and NVMe summary
W_NVME_DEVS=""
W_NVME_COUNT=0
W_NVME_TOTAL=0
if command -v lsblk &>/dev/null; then
    _nvme_bytes=0
    while IFS= read -r line; do
        [[ -z "$line" ]] && continue
        NAME="" TYPE="" SIZE="" MOUNTPOINT="" FSTYPE="" TRAN=""
        eval "$line" 2>/dev/null || continue
        echo "WORKER_BLKDEV_${NAME}=${TYPE}|${SIZE}|${MOUNTPOINT//|/\\x7c}|${FSTYPE}|${TRAN}"
        if [[ "$NAME" == nvme* ]]; then
            W_NVME_DEVS="${W_NVME_DEVS:+${W_NVME_DEVS},}${NAME}"
            W_NVME_COUNT=$((W_NVME_COUNT + 1))
            [[ "$SIZE" =~ ^[0-9]+$ ]] && _nvme_bytes=$((_nvme_bytes + SIZE))
        fi
    done < <(lsblk -d -b -o NAME,TYPE,SIZE,MOUNTPOINT,FSTYPE,TRAN -P -n 2>/dev/null)
    unset NAME TYPE SIZE MOUNTPOINT FSTYPE TRAN
    W_NVME_TOTAL=$(awk -v s="$_nvme_bytes" 'BEGIN {printf "%.0f\n", s/1073741824}')
fi
echo "WORKER_NVME_DEVICES=${W_NVME_DEVS}"
echo "WORKER_NVME_COUNT=${W_NVME_COUNT}"
echo "WORKER_NVME_TOTAL_GB=${W_NVME_TOTAL}"

# Shared mounts (pipe-delimited)
if command -v findmnt &>/dev/null; then
    findmnt -t nfs,nfs4,lustre,gpfs,ceph,glusterfs,fuse.weka,fuse.lustre,fuse.ceph,fuse.beegfs,beegfs,wekafs,panfs \
        -n -r -o TARGET,SOURCE,FSTYPE,OPTIONS 2>/dev/null | while read -r target source fstype opts; do
        [[ -z "$target" ]] && continue
        SAFE_TARGET=$(echo "$target" | sed 's#^/##; s#[^A-Za-z0-9_]#_#g; s#/#_#g')
        echo "WORKER_SHAREDMNT_${SAFE_TARGET}=${target//|/\\x7c}|${source//|/\\x7c}|${fstype}|${opts}"
    done
fi

# df for well-known shared paths
for mnt in /home /scratch /data /shared /work /projects /lustre /gpfs /weka /beegfs; do
    if [[ -d "$mnt" ]] && mountpoint -q "$mnt" 2>/dev/null; then
        read -r W_FS W_SIZE W_USED W_AVAIL < <(df -PTh "$mnt" 2>/dev/null | tail -1 | awk '{print $2, $3, $4, $5}')
        SAFE_MNT=$(echo "$mnt" | sed 's#^/##; s#[^A-Za-z0-9_]#_#g; s#/#_#g')
        echo "WORKER_MNTDF_${SAFE_MNT}=${W_FS}|${W_SIZE}|${W_USED}|${W_AVAIL}"
    fi
done
fi
