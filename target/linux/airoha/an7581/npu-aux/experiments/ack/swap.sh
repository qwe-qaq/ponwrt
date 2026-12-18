#!/bin/sh
# Recreate both flowtables from their live definitions when swapping the core.
set -eu
dir=/tmp/ct-ack-lab
params=/sys/module/nft_flow_offload/parameters
stock=/lib/modules/6.18.60/nft_flow_offload.ko
test "$(cat /etc/openwrt_version)" = r0-sqm-abed164-r44-6208099
test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct
test ! -e "$params/ct_port"
echo "3ba1edbff1c0e5b9c941dc5e56fa9d1a65d60d8786d70e0abf60c52798ca861f  $stock" | sha256sum -c - >/dev/null
cd "$dir"
echo "$digest  nft_flow_offload.ko" | sha256sum -c - >/dev/null
mods=/lib/modules/6.18.60
if test -n "${flow_digest:-}"; then
    echo "$flow_digest  nf_flow_table.ko" | sha256sum -c - >/dev/null
    echo "ebfd2d4cfecb311247d9da7ba68e032f5ab44e39a2b856dc51ec3a37f0b59a64  $mods/nf_flow_table.ko" | sha256sum -c - >/dev/null
    test "$(cat /sys/module/nf_flow_table/refcnt)" = 2
    test "$(cat /sys/module/nf_flow_table_inet/refcnt)" = 2
    restore_tables="$(nft list flowtable inet fw4 ft)
$(nft list flowtable bridge fw4 fb)"
fi

chains() {
    nft list chain inet fw4 forward
    nft list chain bridge fw4 forward
    nft list flowtable inet fw4 ft
    nft list flowtable bridge fw4 fb
}

remove_rules() {
    handles=$(nft -a list chain inet fw4 forward | awk '/^[[:space:]]*meta l4proto \{ tcp, udp \} flow add @ft # handle [0-9]+$/ { print $NF }')
    bridge=$(nft -a list chain bridge fw4 forward | awk '/^[[:space:]]*meta l4proto \{ tcp, udp \} flow add @fb # handle [0-9]+$/ { print $NF }')
    test -n "$handles" && test -n "$bridge" || return 1
    test "$(cat /sys/module/nft_flow_offload/refcnt)" = 2 || return 1
    nft -f - <<EOF
delete rule inet fw4 forward handle $handles
delete rule bridge fw4 forward handle $bridge
EOF
    removed=1
}

add_rules() {
    nft -f - <<'EOF'
insert rule inet fw4 forward meta l4proto { tcp, udp } flow add @ft
insert rule bridge fw4 forward meta l4proto { tcp, udp } flow add @fb
EOF
    removed=0
}

unload() {
    name=${1:-nft_flow_offload}
    for i in $(seq 1 25); do
        if test "$(cat /sys/module/"$name"/refcnt)" = 0; then
            rmmod "$name" && return 0
        fi
        sleep .1
    done
    return 1
}

drop_tables() {
    nft -f - <<'EOF'
delete flowtable inet fw4 ft
delete flowtable bridge fw4 fb
EOF
    dropped=1
}

add_tables() {
    printf '%s\n' "$restore_tables" | nft -f -
    dropped=0
}

before=$(chains)
removed=0
dropped=0
trial_flow=0
restore() {
    status=$?
    trap - EXIT
    trap '' HUP INT TERM
    if test -e "$params/ct_port"; then
        echo 0 > "$params/ct_port"
        if test "$removed" = 0; then remove_rules; fi
        if ! unload; then status=1; fi
    fi
    if test "$trial_flow" = 1; then
        if test "$dropped" = 0; then drop_tables; fi
        if test -e /sys/module/nf_flow_table_inet; then unload nf_flow_table_inet; fi
        unload nf_flow_table
    fi
    if test "$dropped" = 1; then
        if ! test -e /sys/module/nf_flow_table; then insmod "$mods/nf_flow_table.ko"; fi
        if ! test -e /sys/module/nf_flow_table_inet; then insmod "$mods/nf_flow_table_inet.ko"; fi
        add_tables
    fi
    if ! test -e /sys/module/nft_flow_offload; then insmod "$stock"; fi
    if test "$removed" = 1; then add_rules; fi
    test ! -e "$params/ct_port" && test "$before" = "$(chains)" || exit 1
    for mod in nf_flow_table nf_flow_table_inet nft_flow_offload; do
        test "$(cat /sys/module/"$mod"/refcnt)" = 2 || exit 1
    done
    echo restored
    exit "$status"
}
trap restore EXIT
trap 'exit 1' HUP INT TERM
remove_rules
unload
if test -n "${flow_digest:-}"; then
    drop_tables
    unload nf_flow_table_inet
    unload nf_flow_table
    insmod "$dir/nf_flow_table.ko"
    trial_flow=1
    insmod "$mods/nf_flow_table_inet.ko"
    add_tables
fi
insmod "$dir/nft_flow_offload.ko"
test -e "$params/ct_port"
add_rules
test "$before" = "$(chains)"
echo ready
read -r -t 480 signal && test "$signal" = done || exit 1
