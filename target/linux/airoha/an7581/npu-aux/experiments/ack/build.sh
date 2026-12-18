#!/bin/sh
# Run in an empty working directory with the prepared CT 6.18.60 tree.
set -eu
src=$(cd "$(dirname "$0")" && pwd)
: "${K:?set K to the built CT kernel tree}"
: "${CROSS_COMPILE:?set the OpenWrt cross compiler prefix}"
: "${TOPDIR:?set the OpenWrt tree}"
export ARCH=arm64
export CROSS=$CROSS_COMPILE
stock=3ba1edbff1c0e5b9c941dc5e56fa9d1a65d60d8786d70e0abf60c52798ca861f
cp "$K/net/netfilter/nft_flow_offload.ko" stock.ko
NO_RENAME=1 "$TOPDIR/scripts/strip-kmod.sh" stock.ko
echo "$stock  stock.ko" | sha256sum -c -
flow=ebfd2d4cfecb311247d9da7ba68e032f5ab44e39a2b856dc51ec3a37f0b59a64
cp "$K/net/netfilter/nf_flow_table.ko" flow.ko
NO_RENAME=1 "$TOPDIR/scripts/strip-kmod.sh" flow.ko
echo "$flow  flow.ko" | sha256sum -c -
for mode in original trial; do
    mkdir "$mode"
    cp "$K/net/netfilter/nft_flow_offload.c" "$mode/"
    for part in core ip path offload xdp; do
        cp "$K/net/netfilter/nf_flow_table_$part.c" "$mode/"
    done
    cp "$src/Makefile" "$mode/"
    if test "$mode" = trial; then
        cp "$src"/ct_ack*.h "$mode/"
        cp "$src"/ct_direction.h "$mode/"
        patch -s -d "$mode" -p1 < "$src/ct_direction.patch"
        patch -s -d "$mode" -p1 < "$src/ct_ack.patch"
    fi
    make -s -C "$K" M="$PWD/$mode" KCFLAGS="-fno-caller-saves" modules
    NO_RENAME=1 "$TOPDIR/scripts/strip-kmod.sh" "$mode/nft_flow_offload.ko"
    sha256sum "$mode/nft_flow_offload.ko"
    NO_RENAME=1 "$TOPDIR/scripts/strip-kmod.sh" "$mode/nf_flow_table.ko"
    sha256sum "$mode/nf_flow_table.ko"
    if test "$mode" = original; then
        for section in .text .init.text .exit.text; do
            for file in stock.ko original/nft_flow_offload.ko; do
                "${CROSS}objcopy" -O binary -j "$section" "$file" "$file$section"
                test -s "$file$section"
            done
            cmp "stock.ko$section" "original/nft_flow_offload.ko$section"
            for file in flow.ko original/nf_flow_table.ko; do
                "${CROSS}objcopy" -O binary -j "$section" "$file" "$file$section"
                test -s "$file$section"
            done
            cmp "flow.ko$section" "original/nf_flow_table.ko$section"
        done
    fi
done
