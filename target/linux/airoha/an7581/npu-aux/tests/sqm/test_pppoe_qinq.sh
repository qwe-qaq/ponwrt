#!/bin/sh
set -eu
test "$(cat /tmp/sysinfo/board_name)" = fiberhome,hg5585f-ct
server=${1:?supply an absolute path to rp-pppoe 4.0 pppoe-server}
test -x "$server"
work=$(mktemp -d /tmp/sqm-pppoe.XXXXXX)
client=sqm-client-$$
router=sqm-router-$$
access=sqm-access-$$
created=''
cleanup() {
    set +e
    for space in $created; do
        for pid in $(ip netns pids "$space"); do kill "$pid"; done
    done
    for space in $created; do
        for attempt in 1 2; do
            test -n "$(ip netns pids "$space")" || break
            sleep 1
        done
        for pid in $(ip netns pids "$space"); do kill -KILL "$pid" 2>/dev/null; done
        ip netns del "$space"
    done
    rm -f "$work/options" "$work/trace" "$work/capture" "$work/server" "$work/client"
    rmdir "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
for space in "$client" "$router" "$access"; do
    ip netns add "$space"
    created="$space $created"
    ip -n "$space" link set lo up
done
ip -n "$client" link add host type veth peer name lan netns "$router"
ip -n "$router" link add line type veth peer name line netns "$access"
ip -n "$client" link set host up
ip -n "$router" link set lan up
ip -n "$client" addr add 198.18.32.2/24 dev host
ip -n "$router" addr add 198.18.32.1/24 dev lan
ip -n "$client" -6 addr add fd32:1::2/64 dev host nodad
ip -n "$router" -6 addr add fd32:1::1/64 dev lan nodad
ip -n "$client" route add default via 198.18.32.1
ip -n "$client" -6 route add default via fd32:1::1
ip netns exec "$router" sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
for space in "$router" "$access"; do
    ip -n "$space" link set line mtu 1512 up
    ip -n "$space" link add link line name outer type vlan protocol 802.1ad id 932
    ip -n "$space" link set outer up
    ip -n "$space" link add link outer name inner type vlan id 132
    ip -n "$space" link set inner mtu 1500 up
done
options='noauth nodefaultroute nodefaultroute6 mtu 1492 mru 1492 noipdefault +ipv6
ip-up-script /bin/true ip-down-script /bin/true ip-pre-up-script /bin/true
ipv6-up-script /bin/true ipv6-down-script /bin/true'
printf '%s\n' "$options" 'ifname sqmac ipv6 ::2,::1' > "$work/options"
ip netns exec "$access" "$server" -F -k -I inner -C sqm-ct -S sqm-test -N 2 \
    -L 198.19.33.254 -R 198.19.33.1 -O "$work/options" > "$work/server" 2>&1 &
ac_pid=$!
sleep 1
probe() {
    reply=$(ip netns exec "$1" "$2" -c 10 -s "$3" -A -W 2 "$4") || { echo "$reply"; exit 1; }
    echo "$reply" | tail -3
    echo "$reply" | grep -q '10 packets received, 0% packet loss'
}
for round in 1 2; do
    kill -0 "$ac_pid" || { cat "$work/server"; exit 1; }
    ip netns exec "$router" timeout -s INT 30 tcpdump -p -l -ni inner -c 5 'ether proto 0x8863' \
        > "$work/trace" 2> "$work/capture" &
    capture_pid=$!
    sleep 1
    ip netns exec "$router" pppd nodetach $options ifname sqmwan ipv6 ::1,::2 \
        plugin pppoe.so nic-inner pppoe-ac sqm-ct pppoe-service sqm-test > "$work/client" 2>&1 &
    dial_pid=$!
    for attempt in $(seq 1 12); do
        if ip -n "$router" -4 addr show dev sqmwan 2>/dev/null | grep -q '198.19.33.' &&
           ip -n "$access" -6 addr show dev sqmac 2>/dev/null | grep -q fe80 &&
           ip -n "$router" -6 addr show dev sqmwan 2>/dev/null | grep -q fe80; then break; fi
        kill -0 "$dial_pid" || break
        sleep 1
    done
    cat "$work/client"
    ip -n "$router" link show dev sqmwan | grep -F 'mtu 1492 '
    ip -n "$router" addr show dev sqmwan | grep -F "inet 198.19.33.$round peer 198.19.33.254/32"
    ip -n "$access" addr show dev sqmac | grep -F "inet 198.19.33.254 peer 198.19.33.$round/32"
    ip -n "$router" -6 addr add fd32:3::1/64 dev sqmwan nodad
    ip -n "$access" -6 addr add fd32:3::2/64 dev sqmac nodad
    ip -n "$access" route add 198.18.32.0/24 dev sqmac
    ip -n "$access" -6 route add fd32:1::/64 dev sqmac
    probe "$client" ping 1464 198.19.33.254
    probe "$access" ping 1464 198.18.32.2
    probe "$client" ping6 1444 fd32:3::2
    probe "$access" ping6 1444 fd32:1::2
    kill "$dial_pid"
    wait "$dial_pid" || :
    wait "$capture_pid" || { cat "$work/capture"; exit 1; }
    sequence=$(awk '{print $3}' "$work/trace" | tr '\n' ' ')
    echo "$sequence"
    test "$sequence" = 'PADI PADO PADR PADS PADT '
    grep -F 'PADO [AC-Name "sqm-ct"]' "$work/trace" >/dev/null
    grep -F "PADS [ses 0x$round]" "$work/trace"
    grep -F "PADT [ses 0x$round]" "$work/trace"
    for attempt in $(seq 1 8); do
        ip -n "$access" link show sqmac >/dev/null 2>&1 || break
        sleep 1
    done
    if ip -n "$access" link show sqmac 2>/dev/null || ip -n "$router" link show sqmwan 2>/dev/null; then exit 1; fi
    echo "round $round disconnected"
done
