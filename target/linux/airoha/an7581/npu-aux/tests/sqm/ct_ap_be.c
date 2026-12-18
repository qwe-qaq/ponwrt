/* CT lab only. Change the local BE queue on the 2.4 GHz AP. */
#define _GNU_SOURCE
#include <linux/nl80211.h>
#include <net/if.h>
#include <netlink/attr.h>
#include <netlink/genl/ctrl.h>
#include <netlink/genl/genl.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    struct nl_sock *sock = nl_socket_alloc();
    struct nl_msg *message = nlmsg_alloc();
    struct nlattr *queues, *params;
    unsigned index = if_nametoindex("phy0-ap0");
    int result, family, txop, cwmin = 15;

    if (argc != 2 || !index || !sock || !message || genl_connect(sock))
        return 1;
    if (!strcmp(argv[1], "0"))
        txop = 0;
    else if (!strcmp(argv[1], "47"))
        txop = 47;
    else if (!strcmp(argv[1], "47-cw7")) {
        txop = 47;
        cwmin = 7;
    } else {
        return 2;
    }
    family = genl_ctrl_resolve(sock, "nl80211");
    if (family < 0 || !genlmsg_put(message, NL_AUTO_PID, NL_AUTO_SEQ, family, 0,
                                   NLM_F_ACK, NL80211_CMD_SET_WIPHY, 0) ||
        nla_put_u32(message, NL80211_ATTR_IFINDEX, index))
        return 3;
    queues = nla_nest_start(message, NL80211_ATTR_WIPHY_TXQ_PARAMS);
    if (!queues)
        return 4;
    params = nla_nest_start(message, 1);
    if (!params || nla_put_u8(message, NL80211_TXQ_ATTR_AC, NL80211_AC_BE) ||
        nla_put_u16(message, NL80211_TXQ_ATTR_TXOP, txop) ||
        nla_put_u16(message, NL80211_TXQ_ATTR_CWMIN, cwmin) ||
        nla_put_u16(message, NL80211_TXQ_ATTR_CWMAX, 63) ||
        nla_put_u8(message, NL80211_TXQ_ATTR_AIFS, 3))
        return 4;
    nla_nest_end(message, params);
    nla_nest_end(message, queues);
    result = nl_send_auto_complete(sock, message);
    if (result >= 0)
        result = nl_wait_for_ack(sock);
    printf("AP BE profile=%s nl80211 result=%d\n", argv[1], result);
    return result != 0;
}
