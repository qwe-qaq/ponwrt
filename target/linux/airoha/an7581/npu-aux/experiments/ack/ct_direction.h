/* SPDX-License-Identifier: GPL-2.0-only */
/* Private flags after the last enum nf_flow_flags in the pinned r44 tree. */
#define CT_REPLY_ONLY (NF_FLOW_HW_ESTABLISHED + 1)
#define CT_ORIGINAL_REMOVED (NF_FLOW_HW_ESTABLISHED + 2)
#define CT_SOFTWARE (NF_FLOW_HW_ESTABLISHED + 3)

bool ct_ack_direction(struct nf_flowtable *table, struct flow_offload *flow, bool reply, bool software);
