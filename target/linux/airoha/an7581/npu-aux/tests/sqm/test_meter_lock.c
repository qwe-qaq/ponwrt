#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>

typedef uint32_t u32;
enum trtcm_unit_type { TRTCM_BYTE_UNIT };
enum trtcm_param_type { TRTCM_MISC_MODE, TRTCM_TOKEN_RATE_MODE,
		       TRTCM_BUCKETSIZE_SHIFT_MODE, TRTCM_BUCKET_COUNTER_MODE };
struct airoha_npu { void *binary_base; u32 binary_size, aux_mask; };
struct airoha_ppe { struct airoha_npu *audit_npu; };
struct airoha_qdma { int regs; struct { int ndesc; } q_rx[2]; };
struct airoha_eth {
	struct airoha_npu *npu;
	struct airoha_ppe *ppe;
	struct airoha_qdma qdma[2];
};
struct airoha_gdm_dev { struct airoha_eth *eth; };

static int flow_offload_mutex, delays, commands, writes, fail_at, release_at;
static u32 *wanted, *expected;

#define __iomem
#define AIROHA_MAX_NUM_QDMA 2
#define AIROHA_NPU_SQM_METER_LOCK_OFFSET 0
#define BIT(bit) (1U << (bit))
#define ARRAY_SIZE(array) (sizeof(array) / sizeof((array)[0]))
#define ERR_PTR(error) ((void *)(intptr_t)(error))
#define PTR_ERR(ptr) ((intptr_t)(ptr))
#define IS_ERR(ptr) ((uintptr_t)(ptr) >= (uintptr_t)-4095)
#define readl(ptr) (*(ptr))
#define writel(value, ptr) (*(ptr) = (value))
#define mb() ((void)0)
#define wmb() ((void)0)
#define mutex_lock(ptr) assert(!(*(ptr))++)
#define mutex_unlock(ptr) assert((*(ptr))-- == 1)
#define lockdep_assert_held(ptr) assert(*(ptr) == 1)
#define rcu_dereference_protected(ptr, check) (assert(flow_offload_mutex), (ptr))
#define airoha_qdma_deref(dev) (&(dev)->eth->qdma[0])
#define airoha_qdma_init_rl_config(...) command()
#define airoha_qdma_set_rl_token_bucket(...) command()
#define airoha_qdma_wr(...) do { check_owner(); writes++; } while (0)
#define airoha_qdma_set_rl_param(qdma, id, addr, param, value) reset_param(id, param)

static void udelay(int usec)
{
	assert(usec == 1);
	if (++delays == release_at)
		*wanted = 0;
}

static void check_owner(void)
{
	assert(flow_offload_mutex == 1);
	assert(!expected || *expected == 1);
}

static int command(void)
{
	check_owner();
	return ++commands == fail_at ? -EIO : 0;
}

static int reset_param(int id, enum trtcm_param_type param)
{
	assert(id == 64 + commands / 4 % 63);
	assert(param == commands % 4);
	return command();
}

#include "meter_functions.h"

static int reset_meters(struct airoha_eth *eth)
{
	int result;

	mutex_lock(&flow_offload_mutex);
	result = airoha_npu_sqm_disable_meters(eth);
	mutex_unlock(&flow_offload_mutex);
	return result;
}

int main(void)
{
	struct airoha_npu_meter_lock lock = { .npu_active = 1, .npu_want = 1 };
	struct airoha_npu audit = { &lock, sizeof(lock), BIT(4) };
	struct airoha_ppe ppe = { &audit };
	struct airoha_eth eth = { .ppe = &ppe };
	struct airoha_gdm_dev dev = { &eth };

	eth.qdma[0].regs = eth.qdma[1].regs = 1;
	eth.qdma[0].q_rx[1].ndesc = 1;
	wanted = &lock.npu_want;
	expected = &lock.arm_want;
	assert(airoha_qdma_set_rx_meter(&dev, 1, 1, TRTCM_BYTE_UNIT) == -ETIMEDOUT);
	assert(!lock.arm_want && !flow_offload_mutex && delays == 500);
	assert(reset_meters(&eth) == -ETIMEDOUT);
	assert(!lock.arm_want && delays == 1000 && !writes && !commands);
	puts("PASS audit-only contention suppresses RX and reset writes");

	release_at = delays + 5;
	assert(!airoha_qdma_set_rx_meter(&dev, 1, 1, TRTCM_BYTE_UNIT));
	assert(!lock.arm_want && delays == release_at && commands == 2);
	commands = 0;
	fail_at = 253;
	assert(reset_meters(&eth) == -EIO);
	assert(!lock.arm_want && commands == fail_at && writes == 64);
	commands = writes = fail_at = 0;
	assert(!reset_meters(&eth));
	assert(!lock.arm_want && commands == 504 && writes == 126);
	puts("PASS delayed handoff, second-bank failure and complete retry");

	eth.npu = &audit;
	eth.ppe = NULL;
	fail_at = commands + 1;
	assert(airoha_qdma_set_rx_meter(&dev, 1, 1, TRTCM_BYTE_UNIT) == -EIO);
	assert(!lock.arm_want && commands == fail_at && !flow_offload_mutex);
	expected = NULL;
	lock.npu_active = 0;
	lock.npu_want = 1;
	assert(!airoha_qdma_set_rx_meter(&dev, 1, 1, TRTCM_BYTE_UNIT));
	eth.npu = NULL;
	assert(!airoha_qdma_set_rx_meter(&dev, 1, 1, TRTCM_BYTE_UNIT));
	assert(commands == fail_at + 4 && !lock.arm_want && !flow_offload_mutex);
	puts("PASS primary reference, RX error, inactive and absent NPU");
	return 0;
}
