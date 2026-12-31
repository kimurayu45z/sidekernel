/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SideKernel `/dev/sidekernel` character device driver.
 *
 * Wraps the pure-C two-phase commit state machine (`sidekernel_state.c`) with:
 * - Root-only (`CAP_SYS_ADMIN`, mode `0600`) ioctl dispatch
 * - Global single-session cross-FD exclusivity (`R26-P0-05`)
 * - Read-only VMXE/APIC preflight canceling cleanly instead of false quarantine (`R26-P1-03`)
 * - Single-`fget` pinned two-phase `SK_STAGE` (`R26-P1-01`)
 * - Allocation-free fail-safe `release()` DMA-fence + CPU-return + module pinning on quarantine
 *   (`R26-P0-01`, `R26-P0-07`)
 */
#include <linux/atomic.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "sidekernel_internal.h"

static char *ram_pools = "";
module_param(ram_pools, charp, 0444);
MODULE_PARM_DESC(ram_pools,
	"Comma-separated boot-reserved memmap= pools: <id>:<base>:<len>:<kind>,...");

bool sk_param_dry_run = true;
module_param_named(dry_run, sk_param_dry_run, bool, 0444);
MODULE_PARM_DESC(dry_run,
	"Disable hardware CPU/PCI/IOMMU mutations (default: true for safe bring-up)");

bool sk_param_direct_physical_msi = true;
module_param_named(direct_physical_msi, sk_param_direct_physical_msi, bool, 0444);
MODULE_PARM_DESC(direct_physical_msi,
	"Require APIC IDs < 255 for direct physical xAPIC MSI delivery (default: true)");

static DEFINE_MUTEX(sk_global_init_lock);
/* R26-P0-05: Strict single active partition session across all open FDs. */
static atomic_t sk_active_sessions = ATOMIC_INIT(0);
/* R26-P0-07: Retains quarantined session memory and pins module until reboot. */
static struct sk_hw_session *sk_quarantined_hw;

static void sk_populate_topology(struct sk_topology *topo)
{
	u32 i;

	memset(topo, 0, sizeof(*topo));
	topo->direct_physical_msi = sk_param_direct_physical_msi;
	sk_hw_topology_populate_cpus(topo);
	topo->pool_count = sk_global_pool_count;
	for (i = 0; i < sk_global_pool_count; i++)
		topo->pools[i] = sk_global_pools[i];
	sk_hw_topology_populate_pci(topo);
}

static int sk_hw_apply_effect(
	struct sk_hw_session *hw,
	const struct sk_effect_plan *plan,
	struct sk_effect_result *res)
{
	int rc = 0;

	memset(res, 0, sizeof(*res));
	res->op = plan->op;

	switch (plan->op) {
	case SK_EFFECT_NONE:
		break;

	case SK_EFFECT_RECORD_CPU:
		rc = sk_hw_cpu_record(hw, plan->req.u.cpu.cpu, plan->req.u.cpu.apic);
		res->status = rc;
		break;

	case SK_EFFECT_RECORD_RAM:
		rc = sk_hw_mem_claim_slice(hw, &plan->ram_slice);
		res->status = rc;
		break;

	case SK_EFFECT_ATTACH_PCI:
		rc = sk_hw_pci_record_and_check(hw, &plan->req.u.pci);
		res->status = rc;
		break;

	case SK_EFFECT_STAGE_IMAGE:
		/* Phase 2: write blobs strictly from pinned fd + validated header (R26-P1-01). */
		rc = sk_hw_mem_write_staged_blobs(hw);
		res->status = rc;
		break;

	case SK_EFFECT_PARK_AND_MAP_DMA:
		rc = sk_hw_cpu_park_all(hw, res);
		if (rc != 0)
			sk_hw_pci_rollback_pre_start_iommu(hw);
		break;

	case SK_EFFECT_DISPATCH_BSP:
		rc = sk_hw_cpu_dispatch_bsp(hw, plan->req.u.cpu.cpu, plan->req.u.cpu.apic);
		res->status = rc;
		break;

	case SK_EFFECT_FENCE_STOP_AND_FLR: {
		int pci_rc = sk_hw_pci_fence_and_flr(hw, res);
		int cpu_rc = 0;

		/* Only return CPUs after DMA is positively fenced inside the empty IOMMU domain! */
		if (res->dma_fenced)
			cpu_rc = sk_hw_cpu_stop_and_return(hw, res);

		rc = cpu_rc ? cpu_rc : pci_rc;
		res->status = rc;
		break;
	}

	case SK_EFFECT_RELEASE_ALL:
		sk_hw_pci_release_all(hw);
		sk_hw_cpu_release_all(hw);
		sk_hw_mem_release_all(hw);
		res->status = 0;
		break;

	default:
		rc = -EINVAL;
		res->status = -EINVAL;
		break;
	}

	return rc;
}

static int sk_execute_transition_with_plan(
	struct sk_hw_session *hw,
	const struct sk_request *req,
	struct sk_effect_plan *plan)
{
	struct sk_effect_result res;
	int rc;

	rc = sk_prepare_transition(&hw->sm, req, &hw->topo, plan);
	if (rc != 0)
		return rc;

	/*
	 * R26-P1-03: Before mutating CPUs in `SK_PARK`, run read-only VMXE/APIC preflight
	 * and IOMMU paging-domain setup. If either fails cleanly (zero CPUs offlined), cancel
	 * the transition instead of falsely quarantining healthy online host CPUs.
	 */
	if (plan->op == SK_EFFECT_PARK_AND_MAP_DMA) {
		rc = sk_hw_cpu_preflight_all(hw);
		if (rc != 0) {
			(void)sk_cancel_transition(&hw->sm, plan->session_id, plan->token);
			return rc;
		}
		rc = sk_hw_pci_map_dma_and_attach(hw);
		if (rc != 0) {
			(void)sk_cancel_transition(&hw->sm, plan->session_id, plan->token);
			return rc;
		}
	}

	(void)sk_hw_apply_effect(hw, plan, &res);
	return sk_complete_transition(&hw->sm, plan, &res);
}

static int sk_execute_transition(struct sk_hw_session *hw, const struct sk_request *req)
{
	struct sk_effect_plan *plan;
	int rc;

	plan = kzalloc(sizeof(*plan), GFP_KERNEL);
	if (!plan)
		return -ENOMEM;

	rc = sk_execute_transition_with_plan(hw, req, plan);
	kfree(plan);
	return rc;
}

static int sk_dev_open(struct inode *inode, struct file *filp)
{
	struct sk_hw_session *hw;
	int rc;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	/* R26-P0-05: Reject concurrent opens or opens after a quarantine until reboot. */
	if (atomic_cmpxchg(&sk_active_sessions, 0, 1) != 0)
		return -EBUSY;

	hw = kzalloc(sizeof(*hw), GFP_KERNEL);
	if (!hw) {
		atomic_set(&sk_active_sessions, 0);
		return -ENOMEM;
	}

	mutex_init(&hw->lock);
	hw->dry_run = sk_param_dry_run;
	sk_populate_topology(&hw->topo);

	mutex_lock(&sk_global_init_lock);
	rc = sk_session_init(&hw->sm);
	mutex_unlock(&sk_global_init_lock);
	if (rc != 0) {
		kfree(hw);
		atomic_set(&sk_active_sessions, 0);
		return rc;
	}

	filp->private_data = hw;
	return 0;
}

static int sk_dev_release(struct inode *inode, struct file *filp)
{
	struct sk_hw_session *hw = filp->private_data;

	if (!hw)
		return 0;

	mutex_lock(&hw->lock);

	/*
	 * R26-P0-01: Execute allocation-free `SK_REQ_STOP` (DMA fence + FLR + CPU return)
	 * whenever `RUNNING` or `PARKED`, followed by `SK_REQ_RELEASE` when `STOPPED` or
	 * `CONFIGURING`, strictly BEFORE `sk_session_mark_fd_close()`!
	 */
	if (hw->sm.state == SK_STATE_RUNNING || hw->sm.state == SK_STATE_PARKED) {
		memset(&hw->release_req, 0, sizeof(hw->release_req));
		hw->release_req.kind = SK_REQ_STOP;
		hw->release_req.u.id.generation = hw->sm.generation;
		(void)sk_execute_transition_with_plan(hw, &hw->release_req, &hw->release_plan);
	}
	if (hw->sm.state == SK_STATE_STOPPED || hw->sm.state == SK_STATE_CONFIGURING) {
		memset(&hw->release_req, 0, sizeof(hw->release_req));
		hw->release_req.kind = SK_REQ_RELEASE;
		hw->release_req.u.id.generation = hw->sm.generation;
		(void)sk_execute_transition_with_plan(hw, &hw->release_req, &hw->release_plan);
	}
	(void)sk_session_mark_fd_close(&hw->sm);

	/* Only release hardware handles when the session reached a clean non-active state. */
	if (hw->sm.state == SK_STATE_RELEASED ||
	    hw->sm.state == SK_STATE_STOPPED ||
	    hw->sm.state == SK_STATE_CONFIGURING) {
		sk_hw_pci_release_all(hw);
		sk_hw_cpu_release_all(hw);
		sk_hw_mem_release_all(hw);
		mutex_unlock(&hw->lock);
		kfree(hw);
		filp->private_data = NULL;
		atomic_set(&sk_active_sessions, 0);
		return 0;
	}

	/*
	 * R26-P0-07: Session is QUARANTINED (or failed teardown): keep `sk_active_sessions == 1`,
	 * pin `THIS_MODULE` so `rmmod` cannot create a `/proc/iomem` UAF OOPS, and retain `hw`
	 * (keeping PCI groups trapped inside the empty 0-page `iommu_domain`) until host reboot.
	 */
	pr_err("sidekernel: fd closed in state=%u (gen=%llu); quarantining resources and pinning module until reboot\n",
	       hw->sm.state, (unsigned long long)hw->sm.generation);
	__module_get(THIS_MODULE);
	sk_quarantined_hw = hw;
	mutex_unlock(&hw->lock);
	filp->private_data = NULL;
	return 0;
}

static long sk_dev_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct sk_hw_session *hw = filp->private_data;
	void __user *uarg = (void __user *)arg;
	struct sk_request *req;
	int rc;

	if (!hw)
		return -EINVAL;
	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	if (cmd == SK_STATE) {
		struct sk_state snap;

		mutex_lock(&hw->lock);
		snap = sk_session_snapshot(&hw->sm);
		mutex_unlock(&hw->lock);
		return copy_to_user(uarg, &snap, sizeof(snap)) ? -EFAULT : 0;
	}

	req = kzalloc(sizeof(*req), GFP_KERNEL);
	if (!req)
		return -ENOMEM;

	mutex_lock(&hw->lock);

	switch (cmd) {
	case SK_ADD_CPU:
		req->kind = SK_REQ_ADD_CPU;
		if (copy_from_user(&req->u.cpu, uarg, sizeof(req->u.cpu))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	case SK_ADD_RAM:
		req->kind = SK_REQ_ADD_RAM;
		if (copy_from_user(&req->u.ram, uarg, sizeof(req->u.ram))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	case SK_ADD_PCI:
		req->kind = SK_REQ_ADD_PCI;
		if (copy_from_user(&req->u.pci, uarg, sizeof(req->u.pci))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	case SK_STAGE:
		req->kind = SK_REQ_STAGE;
		if (copy_from_user(&req->u.stage.image, uarg, sizeof(req->u.stage.image))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		/* Phase 1 (read-only, single fget): pin fd and validate header (R26-P1-01). */
		rc = sk_hw_mem_begin_stage(hw, req->u.stage.image.fd, &req->u.stage.manifest);
		if (rc != 0)
			goto out_unlock;
		break;

	case SK_PARK:
		req->kind = SK_REQ_PARK;
		if (copy_from_user(&req->u.id, uarg, sizeof(req->u.id))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	case SK_START:
		req->kind = SK_REQ_START;
		if (copy_from_user(&req->u.cpu, uarg, sizeof(req->u.cpu))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	case SK_STOP:
		req->kind = SK_REQ_STOP;
		if (copy_from_user(&req->u.id, uarg, sizeof(req->u.id))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	case SK_RELEASE:
		req->kind = SK_REQ_RELEASE;
		if (copy_from_user(&req->u.id, uarg, sizeof(req->u.id))) {
			rc = -EFAULT;
			goto out_unlock;
		}
		break;

	default:
		rc = -ENOTTY;
		goto out_unlock;
	}

	rc = sk_execute_transition(hw, req);

out_unlock:
	sk_hw_mem_end_stage(hw);
	mutex_unlock(&hw->lock);
	kfree(req);
	return rc;
}

static const struct file_operations sk_fops = {
	.owner          = THIS_MODULE,
	.open           = sk_dev_open,
	.release        = sk_dev_release,
	.unlocked_ioctl = sk_dev_ioctl,
	/* NULL llseek defaults to -ESPIPE in Linux 6.12+. */
};

static struct miscdevice sk_misc_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "sidekernel",
	.fops  = &sk_fops,
	.mode  = 0600,
};

static int __init sidekernel_init(void)
{
	int rc;

	rc = sk_mem_parse_pools_param(ram_pools);
	if (rc) {
		pr_err("sidekernel: invalid ram_pools parameter (%d)\n", rc);
		return rc;
	}

	rc = sk_pci_driver_register();
	if (rc) {
		pr_err("sidekernel: failed to register sidekernel-pci stub driver (%d)\n", rc);
		return rc;
	}

	rc = misc_register(&sk_misc_dev);
	if (rc) {
		sk_pci_driver_unregister();
		pr_err("sidekernel: failed to register /dev/sidekernel (%d)\n", rc);
		return rc;
	}

	pr_info("sidekernel: registered /dev/sidekernel (pools=%u, dry_run=%d, direct_msi=%d)\n",
		sk_global_pool_count, sk_param_dry_run ? 1 : 0,
		sk_param_direct_physical_msi ? 1 : 0);
	return 0;
}

static void __exit sidekernel_exit(void)
{
	misc_deregister(&sk_misc_dev);
	sk_pci_driver_unregister();
	pr_info("sidekernel: unregistered /dev/sidekernel\n");
}

module_init(sidekernel_init);
module_exit(sidekernel_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("SideKernel Project");
MODULE_DESCRIPTION("SideKernel zero-hypervisor physical partition manager");
MODULE_VERSION("0.1.0");
