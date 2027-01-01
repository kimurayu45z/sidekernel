/* SPDX-License-Identifier: GPL-2.0 */
/*
 * SideKernel PCIe exclusive ownership (via minimal internal `sidekernel-pci` stub driver
 * with `driver_managed_dma = true`), Linux 6.12 `iommu_group_claim_dma_owner`, VT-d / AMD-Vi
 * IOMMU paging domain isolation, exact mapped-range tracking, and strict empty-IOMMU-fence-
 * before-FLR teardown (`R26-P0-06`, `R26-P1-02`).
 */
#include <linux/device.h>
#include <linux/iommu.h>
#include <linux/pci.h>
#include <linux/string.h>

#include "sidekernel_internal.h"

#define SK_PCI_DRIVER_NAME "sidekernel-pci"

static struct pci_driver sk_pci_lease_driver;

/*
 * R26-P1-02: Minimal PCI stub driver that accepts ONLY devices explicitly assigned
 * `driver_override = "sidekernel-pci"` via `device_set_driver_override()`, preventing
 * udev / PCI rescan from re-binding host Linux drivers (`nvidia`, `nvme`, `xhci_hcd`)
 * while a partition owns the endpoint.
 */
static int sk_pci_stub_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	if (device_match_driver_override(&pdev->dev, &sk_pci_lease_driver.driver) != 1)
		return -ENODEV;
	return 0;
}

static void sk_pci_stub_remove(struct pci_dev *pdev)
{
	/* DMA fencing and FLR are handled explicitly by SideKernel lifecycle. */
}

static const struct pci_device_id sk_pci_stub_ids[] = {
	{ PCI_DEVICE_DRIVER_OVERRIDE(PCI_ANY_ID, PCI_ANY_ID, PCI_ID_F_VFIO_DRIVER_OVERRIDE) },
	{ 0, }
};

static struct pci_driver sk_pci_lease_driver = {
	.name               = SK_PCI_DRIVER_NAME,
	.id_table           = sk_pci_stub_ids,
	.probe              = sk_pci_stub_probe,
	.remove             = sk_pci_stub_remove,
	.driver_managed_dma = true,
};

int sk_pci_driver_register(void)
{
	return pci_register_driver(&sk_pci_lease_driver);
}

void sk_pci_driver_unregister(void)
{
	pci_unregister_driver(&sk_pci_lease_driver);
}

static void sk_topo_add_pci_member(struct sk_topology *topo, u32 gid, struct sk_pci_bdf bdf)
{
	u32 i;

	for (i = 0; i < topo->group_count; i++) {
		if (topo->groups[i].group_id == gid) {
			if (topo->groups[i].member_count < SK_MAX_GROUP_MEMBERS)
				topo->groups[i].members[topo->groups[i].member_count++] = bdf;
			return;
		}
	}

	if (topo->group_count >= SK_MAX_PCI_GROUPS)
		return;

	topo->groups[topo->group_count].group_id = gid;
	topo->groups[topo->group_count].member_count = 1;
	topo->groups[topo->group_count].members[0] = bdf;
	topo->group_count++;
}

void sk_hw_topology_populate_pci(struct sk_topology *topo)
{
	struct pci_dev *pdev = NULL;

	topo->group_count = 0;
	for_each_pci_dev(pdev) {
		struct iommu_group *grp;
		struct sk_pci_bdf bdf;

		/*
		 * R33-P1-01: Skip PCI-to-PCI / CardBus bridge headers (`hdr_type != 0`).
		 * On Intel consumer PEG slots without ACS, Linux places the Root Port
		 * (`pcieport`, `driver_managed_dma = true`) in the same IOMMU group as
		 * the discrete GPU. Only Type-0 endpoints are leased via `SK_ADD_PCI`.
		 */
		if (pci_is_bridge(pdev) || pdev->hdr_type != PCI_HEADER_TYPE_NORMAL)
			continue;

		grp = iommu_group_get(&pdev->dev);
		if (!grp)
			continue;

		bdf.seg = (u16)pci_domain_nr(pdev->bus);
		bdf.bus = pdev->bus->number;
		bdf.devfn = (u8)pdev->devfn;
		sk_topo_add_pci_member(topo, (u32)iommu_group_id(grp), bdf);
		iommu_group_put(grp);
	}
}

int sk_hw_pci_record_and_check(struct sk_hw_session *hw, const struct sk_pci *req)
{
	struct sk_hw_pci_dev *entry;
	struct pci_dev *pdev;
	struct iommu_group *grp;
	int rc;

	if (hw->pci_dev_count >= SK_MAX_PCI_LEASES)
		return -ENOSPC;

	entry = &hw->pci_devs[hw->pci_dev_count];
	memset(entry, 0, sizeof(*entry));
	entry->bdf.seg = req->seg;
	entry->bdf.bus = req->bus;
	entry->bdf.devfn = req->devfn;
	entry->group_id = req->group;

	if (hw->dry_run) {
		hw->pci_dev_count++;
		return 0;
	}

	pdev = pci_get_domain_bus_and_slot(req->seg, req->bus, req->devfn);
	if (!pdev)
		return -ENODEV;

	/* R33-P1-01: Never lease, unbind, or FLR PCI-to-PCI / CardBus bridges. */
	if (pci_is_bridge(pdev) || pdev->hdr_type != PCI_HEADER_TYPE_NORMAL) {
		pci_dev_put(pdev);
		return -EINVAL;
	}

	/* R26-P1-02: Lock device to verify unbound state, then bind `sidekernel-pci`. */
	device_lock(&pdev->dev);
	if (pdev->driver != NULL) {
		device_unlock(&pdev->dev);
		pci_dev_put(pdev);
		return -EBUSY;
	}
	device_unlock(&pdev->dev);

	grp = iommu_group_get(&pdev->dev);
	if (!grp || (u32)iommu_group_id(grp) != req->group) {
		if (grp)
			iommu_group_put(grp);
		pci_dev_put(pdev);
		return -EINVAL;
	}

	rc = device_set_driver_override(&pdev->dev, SK_PCI_DRIVER_NAME);
	if (rc) {
		iommu_group_put(grp);
		pci_dev_put(pdev);
		return rc;
	}

	rc = device_driver_attach(&sk_pci_lease_driver.driver, &pdev->dev);
	if (rc) {
		(void)device_set_driver_override(&pdev->dev, NULL);
		iommu_group_put(grp);
		pci_dev_put(pdev);
		return rc;
	}

	/* Ensure clean initial device state via FLR before parking/mapping DMA. */
	pci_clear_master(pdev);
	(void)pci_reset_function(pdev);

	entry->pdev = pdev;
	entry->group = grp;
	entry->driver_bound = true;
	hw->pci_dev_count++;
	return 0;
}

static bool sk_group_already_attached(const struct sk_hw_session *hw, u32 upto, u32 group_id)
{
	u32 i;

	for (i = 0; i < upto; i++) {
		if (hw->pci_devs[i].group_id == group_id && hw->pci_devs[i].group_attached)
			return true;
	}
	return false;
}

int sk_hw_pci_map_dma_and_attach(struct sk_hw_session *hw)
{
	struct iommu_domain *dom;
	u32 i, mapped = 0;
	int rc;

	if (hw->pci_dev_count == 0 || hw->dry_run)
		return 0;
	if (!hw->pci_devs[0].pdev)
		return -EINVAL;

	dom = iommu_paging_domain_alloc(&hw->pci_devs[0].pdev->dev);
	if (IS_ERR(dom))
		return PTR_ERR(dom);

	/* Strictly map ONLY the explicit `dma_allowlist` 1:1 (iova == phys) and record them. */
	for (i = 0; i < hw->sm.dma_allow_count; i++) {
		const struct sk_phys_range *r = &hw->sm.dma_allowlist[i];

		rc = iommu_map(dom, r->base, (phys_addr_t)r->base, r->len,
			       IOMMU_READ | IOMMU_WRITE, GFP_KERNEL);
		if (rc)
			goto err_unmap;
		hw->iommu_mapped_ranges[mapped] = *r;
		mapped++;
	}

	for (i = 0; i < hw->pci_dev_count; i++) {
		if (sk_group_already_attached(hw, i, hw->pci_devs[i].group_id))
			continue;
		rc = iommu_group_claim_dma_owner(hw->pci_devs[i].group, hw);
		if (rc)
			goto err_detach;
		hw->pci_devs[i].dma_owner_claimed = true;

		rc = iommu_attach_group(dom, hw->pci_devs[i].group);
		if (rc)
			goto err_detach;
		hw->pci_devs[i].group_attached = true;
	}

	hw->iommu_domain = dom;
	hw->iommu_mapped_count = mapped;
	return 0;

err_detach:
	for (i = 0; i < hw->pci_dev_count; i++) {
		if (hw->pci_devs[i].group_attached) {
			iommu_detach_group(dom, hw->pci_devs[i].group);
			hw->pci_devs[i].group_attached = false;
		}
		if (hw->pci_devs[i].dma_owner_claimed) {
			iommu_group_release_dma_owner(hw->pci_devs[i].group);
			hw->pci_devs[i].dma_owner_claimed = false;
		}
	}
err_unmap:
	for (i = 0; i < mapped; i++) {
		const struct sk_phys_range *r = &hw->iommu_mapped_ranges[i];
		iommu_unmap(dom, r->base, r->len);
	}
	hw->iommu_mapped_count = 0;
	iommu_domain_free(dom);
	return rc;
}

/*
 * Used strictly on pre-start rollback (e.g. `remove_cpu()` failure during `SK_PARK` before
 * any guest code has ever executed): unmaps and frees the newly-created IOMMU domain.
 */
void sk_hw_pci_rollback_pre_start_iommu(struct sk_hw_session *hw)
{
	u32 i;

	if (!hw->iommu_domain)
		return;

	for (i = 0; i < hw->iommu_mapped_count; i++) {
		const struct sk_phys_range *r = &hw->iommu_mapped_ranges[i];
		iommu_unmap(hw->iommu_domain, r->base, r->len);
	}
	hw->iommu_mapped_count = 0;

	for (i = 0; i < hw->pci_dev_count; i++) {
		if (hw->pci_devs[i].group_attached && hw->pci_devs[i].group) {
			iommu_detach_group(hw->iommu_domain, hw->pci_devs[i].group);
			hw->pci_devs[i].group_attached = false;
		}
		if (hw->pci_devs[i].dma_owner_claimed && hw->pci_devs[i].group) {
			iommu_group_release_dma_owner(hw->pci_devs[i].group);
			hw->pci_devs[i].dma_owner_claimed = false;
		}
	}
	iommu_domain_free(hw->iommu_domain);
	hw->iommu_domain = NULL;
}

/*
 * R26-P0-06: Strict DMA-fence-before-FLR teardown.
 *
 * 1. Clear PCI Bus Master Enable on every leased endpoint.
 * 2. Unmap ALL `hw->iommu_mapped_ranges[]` from `hw->iommu_domain` while KEEPING all
 *    leased IOMMU groups attached to the now-EMPTY (0-page) `hw->iommu_domain`!
 *    (Detaching here would re-attach back to host Linux's `group->default_domain`.)
 * 3. Execute Function-Level Reset while endpoints remain hardware-fenced inside the empty domain.
 * 4. Defer `iommu_detach_group()` + `iommu_group_release_dma_owner()` + `iommu_domain_free()`
 *    strictly to `sk_hw_pci_release_all()`, which is NEVER invoked on `SK_STATE_QUARANTINED`.
 */
int sk_hw_pci_fence_and_flr(struct sk_hw_session *hw, struct sk_effect_result *res)
{
	u32 i;
	bool flr_failed = false;

	if (hw->dry_run || hw->pci_dev_count == 0) {
		res->dma_fenced = true;
		res->flr_failed = false;
		return 0;
	}

	/* Step 1: Clear PCI Bus Master Enable on every leased endpoint. */
	for (i = 0; i < hw->pci_dev_count; i++) {
		if (hw->pci_devs[i].pdev)
			pci_clear_master(hw->pci_devs[i].pdev);
	}

	/* Step 2: Unmap all IOMMU DMA pages, keeping groups trapped in the 0-page empty domain. */
	if (hw->iommu_domain) {
		for (i = 0; i < hw->iommu_mapped_count; i++) {
			const struct sk_phys_range *r = &hw->iommu_mapped_ranges[i];
			iommu_unmap(hw->iommu_domain, r->base, r->len);
		}
		hw->iommu_mapped_count = 0;
	}
	res->dma_fenced = true;

	/* Step 3: Function-Level Reset every leased endpoint while trapped in the empty domain. */
	for (i = 0; i < hw->pci_dev_count; i++) {
		if (hw->pci_devs[i].pdev && pci_reset_function(hw->pci_devs[i].pdev) != 0)
			flr_failed = true;
	}
	res->flr_failed = flr_failed;
	return flr_failed ? -EIO : 0;
}

void sk_hw_pci_release_all(struct sk_hw_session *hw)
{
	u32 i;

	if (hw->iommu_domain) {
		for (i = 0; i < hw->iommu_mapped_count; i++) {
			const struct sk_phys_range *r = &hw->iommu_mapped_ranges[i];
			iommu_unmap(hw->iommu_domain, r->base, r->len);
		}
		hw->iommu_mapped_count = 0;

		for (i = 0; i < hw->pci_dev_count; i++) {
			if (hw->pci_devs[i].group_attached && hw->pci_devs[i].group) {
				iommu_detach_group(hw->iommu_domain, hw->pci_devs[i].group);
				hw->pci_devs[i].group_attached = false;
			}
			if (hw->pci_devs[i].dma_owner_claimed && hw->pci_devs[i].group) {
				iommu_group_release_dma_owner(hw->pci_devs[i].group);
				hw->pci_devs[i].dma_owner_claimed = false;
			}
		}
		iommu_domain_free(hw->iommu_domain);
		hw->iommu_domain = NULL;
	}

	for (i = 0; i < hw->pci_dev_count; i++) {
		if (hw->pci_devs[i].driver_bound && hw->pci_devs[i].pdev) {
			device_release_driver(&hw->pci_devs[i].pdev->dev);
			(void)device_set_driver_override(&hw->pci_devs[i].pdev->dev, NULL);
			hw->pci_devs[i].driver_bound = false;
		}
		if (hw->pci_devs[i].group) {
			iommu_group_put(hw->pci_devs[i].group);
			hw->pci_devs[i].group = NULL;
		}
		if (hw->pci_devs[i].pdev) {
			pci_dev_put(hw->pci_devs[i].pdev);
			hw->pci_devs[i].pdev = NULL;
		}
	}
	hw->pci_dev_count = 0;
}
