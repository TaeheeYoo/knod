/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * What a knod link over a NIC and a vknod pair's end share: the device, its
 * NAPIs that PASS packets go up on, and the XDP offload to its engine.
 */
#ifndef _DRIVERS_NET_KNOD_KNOD_LINK_H
#define _DRIVERS_NET_KNOD_KNOD_LINK_H

#include <linux/netdevice.h>
#include <net/knod.h>
#include <uapi/linux/knod.h>
#include <net/rtnetlink.h>

struct knod_link {
	/* The NIC under a knod link; NULL for a vknod end. */
	struct net_device *lower;
	/* A vknod end's other end, under RTNL; NULL over a NIC. */
	struct net_device *peer;
	struct knod_dev *knodev;
	/* A queue's PASS packets go up this device on its NAPI, the NIC's
	 * own not running for queues it handed over.
	 */
	struct napi_struct napi[KNOD_SPSC_MAX];
};

extern struct rtnl_link_ops vknod_link_ops;

int knod_link_poll(struct napi_struct *napi, int budget);
int knod_link_stop(struct net_device *dev);
int knod_link_bpf(struct net_device *dev, struct netdev_bpf *xdp);
void knod_link_setup(struct net_device *dev);

#endif /* _DRIVERS_NET_KNOD_KNOD_LINK_H */
