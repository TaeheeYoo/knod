// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * A vknod pair: two devices with no NIC, like veth's ends, each with a GPU
 * engine and programs of its own, and what one end sends received by the
 * other's engine, its program seeing it.
 *
 *	ip link add kv0 type vknod id 128 [ cus CUS ] peer name kv1
 */

#include <linux/etherdevice.h>
#include <linux/if_link.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <net/rtnetlink.h>

#include "knod_link.h"

#define VKNOD_LINK_FEATURES	(NETIF_F_SG | NETIF_F_HW_CSUM | \
				 NETIF_F_HIGHDMA | NETIF_F_RXCSUM | \
				 NETIF_F_TSO | NETIF_F_TSO6 | \
				 NETIF_F_TSO_ECN)
/* A GSO packet goes through whole, as big as the other end's staging for
 * one takes.
 */
#define VKNOD_TSO_MAX		(SZ_64K - 512)

/* Into the other end's engine, as a NIC would receive it there. */
static netdev_tx_t vknod_link_xmit(struct sk_buff *skb, struct net_device *dev)
{
	struct knod_link *kl = netdev_priv(dev);
	struct net_device *peer = READ_ONCE(kl->peer);
	struct knod_dev *knodev = NULL;
	unsigned int len = skb->len;

	if (peer)
		knodev = READ_ONCE(((struct knod_link *)netdev_priv(peer))->knodev);
	if (knodev && netif_carrier_ok(dev) && knodev->accel_ops->pair_xmit &&
	    knodev->accel_ops->pair_xmit(knodev, skb)) {
		dev_sw_netstats_tx_add(dev, 1, len);
		return NETDEV_TX_OK;
	}
	DEV_STATS_INC(dev, tx_dropped);
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

/*
 * Up: the end's engine and its NAPIs, a queue's where its CPU is; the
 * carrier on once both ends are up.
 */
static int vknod_link_open(struct net_device *dev)
{
	struct knod_link *kl = netdev_priv(dev);
	struct knod_dev *knodev = kl->knodev;
	int i;

	if (!knodev || !kl->peer)
		return -ENODEV;
	for (i = 0; i < KNOD_SPSC_MAX; i++) {
		napi_enable(&kl->napi[i]);
		WRITE_ONCE(knodev->wpriv[i].napi_cpu,
			   cpumask_local_spread(i, NUMA_NO_NODE));
		WRITE_ONCE(knodev->wpriv[i].napi, &kl->napi[i]);
	}
	knod_dev_start(knodev);
	if (netif_running(kl->peer)) {
		netif_carrier_on(dev);
		netif_carrier_on(kl->peer);
	}
	return 0;
}

static int vknod_link_stop(struct net_device *dev)
{
	struct knod_link *kl = netdev_priv(dev);

	netif_carrier_off(dev);
	if (kl->peer)
		netif_carrier_off(kl->peer);
	return knod_link_stop(dev);
}

/* The other end's program sees frames: no GSO while it runs, as veth. */
static netdev_features_t vknod_link_fix_features(struct net_device *dev,
						 netdev_features_t features)
{
	struct knod_link *kl = netdev_priv(dev);
	struct net_device *peer = READ_ONCE(kl->peer);
	struct knod_dev *pd;

	pd = peer ? READ_ONCE(((struct knod_link *)netdev_priv(peer))->knodev) :
		    NULL;
	if (pd && knod_dev_active(pd))
		features &= ~NETIF_F_GSO_MASK;
	return features;
}

/* A program on or off: the other end's GSO follows. */
static int vknod_link_bpf(struct net_device *dev, struct netdev_bpf *xdp)
{
	struct knod_link *kl = netdev_priv(dev);
	int err = knod_link_bpf(dev, xdp);

	if (!err && xdp->command == XDP_SETUP_PROG_HW && kl->peer)
		netdev_update_features(kl->peer);
	return err;
}

static int vknod_link_get_iflink(const struct net_device *dev)
{
	struct knod_link *kl = netdev_priv(dev);
	struct net_device *peer = READ_ONCE(kl->peer);

	return peer ? READ_ONCE(peer->ifindex) : 0;
}

static const struct net_device_ops vknod_link_netdev_ops = {
	.ndo_open		= vknod_link_open,
	.ndo_stop		= vknod_link_stop,
	.ndo_start_xmit		= vknod_link_xmit,
	.ndo_bpf		= vknod_link_bpf,
	.ndo_fix_features	= vknod_link_fix_features,
	.ndo_get_stats64	= dev_get_tstats64,
	.ndo_get_iflink		= vknod_link_get_iflink,
};

/* A queue a CPU, as many as the accel takes. */
static unsigned int vknod_link_num_queues(void)
{
	return min_t(unsigned int, num_online_cpus(), KNOD_SPSC_MAX);
}

/* An end of a pair: an Ethernet device of its own address and MTU. */
static void vknod_end_init(struct net_device *dev, struct nlattr **tb)
{
	struct knod_link *kl = netdev_priv(dev);
	int i;

	dev->netdev_ops = &vknod_link_netdev_ops;
	dev->xfrmdev_ops = NULL;
	if (!tb[IFLA_ADDRESS])
		eth_hw_addr_random(dev);
	/* The GPU's RX slots are sized to it when it attaches. */
	dev->min_mtu = dev->mtu;
	dev->max_mtu = dev->mtu;
	/* GSO packets and checksums to fill in go through as they are, to
	 * the other end's stack, as veth's do: unless the other end runs a
	 * program, which sees frames.
	 */
	dev->hw_features = VKNOD_LINK_FEATURES;
	dev->features = VKNOD_LINK_FEATURES;
	netif_set_tso_max_size(dev, VKNOD_TSO_MAX);
	for (i = 0; i < KNOD_SPSC_MAX; i++)
		netif_napi_add(dev, &kl->napi[i], knod_link_poll);
}

/* An end of a pair off the GPU.  Under knod_lock. */
static void vknod_end_detach(struct knod_link *kl)
{
	struct knod_dev *peer;

	if (!kl->knodev)
		return;
	/* Both ends closed, so no drain hands the other end an XDP_TX. */
	peer = kl->knodev->peer;
	if (peer)
		WRITE_ONCE(peer->peer, NULL);
	WRITE_ONCE(kl->knodev->peer, NULL);
	knod_nl_notify_dev(kl->knodev, KNOD_CMD_DEV_DEL_NTF);
	knod_dev_detach(kl->knodev);
	kl->knodev = NULL;
}

/*
 * No NIC: @dev and a peer made here, like veth's, each end onto the GPU with
 * an engine of its own: the first with a share of the CUs, the second as
 * many.  Under knod_lock.
 */
static int vknod_link_create(struct net_device *dev,
			     struct rtnl_newlink_params *params,
			     struct knod_accel *accel,
			     struct netlink_ext_ack *extack)
{
	struct net *peer_net = rtnl_newlink_peer_net(params);
	struct nlattr *peer_tb[IFLA_MAX + 1], **tbp = peer_tb;
	struct knod_link *kl = netdev_priv(dev), *pl;
	struct nlattr **data = params->data;
	struct nlattr **tb = params->tb;
	unsigned char name_assign_type;
	struct net_device *peer;
	char ifname[IFNAMSIZ];
	struct ifinfomsg *ifmp;
	int err;

	ifmp = nla_data(data[IFLA_VKNOD_PEER]);
	rtnl_nla_parse_ifinfomsg(peer_tb, data[IFLA_VKNOD_PEER], extack);
	if (tbp[IFLA_IFNAME]) {
		nla_strscpy(ifname, tbp[IFLA_IFNAME], IFNAMSIZ);
		name_assign_type = NET_NAME_USER;
	} else {
		snprintf(ifname, IFNAMSIZ, "vknod%%d");
		name_assign_type = NET_NAME_ENUM;
	}
	peer = rtnl_create_link(peer_net, ifname, name_assign_type,
				&vknod_link_ops, tbp, extack);
	if (IS_ERR(peer))
		return PTR_ERR(peer);
	if (!tbp[IFLA_MTU])
		peer->mtu = dev->mtu;
	vknod_end_init(peer, tbp);
	err = register_netdevice(peer);
	if (err) {
		free_netdev(peer);
		return err;
	}
	netif_carrier_off(peer);
	err = rtnl_configure_link(peer, ifmp, 0, NULL);
	if (err)
		goto unregister_peer;

	vknod_end_init(dev, tb);
	err = register_netdevice(dev);
	if (err)
		goto unregister_peer;
	netif_carrier_off(dev);
	pl = netdev_priv(peer);
	kl->peer = peer;
	pl->peer = dev;

	err = knod_dev_attach(dev, accel, dev,
			      nla_get_u32_default(data[IFLA_VKNOD_CUS], 0), true);
	if (err) {
		NL_SET_ERR_MSG(extack, "the GPU would not attach");
		goto unregister;
	}
	kl->knodev = knod_dev_lookup(dev);
	err = knod_dev_attach(peer, accel, peer, kl->knodev->cus, true);
	if (err) {
		NL_SET_ERR_MSG(extack, "the GPU would not attach the second end");
		goto detach;
	}
	pl->knodev = knod_dev_lookup(peer);
	/* Where each end's XDP_TX goes. */
	WRITE_ONCE(kl->knodev->peer, pl->knodev);
	WRITE_ONCE(pl->knodev->peer, kl->knodev);
	knod_nl_notify_dev(kl->knodev, KNOD_CMD_DEV_ADD_NTF);
	knod_nl_notify_dev(pl->knodev, KNOD_CMD_DEV_ADD_NTF);
	return 0;

detach:
	knod_dev_detach(kl->knodev);
	kl->knodev = NULL;
unregister:
	kl->peer = NULL;
	pl->peer = NULL;
	unregister_netdevice(dev);
unregister_peer:
	unregister_netdevice(peer);
	return err;
}

/*
 * A pair goes whole, either end deleted: both down first, so neither sends
 * into the other's engine, then each off the GPU.
 */
static void vknod_link_del(struct net_device *dev, struct list_head *head)
{
	struct knod_link *kl = netdev_priv(dev);
	struct net_device *peer = kl->peer;
	struct knod_link *pl = peer ? netdev_priv(peer) : NULL;

	dev_close(dev);
	if (peer)
		dev_close(peer);
	mutex_lock(&knod_lock);
	vknod_end_detach(kl);
	if (pl)
		vknod_end_detach(pl);
	mutex_unlock(&knod_lock);
	kl->peer = NULL;
	unregister_netdevice_queue(dev, head);
	if (pl) {
		pl->peer = NULL;
		unregister_netdevice_queue(peer, head);
	}
}

static const struct nla_policy vknod_link_policy[IFLA_VKNOD_MAX + 1] = {
	[IFLA_VKNOD_ID]	= { .type = NLA_U32 },
	[IFLA_VKNOD_CUS] = NLA_POLICY_MIN(NLA_U32, 1),
	[IFLA_VKNOD_PEER] = { .len = sizeof(struct ifinfomsg) },
};

/* Also the peer's attributes, with no @data: nothing of vknod's in them. */
static int vknod_link_validate(struct nlattr *tb[], struct nlattr *data[],
			       struct netlink_ext_ack *extack)
{
	if (!data)
		return 0;
	if (!data[IFLA_VKNOD_ID] || !data[IFLA_VKNOD_PEER]) {
		NL_SET_ERR_MSG(extack, "the GPU's id and a peer are required");
		return -EINVAL;
	}
	return 0;
}

static int vknod_link_new(struct net_device *dev,
			  struct rtnl_newlink_params *params,
			  struct netlink_ext_ack *extack)
{
	struct nlattr **data = params->data;
	struct knod_accel *accel;
	int err = -ENODEV;

	if (!data || !data[IFLA_VKNOD_ID] || !data[IFLA_VKNOD_PEER]) {
		NL_SET_ERR_MSG(extack, "the GPU's id and a peer are required");
		return -EINVAL;
	}
	mutex_lock(&knod_lock);
	accel = knod_accel_lookup(nla_get_u32(data[IFLA_VKNOD_ID]));
	if (accel)
		err = vknod_link_create(dev, params, accel, extack);
	else
		NL_SET_ERR_MSG(extack, "no such GPU");
	mutex_unlock(&knod_lock);
	return err;
}

static size_t vknod_link_get_size(const struct net_device *dev)
{
	return nla_total_size(sizeof(u32)) +	/* IFLA_VKNOD_ID */
	       nla_total_size(sizeof(u32));	/* IFLA_VKNOD_CUS */
}

static int vknod_link_fill_info(struct sk_buff *skb,
				const struct net_device *dev)
{
	struct knod_link *kl = netdev_priv(dev);
	struct knod_dev *knodev = READ_ONCE(kl->knodev);

	if (knodev && (nla_put_u32(skb, IFLA_VKNOD_ID, knodev->accel->id) ||
		       nla_put_u32(skb, IFLA_VKNOD_CUS, knodev->cus)))
		return -EMSGSIZE;
	return 0;
}

static struct net *vknod_link_get_link_net(const struct net_device *dev)
{
	struct knod_link *kl = netdev_priv(dev);
	struct net_device *peer = READ_ONCE(kl->peer);

	return peer ? dev_net(peer) : dev_net(dev);
}

/* The MTU a pair is made with, up to a jumbo frame's: fixed after. */
#define VKNOD_MAX_MTU	9216

static void vknod_link_setup(struct net_device *dev)
{
	knod_link_setup(dev);
	dev->max_mtu = VKNOD_MAX_MTU;
}

struct rtnl_link_ops vknod_link_ops __read_mostly = {
	.kind		= "vknod",
	.priv_size	= sizeof(struct knod_link),
	.maxtype	= IFLA_VKNOD_MAX,
	.policy		= vknod_link_policy,
	.setup		= vknod_link_setup,
	.validate	= vknod_link_validate,
	.newlink	= vknod_link_new,
	.dellink	= vknod_link_del,
	.get_size	= vknod_link_get_size,
	.fill_info	= vknod_link_fill_info,
	.get_link_net	= vknod_link_get_link_net,
	.get_num_tx_queues = vknod_link_num_queues,
	.get_num_rx_queues = vknod_link_num_queues,
	.peer_type	= IFLA_VKNOD_PEER,
};

static int __init vknod_link_init(void)
{
	return rtnl_link_register(&vknod_link_ops);
}
device_initcall(vknod_link_init);
