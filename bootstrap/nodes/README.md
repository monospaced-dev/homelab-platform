# Node-level setup (all 4 RK1 nodes)

Settings on the nodes themselves that Argo CD can't manage. Apply by hand on a
rebuild, on every node (k3s-server, k3s-agent-1, k3s-agent-2, k3s-agent-3).

## Packages Longhorn needs

    sudo apt install -y open-iscsi nfs-common

## multipathd must ignore Longhorn's iSCSI disks

Longhorn attaches each volume to its node as an iSCSI disk (`/dev/sdX`). Ubuntu's
`multipathd` claims new `sd*` disks as soon as they appear (e.g. `mpatha`), which
holds the device open, and the CSI mount then fails with
"already mounted or mount point busy" (exit status 32). This is Longhorn's
documented Ubuntu issue; it hit family-budget's Postgres volume on 2026-12-11
after the OS patch pass.

The nodes' own disks are `mmcblk0` (eMMC) and NVMe, never `sd*`, so blacklisting
`sd*` only affects Longhorn volumes. Append to `/etc/multipath.conf` and restart:

    grep -q "^blacklist" /etc/multipath.conf || sudo tee -a /etc/multipath.conf >/dev/null <<'CONF'

    blacklist {
        devnode "^sd[a-z0-9]+"
    }
    CONF
    sudo systemctl restart multipathd

If a volume is already stuck: `sudo multipath -ll` shows the claimed map; release
it with `sudo multipath -f <map-name>` and the kubelet's next retry mounts it.

## Rebooting a node

Run `sudo /usr/local/bin/k3s-killall.sh && sudo reboot`, not a plain reboot.
Draining leaves DaemonSets (longhorn-manager) running, and its NFS backup-target
mount hangs systemd-shutdown once networking is down (agent-1, 2026-12-11).
