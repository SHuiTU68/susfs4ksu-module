# Remove the userspace CLI (wrapper + real binary) from every location this
# module installs it to, so switching managers never leaves a stale copy.
for _d in /data/adb/ap/bin /data/adb/ksu/bin /data/adb/modules/susfs4ksu/bin; do
	rm -f "$_d/ksu_susfs" "$_d/ksu_susfs_real"
done
# Remove the KPM from APatch's persistent store.  customize.sh installs it to
# /data/adb/ap/kpm/susfs_kpm/ on every module install, so uninstalling the
# module should not leave a stale KPM that keeps loading at boot.
# If you baked the KPM into the boot image yourself, reflash a non-susfs boot
# image as well — this line cannot unload a resident module.
rm -rf /data/adb/ap/kpm/susfs_kpm
# Remove the persistent state (manager-neutral location) and the old
# APatch-only one.
rm -rf /data/adb/susfs4ksu
rm -rf /data/adb/ap/susfs4ksu
