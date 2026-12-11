#!/bin/sh
# Update the ksu_susfs userspace binary shipped inside the module.
# A downloaded binary must implement the standalone APsusfs reboot() command
# channel; the upstream sidex15 universal binary only speaks the KernelSU
# variant, so only use builds made for this patch.
# The wrapper script (ksu_susfs) is preserved; this only replaces the real
# binary (ksu_susfs_real), which lives in the module dir so it works under
# every manager.
MODDIR=/data/adb/modules/susfs4ksu
. ${MODDIR}/utils.sh
SUSFS_REAL=$MODDIR/bin/ksu_susfs_real
TMPDIR=$PERSISTENT_DIR

echo "***************************************"
echo "SUSFS4KSU Userspace tool update script"
echo "***************************************"
echo "[!] NOTE: The upstream sidex15 binary is NOT APatch-compatible and"
echo "[!] does not implement the standalone APsusfs kernel channel."
echo "[!] Only use a build made for this module."
echo "***************************************"

download() { busybox wget -T 1 --no-check-certificate -qO - "$1"; }
if command -v curl > /dev/null 2>&1; then
	download() { curl --connect-timeout 1 -Ls "$1"; }
fi

if download "https://raw.githubusercontent.com/sidex15/susfs4ksu-binaries/universal-binary/ksu_susfs_arm64" > ${TMPDIR}/ksu_susfs_remote ; then
    chmod +x ${TMPDIR}/ksu_susfs_remote
    if ${TMPDIR}/ksu_susfs_remote > /dev/null 2>&1 ; then
		# Install as ksu_susfs_real (wrapper is preserved)
		mv -f ${TMPDIR}/ksu_susfs_remote ${SUSFS_REAL}
		chmod 755 ${SUSFS_REAL}
		# Refresh the manager-facing copies that exist on this device.
		for _d in /data/adb/ap/bin /data/adb/ksu/bin; do
			[ -d "$_d" ] && cp -f ${SUSFS_REAL} "$_d/ksu_susfs_real" 2>/dev/null
		done
		echo "[-] Update Complete!"
    else
		echo "[!] Download Test Failed"
		echo "[!] Update Failed"
        exit 1
    fi
else
	echo "[!] No internet connection or susfs binaries not found"
	echo "[!] Update Failed"
    exit 1
fi
#EOL
