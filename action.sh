#!/system/bin/sh
# susfs4ksu action.sh — status + repair (universal: Magisk / KernelSU / APatch).
#
# HISTORY / WHY THIS NO LONGER UPDATES FROM THE CLOUD
# ---------------------------------------------------
# Upstream susfs4ksu's action.sh downloaded the "universal binary" from
#   https://raw.githubusercontent.com/sidex15/susfs4ksu-binaries/universal-binary/ksu_susfs_arm64
# and copied it over the installed CLI.  That binary talks to KernelSU
# (reboot-magic syscall + ksu-specific prctls); it does not implement the
# standalone APsusfs channel.  Running it here replaced this module's
# su-fallback *wrapper* with the foreign binary, and every subsequent command
# failed with
#   [-] Requires susfs v1.5.3+
# i.e. the act of "updating" broke the userspace tool until the module was
# re-flashed.
#
# So this action now reports status and *repairs* a clobbered install:
#   * recreates the su-fallback wrapper if it is missing/foreign
#   * restores the real binary from the pristine copy kept by customize.sh
#   * re-deploys the KPM into APatch's KPM store (APatch only)
# It never downloads anything.

MODDIR=/data/adb/modules/susfs4ksu
. ${MODDIR}/utils.sh
PRISTINE=${MODDIR}/bin/ksu_susfs_arm64
REAL_BIN=${MODDIR}/bin/ksu_susfs_real
KPM_ID=susfs_kpm
KPM_DIR=/data/adb/ap/kpm/${KPM_ID}
TMPDIR=$PERSISTENT_DIR

# Bin dirs that get a copy of the CLI, depending on the manager.
case "$SUSFS_MANAGER" in
apatch) CLI_DIRS="/data/adb/ap/bin" ;;
ksu)    CLI_DIRS="/data/adb/ksu/bin" ;;
*)      CLI_DIRS="" ;;
esac

echo "***************************************"
echo " SUSFS4KSU status / repair"
echo "***************************************"
echo "[-] Root manager: ${SUSFS_MANAGER}"

# ---- 1. Running kernel side identity (command channel) -----------------
echo "[-] Querying the susfs command channel..."
if [ -x "$SUSFS_BIN" ]; then
	ver=$(${SUSFS_BIN} show version 2>/dev/null | head -1 | tr -d '\r')
	var=$(${SUSFS_BIN} show variant 2>/dev/null | head -1 | tr -d '\r')
	feat=$(${SUSFS_BIN} show enabled_features 2>/dev/null | grep -c '^CONFIG_')
	[ -z "$ver" ] && ver="(no reply)"
	[ -z "$var" ] && var="(no reply)"
	echo "    version : $ver"
	echo "    variant : $var"
	echo "    features: ${feat} reported"
	[ "$ver" = "(no reply)" ] && echo "    -> NO REPLY: the kernel patch / KPM is not loaded"
	[ "$ver" != "(no reply)" ] && echo "    -> command channel OK"
else
	echo "[!] ${SUSFS_BIN} missing — userspace tool not installed"
fi

# ---- 2. Userspace tool integrity --------------------------------------
echo "[-] Checking userspace tool..."
need_wrapper=0
if [ ! -x "$REAL_BIN" ]; then
	if [ -x "$PRISTINE" ]; then
		cp -f "$PRISTINE" "$REAL_BIN"
		chmod 755 "$REAL_BIN"
		echo "    restored ksu_susfs_real from the module copy"
	else
		echo "[!] ksu_susfs_real missing and no pristine copy in ${PRISTINE}"
		echo "    Re-flash the module to restore the userspace tool."
	fi
fi
# The wrapper is a tiny shell script.  Anything else sitting next to the real
# binary (a foreign/cloud binary, a stale real binary, ...) is replaced.
if [ ! -x "$SUSFS_BIN" ]; then
	need_wrapper=1
elif ! grep -q 'ksu_susfs_real' "$SUSFS_BIN" 2>/dev/null; then
	echo "[!] ${SUSFS_BIN} is not this module's wrapper (foreign binary)"
	need_wrapper=1
fi
write_wrapper() {
	_dir=$1
	mkdir -p "$_dir" 2>/dev/null
	cat > "$_dir/ksu_susfs" <<'WRAPPER'
#!/system/bin/sh
# ksu_susfs wrapper — retries via su when the kernel rejects the call.
REAL=${0%/*}/ksu_susfs_real
[ -x "$REAL" ] || REAL=/data/adb/modules/susfs4ksu/bin/ksu_susfs_real
[ -x "$REAL" ] || REAL=/data/adb/ap/bin/ksu_susfs_real
[ -x "$REAL" ] || exit 127
"$REAL" "$@"
rc=$?
# 255 = -1 = EPERM: supercall/reboot channel rejected.
if [ $rc -eq 255 ] && command -v su >/dev/null 2>&1; then
	exec su -c "exec '$REAL' $(printf "'%s' " "$@")" 2>/dev/null
fi
exit $rc
WRAPPER
	chmod 755 "$_dir/ksu_susfs"
}
if [ $need_wrapper -eq 1 ]; then
	write_wrapper ${MODDIR}/bin
	for _d in $CLI_DIRS; do
		[ -x "$REAL_BIN" ] && cp -f "$REAL_BIN" "$_d/ksu_susfs_real" 2>/dev/null
		write_wrapper "$_d"
	done
	echo "    wrapper restored"
else
	echo "    wrapper OK"
fi

# ---- 3. KPM store deployment (APatch only) ----------------------------
if [ "$SUSFS_MANAGER" = "apatch" ]; then
	echo "[-] Checking the KPM store (${KPM_DIR})..."
	if [ -f "${MODDIR}/${KPM_ID}.kpm" ]; then
		mkdir -p "$KPM_DIR"
		if [ ! -f "${KPM_DIR}/${KPM_ID}.kpm" ] || ! cmp -s "${MODDIR}/${KPM_ID}.kpm" "${KPM_DIR}/${KPM_ID}.kpm"; then
			cp -f "${MODDIR}/${KPM_ID}.kpm" "${KPM_DIR}/${KPM_ID}.kpm"
			chmod 644 "${KPM_DIR}/${KPM_ID}.kpm"
			echo "    deployed ${KPM_ID}.kpm -> ${KPM_DIR}"
		else
			echo "    store copy already up to date"
		fi
		[ -e "${KPM_DIR}/disable" ] && echo "[!] ${KPM_DIR}/disable exists — the KPM stays disabled"
	else
		echo "[!] ${MODDIR}/${KPM_ID}.kpm missing — re-flash the module"
	fi

	# ---- 4. Boot-image shadow check -----------------------------------
	# A KPM baked into the boot image is loaded at kernel init, before the
	# store is scanned, so it always wins.  Detect the mismatch instead of
	# silently running the old one.
	store_ver=$(grep -a -o 'susfs_kpm: version=[^ ]*' /data/adb/ap/log/dmesg.log 2>/dev/null | tail -1 | sed 's/.*version=//')
	boot_ver=$(dmesg 2>/dev/null | grep 'susfs_kpm: version=' | tail -1 | sed 's/.*version=//;s/ .*//')
	echo "[-] Versions: boot-image KPM=${boot_ver:-none-in-this-boot} store=${store_ver:-unknown}"
	echo "    (an embedded KPM is loaded first and shadows the store copy;"
	echo "     remove it in the APatch app -> KPM tab, then re-patch the boot image)"
else
	echo "[-] ${SUSFS_MANAGER}: no KPM to manage (the standalone kernel patch"
	echo "    provides the kernel side)"
fi

echo "***************************************"
echo " Done."
echo "***************************************"
