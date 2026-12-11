#!/bin/sh
# susfs4ksu module customize.sh — universal edition (Magisk / KernelSU / APatch).
#
# This installer ships TWO artifacts:
#   tools/ksu_susfs_arm64 — userspace CLI for the standalone APsusfs kernel
#   patch (reboot() control channel) and, on APatch, the susfs_kpm companion
#   through the kcmp command channel / sc_kpm_control().  Installed into
#   ${MODPATH}/bin always, plus the manager's own bin dir when it has one.
#   susfs_kpm.kpm — the KernelPatch Module.  APatch only: deployed to
#   /data/adb/ap/kpm/susfs_kpm/susfs_kpm.kpm so APatch loads it at the
#   post-fs-data user event on the next boot (no boot-image surgery needed).
#   Magisk and KernelSU skips this step; the kernel patch alone provides the
#   filesystem side there.
#
# A KPM embedded in the boot image still takes precedence: it is loaded at
# kernel init, long before the store is scanned.  post-fs-data.sh and
# action.sh both warn when the running KPM's version differs from
# module.prop:kpmVersion, which is the signature of that shadowing.
PATH=/data/adb/ap/bin:/data/adb/ksu/bin:/data/data/com.termux/files/usr/bin:$PATH
AP_BIN=/data/adb/ap/bin/apd
PERSISTENT_DIR=/data/adb/susfs4ksu

# Root manager this install runs under: apatch | ksu | magisk | none.
# The module is manager-neutral; only the KPM deployment and the CLI's
# fallback supercall are APatch-specific.
if [ "$APATCH" = "true" ] || [ -x "${AP_BIN}" ]; then
    SUSFS_MANAGER=apatch
elif [ "$KSU" = "true" ] || [ -n "$KSU_VER" ] || [ -d /data/adb/ksu ]; then
    SUSFS_MANAGER=ksu
elif [ -n "$MAGISK_VER" ] || [ -d /data/adb/magisk ]; then
    SUSFS_MANAGER=magisk
else
    SUSFS_MANAGER=none
fi
ui_print "[-] Root manager: ${SUSFS_MANAGER}"

unzip -qq ${ZIPFILE} -d ${TMPDIR}/susfs

susfs4ksu_config_check() {
  ui_print " "
  ui_print "****************************************"
  ui_print "     SUSFS4AP Config Folder exists      "
  ui_print "****************************************"
  ui_print "     Do you want to reset settings?     "
  ui_print "****************************************"
  ui_print "  Volume Up (+): Reset to default"
  ui_print "  Volume Down (-): Keep current settings"
  ui_print " "
  ui_print "  Keep current settings in 10 seconds"
  ui_print "****************************************"
  local timeout=10
  local start_time=$(date +%s)
  while true; do
    local current_time=$(date +%s)
    if [ $((current_time - start_time)) -ge $timeout ]; then
      ui_print "[-] Timeout: Selected keep current settings"
      break
    fi
    local key_event=$(timeout 0.5 getevent -l 2>/dev/null)
    if echo "$key_event" | grep -q "KEY_VOLUMEUP"; then
      ui_print "[-] Key Detected: Selected Yes, reset to default"
	  ui_print "[-] Resetting susfs4ap settings to default..."
	  # Wipe both the current location and the pre-migration one, otherwise a
	  # stale /data/adb/susfs4ksu would be copied back in by the migration
	  # block below and "reset" would do nothing.
	  rm -rf /data/adb/ap/susfs4ksu /data/adb/susfs4ksu
	  SUSFS_RESET_PERFORMED=1
      break
    elif echo "$key_event" | grep -q "KEY_VOLUMEDOWN"; then
      ui_print "[-] Key Detected: Selected No, keep current settings"
      break
    fi
  done
}

# ---- Install userspace binary (with su-fallback wrapper) ----
# The real binary (ksu_susfs_real) auto-detects the APatch superkey via
# multiple strategies (see kpm_call.h:get_supercall_key()):
#   1. kptools -l on the active boot partition
#   2. Raw scan of boot partition for "KP1158" magic + superkey at offset 0xE8
#   3. apd cmdline (-s <key> during boot stages only)
#   4. Fallback to "su" (works only when no superkey was preset)
# This is only needed for the KPM control channel; on Magisk/KernelSU the CLI
# talks to the kernel patch through the reboot() syscall and never needs a
# superkey.  The wrapper retries via `su -c` when the binary returns EPERM.
ui_print "[-] Installing ksu_susfs userspace tool"
chmod +x "${TMPDIR}/susfs/tools/ksu_susfs_arm64"

install_cli() {
	_dir=$1
	mkdir -p "$_dir"
	cp -f ${TMPDIR}/susfs/tools/ksu_susfs_arm64 "$_dir/ksu_susfs_real"
	chmod 755 "$_dir/ksu_susfs_real"
	cat > "$_dir/ksu_susfs" <<'WRAPPER'
#!/system/bin/sh
# ksu_susfs wrapper — retries via su when the kernel rejects the call.
# ksu_susfs_real talks to the standalone APsusfs kernel patch over the
# reboot() channel and, on APatch, to the susfs_kpm companion; the su -c
# retry covers the case where the APatch superkey could not be extracted.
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

# The module keeps its own copy so action.sh can repair a clobbered install
# and so Magisk (which has no shared bin dir) always has a working CLI.
install_cli ${MODPATH}/bin
# Pristine copy used by action.sh / susfs-bin-update.sh for repair.
cp -f ${TMPDIR}/susfs/tools/ksu_susfs_arm64 ${MODPATH}/bin/ksu_susfs_arm64
chmod 755 ${MODPATH}/bin/ksu_susfs_arm64
case "$SUSFS_MANAGER" in
apatch) install_cli /data/adb/ap/bin ;;
ksu)    install_cli /data/adb/ksu/bin ;;
esac
if [ "$SUSFS_MANAGER" = "none" ]; then
	ui_print "[!] No supported root manager detected; the CLI is only"
	ui_print "    available at ${MODPATH}/bin/ksu_susfs"
fi

# ---- Install the KPM into APatch's persistent KPM store ----
# APatch loads KPMs from /data/adb/ap/kpm/<id>/<id>.kpm at the
# `post-fs-data: before` user event (see KernelPatch
# kernel/patch/android/userd.c:load_ap_kpm_modules(), called from
# kernel/patch/common/user_event.c).  A `disable` marker file inside the
# module directory skips it.  Writing the file here is byte-for-byte what the
# APatch app's KPM tab -> "Install" action does, and it means the KPM no
# longer has to be baked into the boot image as an extra item.
#
# We deliberately do NOT try to load it from the installer:
# SUPERCALL_KPM_LOAD sits behind `if (!is_authed) return -EPERM;`.  is_authed
# is granted only by (a) a matching preset superkey, or (b) being the
# trusted-manager UID (APatch app, verified by APK signature).  A root shell
# gets is_trusted_caller but NOT is_authed, so loading must happen at boot.
#
# We ALWAYS deploy the file (idempotent), even when a KPM is currently
# resident.  The previous revision skipped deployment when dmesg contained
# "susfs_kpm: loaded" — which on this device was true whenever the KPM had
# been embedded in the boot image, so the store stayed empty and every
# module update silently kept running the *stale embedded* KPM.  Deploying
# unconditionally makes the store authoritative once the embedded copy is
# removed, and post-fs-data.sh warns when the running KPM's version differs
# from the one shipped here.
KPM_ID=susfs_kpm
KPM_DIR=/data/adb/ap/kpm/${KPM_ID}
KPM_VER=$(sed -n 's/^kpmVersion=//p' ${MODPATH}/module.prop 2>/dev/null | head -1)
# The CI zips susfs_kpm.kpm at the archive root.  Magisk-family installers
# extract the whole archive into $MODPATH, and this script additionally
# unzips it into $TMPDIR/susfs for the userspace tool — accept either.
KPM_SRC=""
for cand in "${MODPATH}/${KPM_ID}.kpm" "${TMPDIR}/susfs/${KPM_ID}.kpm"; do
	[ -f "$cand" ] && KPM_SRC="$cand" && break
done
if [ "$SUSFS_MANAGER" != "apatch" ]; then
	ui_print "[-] ${SUSFS_MANAGER}: KPM deployment skipped (the kernel patch"
	ui_print "    provides the filesystem side; a KPM is only loadable on APatch)"
elif [ -n "$KPM_SRC" ]; then
	ui_print "[-] Installing KPM${KPM_VER:+ v${KPM_VER}} to ${KPM_DIR}/${KPM_ID}.kpm"
	mkdir -p ${KPM_DIR}
	cp -f "$KPM_SRC" "${KPM_DIR}/${KPM_ID}.kpm"
	chmod 644 "${KPM_DIR}/${KPM_ID}.kpm"
	if [ -e "${KPM_DIR}/disable" ]; then
		ui_print "[!] ${KPM_DIR}/disable exists — KPM stays disabled"
	else
		ui_print "[-] susfs_kpm will be loaded by APatch at the"
		ui_print "    post-fs-data event on the next reboot"
	fi
	# If the KPM is ALSO embedded in the boot image, the embedded copy wins
	# (it is loaded at kernel init, before the store is scanned).  Detect and
	# report it so the user isn't left wondering why an update "did nothing".
	if dmesg 2>/dev/null | grep -q "susfs_kpm:"; then
		embedded_ver=$(dmesg 2>/dev/null | grep 'susfs_kpm: version=' | tail -1 | sed 's/.*version=//;s/ .*//')
		if [ -n "$embedded_ver" ]; then
			ui_print "[!] A KPM is already loaded in this boot (v${embedded_ver})."
			ui_print "[!] If it lives in the boot image it will shadow this copy —"
			ui_print "[!] remove it via APatch -> KPM tab (or re-embed v${KPM_VER:-the new one})."
		fi
	fi
else
	ui_print "[!] ${KPM_ID}.kpm missing from the zip"
	ui_print "    Re-flash, or load the KPM manually from APatch's KPM tab"
fi

# set permissions
chmod 644 ${MODPATH}/post-fs-data.sh ${MODPATH}/post-mount.sh ${MODPATH}/service.sh ${MODPATH}/boot-completed.sh ${MODPATH}/action.sh ${MODPATH}/uninstall.sh ${MODPATH}/susfs-bin-update.sh ${MODPATH}/susfs_reset.sh

# Persistent state lives in the manager-neutral /data/adb/susfs4ksu for every
# manager (it was /data/adb/ap/susfs4ksu in the APatch-only revision, and the
# stock susfs4ksu location before that); both older locations are migrated.
LEGACY_PERSISTENT_DIRS="/data/adb/ap/susfs4ksu"
SUSFS_RESET_PERFORMED=0

# Check if a config folder exists (current or any pre-migration one)
_config_found=0
for _d in $PERSISTENT_DIR $LEGACY_PERSISTENT_DIRS; do
	[ -d "$_d" ] && _config_found=1 && break
done
if [ "$_config_found" = "1" ]; then
susfs4ksu_config_check
fi

ui_print "[-] Preparing susfs4ksu persistent directory"
mkdir -p $PERSISTENT_DIR
if [ "$SUSFS_RESET_PERFORMED" = "0" ]; then
	# Bring an existing install's settings across so that upgrading the module
	# does not silently reset every toggle to the shipped default.  Files
	# already present in the new location win: that directory is the one the
	# CLI writes to, so its copies are the live ones.
	for LEGACY_PERSISTENT_DIR in $LEGACY_PERSISTENT_DIRS; do
		[ -d "$LEGACY_PERSISTENT_DIR" ] || continue
		ui_print "[-] Migrating settings: $LEGACY_PERSISTENT_DIR -> $PERSISTENT_DIR"
		for f in "$LEGACY_PERSISTENT_DIR"/*; do
			[ -f "$f" ] || continue
			b=$(basename "$f")
			[ -e "$PERSISTENT_DIR/$b" ] || cp -f "$f" "$PERSISTENT_DIR/$b"
		done
	done
fi
files="sus_mount.txt try_umount.txt sus_path.txt sus_path_loop.txt sus_maps.txt sus_open_redirect.txt legit_mounts.txt sus_kstat_statically.json config.sh"
for i in $files ; do
    if [ ! -f $PERSISTENT_DIR/$i ] ; then
        # If file doesn't exist, create it
        cat $MODPATH/$i > $PERSISTENT_DIR/$i
    elif [ "$i" = "config.sh" ]; then
        # Ensure file ends with newline
        [ -s "$PERSISTENT_DIR/$i" ] && [ "$(tail -c1 "$PERSISTENT_DIR/$i" | xxd -p)" != "0a" ] && echo "" >> "$PERSISTENT_DIR/$i"
        # For config.sh, append only new keys
        while IFS= read -r line; do
            # Extract key name before = sign
            key=$(echo "$line" | cut -d'=' -f1)
            # Only append if key doesn't exist
            grep -q "^${key}=" "$PERSISTENT_DIR/$i" || echo "$line" >> "$PERSISTENT_DIR/$i"
        done < "$MODPATH/$i"
    fi
    rm $MODPATH/$i
done

# Random ro.boot.vbmeta.size value
vbmeta_size=$(( 5504 + (RANDOM % 14 + 1)*1024 ))  # 5504~16384

# Data persistence
if grep -q "^vbmeta_size=" $PERSISTENT_DIR/config.sh; then
    sed -i "s/^vbmeta_size=.*/vbmeta_size=$vbmeta_size/" $PERSISTENT_DIR/config.sh
else
    echo "vbmeta_size=$vbmeta_size" >> $PERSISTENT_DIR/config.sh
fi

rm -rf ${MODPATH}/tools
rm ${MODPATH}/customize.sh

# EOF
