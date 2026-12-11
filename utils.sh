#!/bin/sh
# Shared helpers for every module script.
#
# The module is manager-neutral: the module directory is always
# /data/adb/modules/susfs4ksu and all persistent state lives in
# /data/adb/susfs4ksu, so the same zip works under Magisk, KernelSU, APatch
# and a bare root shell ("none").  Only the KPM deployment and the APatch
# supercall fallback are APatch-specific; every manager reaches the kernel
# patch through the reboot() control channel.

MODDIR=${MODDIR:-/data/adb/modules/susfs4ksu}
PERSISTENT_DIR=${PERSISTENT_DIR:-/data/adb/susfs4ksu}
SUSFS_BIN=${SUSFS_BIN:-$MODDIR/bin/ksu_susfs}

# Root manager this module runs under: apatch | ksu | magisk | none.
# The manager sets APATCH / KSU_VER / MAGISK_VER in the script environment;
# the directory probes cover manual invocations from a root shell.
susfs_detect_manager() {
	if [ "$APATCH" = "true" ] || [ -x /data/adb/ap/bin/apd ]; then
		echo apatch
	elif [ "$KSU" = "true" ] || [ -n "$KSU_VER" ] || [ -d /data/adb/ksu ]; then
		echo ksu
	elif [ -n "$MAGISK_VER" ] || [ -d /data/adb/magisk ]; then
		echo magisk
	else
		echo none
	fi
}
SUSFS_MANAGER=${SUSFS_MANAGER:-$(susfs_detect_manager)}

# APatch's manager binary.  Empty on other managers, so every KPM/kernel-patch
# specific call site can simply test for it.
if [ "$SUSFS_MANAGER" = "apatch" ] && [ -x /data/adb/ap/bin/apd ]; then
	AP_BIN=/data/adb/ap/bin/apd
else
	AP_BIN=
fi

PATH=$MODDIR/bin:/data/adb/ap/bin:/data/adb/ksu/bin:$PATH
kernel_version='default'
kernel_build='default'
[ -f $PERSISTENT_DIR/config.sh ] && . $PERSISTENT_DIR/config.sh
## susfs_clone_perm <file/or/dir/perm/to/be/changed> <file/or/dir/to/clone/from>
susfs_clone_perm() {
	TO=$1
	FROM=$2
	if [ -z "${TO}" -o -z "${FROM}" ]; then
		return
	fi
	CLONED_PERM_STRING=$(stat -c "%a %U %G" ${FROM})
	set ${CLONED_PERM_STRING}
	chmod $1 ${TO}
	chown $2:$3 ${TO}
	busybox chcon --reference=${FROM} ${TO}
}

## susfs_hexpatch_props <target_prop_name> <spoofed_prop_name> <spoofed_prop_value>
susfs_hexpatch_props() {
	TARGET_PROP_NAME=$1
	SPOOFED_PROP_NAME=$2
	SPOOFED_PROP_VALUE=$3
	if [ -z "${TARGET_PROP_NAME}" -o -z "${SPOOFED_PROP_NAME}" -o -z "${SPOOFED_PROP_VALUE}" ]; then
		return 1
	fi
	if [ "${#TARGET_PROP_NAME}" != "${#SPOOFED_PROP_NAME}" ]; then
		return 1
	fi
	resetprop -n ${TARGET_PROP_NAME} ${SPOOFED_PROP_VALUE}
	magiskboot hexpatch /dev/__properties__/$(resetprop -Z ${TARGET_PROP_NAME}) $(echo -n ${TARGET_PROP_NAME} | xxd -p | tr "[:lower:]" "[:upper:]") $(echo -n ${SPOOFED_PROP_NAME} | xxd -p | tr "[:lower:]" "[:upper:]")
}

check_missing_prop() {
  local NAME=$1
  local EXPECTED=$2
  local VALUE=$(resetprop $NAME)
  [ -z $VALUE ] && resetprop $NAME $EXPECTED # if the property is missing
}

check_reset_prop() {
  local NAME=$1
  local EXPECTED=$2
  local VALUE=$(resetprop $NAME)
  [ -z $VALUE ] || [ $VALUE = $EXPECTED ] || resetprop $NAME $EXPECTED # if the property is not what we expect
}

check_missing_match_prop() {
  local NAME=$1
  local EXPECTED=$2
  local VALUE=$(resetprop $NAME)
  [ -z $VALUE ] || [ $VALUE = $EXPECTED ] || resetprop $NAME $EXPECTED # if the property is not what we expect
  [ -z $VALUE ] && resetprop $NAME $EXPECTED # if the property is missing
}

contains_reset_prop() {
  local NAME=$1
  local CONTAINS=$2
  local NEWVAL=$3
  [[ "$(resetprop $NAME)" = *"$CONTAINS"* ]] && resetprop $NAME $NEWVAL
}

spoof_uname() {
	[ -z $kernel_version ] && kernel_version='default'
	[ -z $kernel_build ] && kernel_build='default'
	${SUSFS_BIN} set_uname "$kernel_version" "$kernel_build"
}
