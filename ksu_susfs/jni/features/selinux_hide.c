#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <susfs_defs.h>
#include <susfs_cmds.h>
#include <susfs_utils.h>
#include <kpm_call.h>
#include "selinux_hide.h"

/* KernelPatch only snapshots the clean sepolicy if this file exists at the
 * post-fs-data "before" event (kernel/patch/common/selinux_hide.c).  Disabling
 * removes it so the choice survives reboots; enabling never creates it
 * silently (a bad KP selinux_hide must not be able to bootloop the device
 * because a CLI command quietly armed it for the next boot). */
#define KP_SELINUX_HIDE_FILE "/data/adb/ap/selinux_hide"

static int clear_boot_marker(void) {
	if (unlink(KP_SELINUX_HIDE_FILE) && errno != ENOENT)
		return -errno;
	return 0;
}

void selinux_hide_print_help(void){
	log("    selinux_hide <status|1|0>\n");
	log("      |--> Bridge to KernelPatch's built-in SELinux hiding feature\n");
	log("      |--> status: print whether it is currently running (1/0)\n");
	log("      |--> 1/0: enable or disable it at runtime\n");
	log("      * Important Notes *\n");
	log("      - KernelPatch takes the clean-policy snapshot at post-fs-data;\n");
	log("        /data/adb/ap/selinux_hide must exist at boot (or enable SELinux\n");
	log("        hide in APatch Manager). This command never creates it silently.\n");
	log("      - This is APatch-specific; upstream susfs implements the same behaviour\n");
	log("        inside KernelSU's selinux_hide feature.\n");
	log("\n");
}

static void print_help(void){
	print_help_banner();
	selinux_hide_print_help();
}

int selinux_hide(int argc, char *argv[]) {
	const char *arg;
	char scratch[64];
	int query, enable = 0, rc;

	if (argc > 3) {
		print_help();
		return -EINVAL;
	}
	arg = argc > 2 ? argv[2] : "status";

	query = !strcmp(arg, "status") || !strcmp(arg, "query") || !*arg;
	if (!query) {
		if (!strcmp(arg, "1") || !strcmp(arg, "on") ||
		    !strcmp(arg, "true") || !strcmp(arg, "enable")) {
			enable = 1;
		} else if (strcmp(arg, "0") && strcmp(arg, "off") &&
		           strcmp(arg, "false") && strcmp(arg, "disable")) {
			print_help();
			return -EINVAL;
		}
	}

	rc = kpm_send_recv(CMD_SUSFS_SELINUX_HIDE, "%s",
	                   scratch, (long)sizeof(scratch), arg);
	if (rc == -ENOSYS) {
		log("[-] CMD: '0x%x', KPM susfs_kpm not loaded or KernelPatch "
		    "does not export kp_control_feature_sc\n",
		    CMD_SUSFS_SELINUX_HIDE);
		return rc;
	}
	if (rc == -EAGAIN) {
		/* No clean-policy snapshot this boot.  Do NOT create the marker
		 * automatically: doing so silently enables KernelPatch's own
		 * selinux_hide on the next boot, and if that feature is unstable on
		 * this device the result is a bootloop the user never asked for.
		 * Enabling is an explicit, documented opt-in instead. */
		log("[!] KernelPatch has no clean-policy snapshot this boot.\n"
		    "[!] To opt in, create %s and reboot (or enable SELinux hide "
		    "in APatch Manager).\n", KP_SELINUX_HIDE_FILE);
		return rc;
	}
	if (rc < 0) {
		log("[-] selinux_hide %s failed: %d\n",
		    query ? "status" : (enable ? "enable" : "disable"), rc);
		return rc;
	}

	if (query) {
		if (rc == 1) {
			log("[+] selinux_hide is running\n");
		} else if (access(KP_SELINUX_HIDE_FILE, F_OK) == 0) {
			log("[!] selinux_hide is not running, but %s exists; "
			    "reboot to take effect\n", KP_SELINUX_HIDE_FILE);
		} else {
			log("[!] selinux_hide is not running\n");
		}
		return 0;
	}

	/* A successful runtime toggle means the snapshot already existed, so the
	 * marker is already present for enable.  Disable removes it so the
	 * feature stays off across reboots; never create it here. */
	if (!enable) {
		int mr = clear_boot_marker();
		if (mr) {
			log("[!] selinux_hide disabled ok, but removing %s failed: "
			    "%d (it may come back after reboot)\n",
			    KP_SELINUX_HIDE_FILE, mr);
			return 0;
		}
	}
	log("[+] selinux_hide %s ok\n", enable ? "enabled" : "disabled");
	return 0;
}
