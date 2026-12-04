#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <susfs_defs.h>
#include <susfs_cmds.h>
#include <susfs_utils.h>
#include <kpm_call.h>
#include "selinux_hide.h"

/* KernelPatch only snapshots the clean sepolicy if this file exists at the
 * post-fs-data "before" event (kernel/patch/common/selinux_hide.c).  Keeping it
 * in sync with the requested state makes the toggle survive reboots. */
#define KP_SELINUX_HIDE_FILE "/data/adb/ap/selinux_hide"

static int set_boot_marker(int enable) {
	if (!enable) {
		if (unlink(KP_SELINUX_HIDE_FILE) && errno != ENOENT)
			return -errno;
		return 0;
	}
	mkdir("/data/adb/ap", 0755);
	int fd = open(KP_SELINUX_HIDE_FILE, O_WRONLY | O_CREAT, 0600);
	if (fd < 0)
		return -errno;
	close(fd);
	return 0;
}

void selinux_hide_print_help(void){
	log("    selinux_hide <status|1|0>\n");
	log("      |--> Bridge to KernelPatch's built-in SELinux hiding feature\n");
	log("      |--> status: print whether it is currently running (1/0)\n");
	log("      |--> 1/0: enable or disable it at runtime\n");
	log("      * Important Notes *\n");
	log("      - KernelPatch takes the clean-policy snapshot at post-fs-data; if\n");
	log("        /data/adb/ap/selinux_hide did not exist at boot, enabling creates\n");
	log("        it and asks for a reboot.\n");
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
		/* No clean-policy snapshot this boot.  Persist the request so the
		 * next boot takes one; the runtime state stays off for now. */
		int mr = set_boot_marker(1);
		if (mr) {
			log("[-] KernelPatch has no clean-policy snapshot and "
			    "creating %s failed: %d\n",
			    KP_SELINUX_HIDE_FILE, mr);
			return mr;
		}
		log("[!] KernelPatch has no clean-policy snapshot; created %s.\n"
		    "[!] Reboot to activate selinux_hide (the snapshot is taken "
		    "at post-fs-data).\n", KP_SELINUX_HIDE_FILE);
		return 0;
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

	/* Runtime toggle worked: keep the boot marker in sync so the choice
	 * survives a reboot. */
	{
		int mr = set_boot_marker(enable);
		if (mr) {
			log("[!] selinux_hide %s ok, but updating %s failed: %d "
			    "(will not survive reboot)\n",
			    enable ? "enabled" : "disabled",
			    KP_SELINUX_HIDE_FILE, mr);
			return 0;
		}
		log("[+] selinux_hide %s ok\n", enable ? "enabled" : "disabled");
	}
	return 0;
}
