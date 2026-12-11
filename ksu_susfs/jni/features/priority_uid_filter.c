#include <unistd.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <susfs_defs.h>
#include <susfs_cmds.h>
#include <susfs_utils.h>
#include <kpm_call.h>
#include "priority_uid_filter.h"

void priority_uid_filter_print_help(void){
	log("    set_priority_uid_filter <app_package_names_separated_by_comma>\n");
	log("      |--> The uids of the added apps will be invisible for the apps that are abusing the getpriority/setpriority syscall,\n");
	log("      * Important Notes *\n");
	log("      - Package names are resolved from /data/system/packages.list by this tool\n");
	log("      - Only effective for processes with uid >= 10000\n");
	log("\n");
}

static void print_help(void){
	print_help_banner();
	priority_uid_filter_print_help();
}

int set_priority_uid_filter(int argc, char *argv[]) {
	char uids[2048];
	int rc;

	if (argc != 3) {
		print_help();
		return -EINVAL;
	}

	if (*argv[2] == '\0') {
		log("[-] argv[2] is empty\n");
		return -EINVAL;
	}

	rc = resolve_app_uids_csv(argv[2], uids, sizeof(uids));
	if (rc) {
		log("[-] failed to resolve app uids from /data/system/packages.list (%d)\n", rc);
		return rc;
	}
	if (!uids[0]) {
		log("[!] none of the listed packages resolved to an app uid; the "
		    "filter list is empty\n");
	}

	/* Field 1 is the resolved uid CSV for the KPM protocol; field 2 is the
	 * original package-name list, which the standalone kernel patch parses
	 * and resolves itself (its parser rejects bare uids). */
	rc = kpm_send(CMD_SUSFS_SET_PRIORITY_UID_FILTER, "%s|%s", uids, argv[2]);
	if (rc == -ENOSYS) {
		log("[-] CMD: '0x%x', KPM susfs_kpm not loaded\n", CMD_SUSFS_SET_PRIORITY_UID_FILTER);
	}
	return rc;
}
