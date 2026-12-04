#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "susfs_defs.h"
#include "susfs_utils.h"

int isNumeric(char* str) {
        // Check if the string is empty
        if (str[0] == '\0') {
                return 0;
        }

        // Check each character in the string
        for (int i = 0; str[i] != '\0'; i++) {
                // If any character is not a digit, return false
                if (!isdigit(str[i])) {
                        return 0;
                }
        }

        // All characters are digits, return true
        return 1;
}

int get_file_stat(char *pathname, struct stat* sb) {
        if (stat(pathname, sb) != 0) {
                return errno;
        }
        return 0;
}

void print_help_banner(void){
	log("usage: %s <CMD> [CMD options]\n", TAG);
	log("  <CMD>:\n");
}

/* Trim leading/trailing spaces and tabs in place. */
static char *trim(char *s) {
	while (*s == ' ' || *s == '\t') s++;
	char *e = s + strlen(s);
	while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
	*e = '\0';
	return s;
}

int resolve_app_uids_csv(const char *app_csv, char *out, size_t outlen) {
	enum { MAX_APPS = 128 };
	char *apps[MAX_APPS];
	int napps = 0, i;
	char *list;
	char *tok, *save = NULL;
	FILE *fp;
	char line[512];
	int matched[MAX_APPS] = {0};
	size_t used = 0;

	if (!app_csv || !out || outlen == 0) return -EINVAL;
	out[0] = '\0';

	list = strdup(app_csv);
	if (!list) return -ENOMEM;

	for (tok = strtok_r(list, ",", &save); tok && napps < MAX_APPS;
	     tok = strtok_r(NULL, ",", &save)) {
		tok = trim(tok);
		if (*tok) apps[napps++] = tok;
	}
	if (!napps) {
		free(list);
		return -EINVAL;
	}

	fp = fopen("/data/system/packages.list", "r");
	if (!fp) {
		int e = errno;
		free(list);
		return e ? -e : -ENOENT;
	}

	/* packages.list format: "<package> <uid> <gid> ..." */
	while (fgets(line, sizeof(line), fp)) {
		char *pkg = line;
		char *sep = strpbrk(pkg, " \t");
		char *uid_str, *end;
		unsigned long uid;

		if (!sep) continue;
		*sep = '\0';
		uid_str = sep + 1;
		while (*uid_str == ' ' || *uid_str == '\t') uid_str++;
		end = uid_str;
		while (*end && *end != ' ' && *end != '\t' &&
		       *end != '\r' && *end != '\n') end++;
		*end = '\0';
		if (!*uid_str || !isNumeric(uid_str)) continue;

		uid = strtoul(uid_str, NULL, 10) % 100000;
		if (uid < 10000 || uid > 19999) continue;

		for (i = 0; i < napps; i++) {
			int n;
			if (matched[i] || strcmp(pkg, apps[i]) != 0) continue;
			matched[i] = 1;
			n = snprintf(out + used, outlen - used,
			             used ? ",%lu" : "%lu", uid);
			if (n < 0 || (size_t)n >= outlen - used) {
				fclose(fp);
				free(list);
				return -ENAMETOOLONG;
			}
			used += (size_t)n;
			break;
		}
	}

	fclose(fp);
	free(list);
	return 0;
}
