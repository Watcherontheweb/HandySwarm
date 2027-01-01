/* Redirect writes under the owner's Hermes installs folder to a private copy.
   Loaded with LD_PRELOAD for an unsandboxed Hermes so lease files stay in the
   agent's own profile. Read-only opens of the owner's store still work if the
   private copy does not have the file yet; writes always go to the copy. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>

static int writing(int flags);
static const char *from_prefix;
static const char *to_prefix;
static size_t from_len;

static void load_prefixes(void) {
	if (from_prefix) return;
	from_prefix = getenv("HANDYSWARM_HERMES_FROM");
	to_prefix = getenv("HANDYSWARM_HERMES_TO");
	if (!from_prefix || !to_prefix || from_prefix[0] != '/' || to_prefix[0] != '/') {
		from_prefix = "";
		to_prefix = "";
	}
	from_len = strlen(from_prefix);
}

static int under_from(const char *path) {
	load_prefixes();
	if (from_len == 0 || !path) return 0;
	if (strncmp(path, from_prefix, from_len) != 0) return 0;
	return path[from_len] == '\0' || path[from_len] == '/';
}

static const char *rewrite(const char *path, char *buf, size_t n) {
	if (!under_from(path)) return path;
	snprintf(buf, n, "%s%s", to_prefix, path + from_len);
	return buf;
}

static void ensure_parent(const char *path) {
	char tmp[4096];
	size_t len = strlen(path);
	if (len == 0 || len >= sizeof(tmp)) return;
	memcpy(tmp, path, len + 1);
	for (size_t i = 1; i < len; i++) {
		if (tmp[i] == '/') {
			tmp[i] = '\0';
			mkdir(tmp, 0700);
			tmp[i] = '/';
		}
	}
}

int open(const char *path, int flags, ...) {
	static int (*real_open)(const char *, int, ...);
	if (!real_open) real_open = dlsym(RTLD_NEXT, "open");
	mode_t mode = 0;
	if (flags & O_CREAT) {
		va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
	}
	char buf[4096];
	const char *p = rewrite(path, buf, sizeof(buf));
	if (p != path && (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))) ensure_parent(p);
	int rc = (flags & O_CREAT) ? real_open(p, flags, mode) : real_open(p, flags);
	if (rc < 0 && p != path && !writing(flags)) rc = real_open(path, flags);
	return rc;
}

int open64(const char *path, int flags, ...) {
	static int (*real_open64)(const char *, int, ...);
	if (!real_open64) real_open64 = dlsym(RTLD_NEXT, "open64");
	mode_t mode = 0;
	if (flags & O_CREAT) {
		va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
	}
	char buf[4096];
	const char *p = rewrite(path, buf, sizeof(buf));
	if (p != path && (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))) ensure_parent(p);
	int rc = (flags & O_CREAT) ? real_open64(p, flags, mode) : real_open64(p, flags);
	if (rc < 0 && p != path && !writing(flags)) rc = real_open64(path, flags);
	return rc;
}

int openat(int dirfd, const char *path, int flags, ...) {
	static int (*real_openat)(int, const char *, int, ...);
	if (!real_openat) real_openat = dlsym(RTLD_NEXT, "openat");
	mode_t mode = 0;
	if (flags & O_CREAT) {
		va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
	}
	char buf[4096];
	const char *p = path;
	if (path && path[0] == '/') p = rewrite(path, buf, sizeof(buf));
	if (p != path && (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))) ensure_parent(p);
	int rc = (flags & O_CREAT) ? real_openat(dirfd, p, flags, mode) : real_openat(dirfd, p, flags);
	if (rc < 0 && p != path && !writing(flags)) rc = real_openat(dirfd, path, flags);
	return rc;
}

int mkdir(const char *path, mode_t mode) {
	static int (*real_mkdir)(const char *, mode_t);
	if (!real_mkdir) real_mkdir = dlsym(RTLD_NEXT, "mkdir");
	char buf[4096];
	const char *p = rewrite(path, buf, sizeof(buf));
	if (p != path) ensure_parent(p);
	return real_mkdir(p, mode);
}

int unlink(const char *path) {
	static int (*real_unlink)(const char *);
	if (!real_unlink) real_unlink = dlsym(RTLD_NEXT, "unlink");
	char buf[4096];
	return real_unlink(rewrite(path, buf, sizeof(buf)));
}

int rename(const char *oldp, const char *newp) {
	static int (*real_rename)(const char *, const char *);
	if (!real_rename) real_rename = dlsym(RTLD_NEXT, "rename");
	char a[4096], b[4096];
	const char *n = rewrite(newp, b, sizeof(b));
	if (n != newp) ensure_parent(n);
	return real_rename(rewrite(oldp, a, sizeof(a)), n);
}


/* Read-only opens fall back to the owner's store when the private copy does
   not have that file yet, so prepared dependencies stay readable. */
static int writing(int flags) {
	return flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND);
}

int stat(const char *path, struct stat *st) {
	static int (*real_stat)(const char *, struct stat *);
	if (!real_stat) real_stat = dlsym(RTLD_NEXT, "stat");
	char buf[4096];
	const char *p = rewrite(path, buf, sizeof(buf));
	int rc = real_stat(p, st);
	if (rc != 0 && p != path) rc = real_stat(path, st);
	return rc;
}

int lstat(const char *path, struct stat *st) {
	static int (*real_lstat)(const char *, struct stat *);
	if (!real_lstat) real_lstat = dlsym(RTLD_NEXT, "lstat");
	char buf[4096];
	const char *p = rewrite(path, buf, sizeof(buf));
	int rc = real_lstat(p, st);
	if (rc != 0 && p != path) rc = real_lstat(path, st);
	return rc;
}

int access(const char *path, int mode) {
	static int (*real_access)(const char *, int);
	if (!real_access) real_access = dlsym(RTLD_NEXT, "access");
	char buf[4096];
	const char *p = rewrite(path, buf, sizeof(buf));
	int rc = real_access(p, mode);
	if (rc != 0 && p != path && !(mode & W_OK)) rc = real_access(path, mode);
	return rc;
}
