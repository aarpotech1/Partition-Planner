#ifndef PARTMGR_APPS_H
#define PARTMGR_APPS_H

/*
 * Guided interactive application uninstaller across dpkg/rpm, snap, flatpak,
 * pip user packages, and /usr/local or /opt directory entries. Never removes
 * anything without an explicit per-application confirmation.
 * Returns 0 when nothing failed.
 */
int run_app_uninstall(void);

#endif
