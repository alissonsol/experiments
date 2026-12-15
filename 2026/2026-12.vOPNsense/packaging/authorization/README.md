<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4203a833-39dc-4bac-b344-837acacd0234 -->
# authorization

polkit policy of the vOPNsense installer (design 4.3, APP-002). No
passwordless elevation is ever shipped.

| File | Installed as |
|---|---|
| `com.vopnsense.install.policy` | `/usr/share/polkit-1/actions/com.vopnsense.install.policy`: action `com.vopnsense.install`, `auth_admin` for any, inactive and active sessions; `org.freedesktop.policykit.exec.path` is `/opt/vopnsense/current/libexec/vopnsense-install` |
| `00-vopnsense.rules` | `/etc/polkit-1/rules.d/00-vopnsense.rules`: returns `AUTH_ADMIN` for the action, overriding rules in files that sort after it |

The first install runs the build's installer, whose path no installed action
names, so polkit applies `org.freedesktop.policykit.exec` (`auth_admin` on
Ubuntu). Later installs and removals run the installed copy and are governed
by `com.vopnsense.install`. Details: [`../README.md`](../README.md#authorization-app-002).
