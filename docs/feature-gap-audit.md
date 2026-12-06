# BE6500 panel — feature gap audit

Audit scope: the repository's current `main` branch, checked statically in the frontend and `backend/api.sh`. This is a source-code audit, not a live test on a Xiaomi BE6500/BE6500Pro. Availability and exact UCI behavior must be confirmed against the router's installed Xiaomi/OpenWrt firmware before enabling write operations.

## Implemented in this change branch

- Runtime language selector for Simplified Chinese, English and Polish.
- DMZ host management through a dedicated `firewall.be6500_dmz` UCI redirect section.
- DMZ target validation: IPv4 syntax, LAN subnet membership, usable host address, and protection against overwriting a different firewall section.
- Firewall configuration commit guard and asynchronous firewall reload.
- Installer and release build now include `frontend/i18n.js`; asset version hash includes the new file.

## Gaps confirmed in the original code

| Area | Original state | Recommended next step |
|---|---|---|
| Port forwarding | `firewall_get` only reads existing DNAT rules; no add/edit/delete UI or API | Add full CRUD with strict UCI validation, backup/rollback and rule ownership checks |
| UPnP / NAT-PMP | No miniupnpd/UPnP management flow found | Detect package/service first; expose enable/disable and active mapping list only when installed |
| DHCP reservations | DHCP leases are read for device inventory; no static lease CRUD found | Add reservation management with MAC/IP conflict checks |
| DNS management | dnsmasq is used by existing features, but no complete LAN DNS settings editor found | Add upstream DNS, local host overrides, conditional forwarding and optional DoH/DoT only if the firmware supports them |
| Wi-Fi configuration | Wi-Fi status is read-only; comments explicitly state Xiaomi's private daemon owns configuration | Investigate supported Xiaomi APIs/uci schema before offering changes |
| Wi-Fi 7 / MLO | No MLO, 802.11be or BSS-color management found | Read radio capabilities and driver/daemon support; never display controls unsupported by the device |
| Guest / IoT Wi-Fi | No guest SSID or isolated IoT network management found | Add isolated networks only after verifying VLAN, firewall and Xiaomi Wi-Fi daemon support |
| Mesh | No mesh-node inventory or topology management found | Detect mesh services and expose node/link diagnostics if the firmware provides them |
| QoS / SQM | No complete QoS/SQM management flow found | Check installed qdisc/kernel modules and WAN topology before implementing |
| Parental controls | No parental-control schedules or per-device policy management found | Add schedules, categories and per-device controls as a separate feature |
| IPv6 firewall | IPv6 status is read-only; no complete IPv6 firewall policy editor found | Add safe IPv6 rule visibility and CRUD with equivalent IPv4 safeguards |
| Backup / restore | A configuration backup download exists; no complete restore workflow was found in the audited UI | Add validated restore, pre-restore snapshot, checksum and rollback/recovery path |

## Safety and compatibility requirements

1. DMZ is a high-risk feature: use a reserved LAN address, explain that all otherwise-unmatched inbound traffic is exposed, and recommend single-port forwarding instead.
2. Do not assume the BE6500 and BE6500Pro expose identical radios, firmware APIs, UCI sections or kernel modules.
3. Before adding write controls, detect the relevant package/service/configuration and return an explicit unsupported state rather than a fake success.
4. Any UCI write should use the existing snapshot/commit/rollback helpers, validate the post-commit state, and reload only the affected service.
5. Test on a spare router or with serial/SSH recovery available. Static checks do not replace testing against the target firmware.
6. The DMZ redirect deliberately omits `src_dport` and `dest_port`, matching OpenWrt's documented all-port DNAT behavior: [OpenWrt firewall configuration](https://openwrt.org/docs/guide-user/firewall/firewall_configuration#destination_nat).

## Known limitation of the first i18n pass

Chinese remains the source language. The runtime layer currently contains 487 English and 487 Polish phrase entries and translates navigation, login, system and network terms plus user-facing strings across core modules, including ShellCrash, Xiaomi Hub, WireGuard and DMZ. Any phrase without a dictionary entry remains Chinese; translation coverage still needs a full visual review. A complete translation requires extracting and reviewing all user-facing strings from the large module templates and moving them to maintained locale catalogs.
