True Proxy 0.12.16

- Hardened process attribution and UDP tracking: ignored non-live `TIME_WAIT` TCP rows, prioritized exact-IP UDP owners, added dual-stack `[::]:port` UDP attribution and close invalidation, and replaced global UDP epoch resets with age-based cache pruning.
- Fixed TCP listener resilience and proxy startup resolution: transient `accept()` and packet reinjection errors no longer terminate routing, dual-stack/`localhost` proxy hostnames resolve to a reachable IP family, UDP invalidation no longer drops TCP NAT entries, link-local IPv6 `scope_id` is stripped, and DNS/LAN/Direct fragmented UDP datagrams pass without dropping fragment 1.
- Fixed SOCKS5 `ATYP = 3` handling (no local DNS lookup on `CONNECT` `BND.ADDR`, IP-family matching on `UDP ASSOCIATE`) and gave each GeoIP provider an independent timeout so `ipwho.is` fallback is not starved.
- Hardened the self-updater and Windows platform layer: restricted DLL search order to System32, protected elevated update staging directories with an admin-only DACL, locked `updater.exe` across verification and launch, fixed rollback races and `--update-health` exit behavior, fixed empty/corrupt DPAPI password handling, and validated parent creation time on elevation.
- Fixed X-Ray shutdown and import edge cases: `xray.exe` now stops cleanly on exit and auto-update restart, damaged module installations stay visible and reinstallable, VLESS parser handles empty default query params, percent-encoded fragments, and long hostnames.
- Fixed UI issues in Process Picker (stale selections and pathless checkbox trap), Connections (`Other processes` expansion and byte totals), Dashboard error status indicator, fallback menu alignment, proxy status cache preservation on rename, and update busy state.

Windows x64. WinDivert is bundled in the executable. The interception backend is experimental.

[![Made with Slint](https://raw.githubusercontent.com/duoxik/true-proxy/v0.12.16/docs/branding/slint-badge.png)](https://slint.dev)
