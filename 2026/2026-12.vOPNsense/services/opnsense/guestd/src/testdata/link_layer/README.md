# Link-layer classification fixtures (OPNsense 26.7)

Captured on the isolated investigation VM of 2026-12-15 (OPNsense 26.7,
FreeBSD 15.1-RELEASE-p1, vOPNsense initial firewall document), no secrets:

- `rules.debug-26.7`: `/tmp/rules.debug` written by `configctl filter reload`
  (`set hostid` replaced).
- `rules.merged-26.7`: `insert_hooks` of it; `pfctl -nf` accepted it and
  `pfctl -f` loaded it (hooks at the positions the tests assert).
- `policy.json` / `vop_ether.conf`: a policy for one enrolled MAC on the test
  device `epair0a` (a vnet jail client) and its anchor file, loaded with
  `pfctl -a vop_ether -f`.
- `pfctl-*.txt`: `pfctl -a vop_ether -s ether|rules`, `pfctl -s ether` and the
  head of `pfctl -s rules` with the anchor and the hooks loaded.
