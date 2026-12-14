# Soak

Requirements: REL-001–REL-003 (spec section 20). AT-33 runs this soak.

`mix.toml` defines the 24-hour controlled mixed-traffic schedule (schema `vop-qual/soak-mix/v1`, design 24.2):

- per-service loads: routed bulk, enrolled HTTPS through inspection and cache, direct-routed
  clients, malware fixtures, and DNS/DHCP churn;
- the IDS→IPS mode change at hour 12;
- an evidence checkpoint;
- periodic GUI-equivalent API reads;
- resource sampling every 10 s.

`vop-qual soak` (or `vop-qual acceptance --test AT-33`) reads the mix through `tools.soak_mix` in
the environment file. Every `action` named in the mix must be declared there as a `soak.*` lab
action. If one is missing, AT-33 is `Blocked`.

The soak passes only if all of the following hold:

- every load and event action exits 0;
- no sample shows a non-operational state, an unreachable controller or an active critical alarm,
  except inside an event's declared grace window;
- the final state is operational.

The samples go to `<run>/AT-33/logs/soak-samples.jsonl`.

The soak has not been run; nothing is qualified.
