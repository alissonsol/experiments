<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 421d1b13-fb18-47ac-b728-bdae2abc0d49 -->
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

- every load action runs until the window ends (exiting more than 60 s early means its traffic
  type was not exercised throughout, REL-001) and every load and event action exits 0;
- nothing unexplained is observed. Every 10 s the harness reads `GET /state` and the history of the
  window: `GET /events` after the cursor taken at the start (state, alarm and operation kinds),
  `GET /alarms` including cleared alarms, and `GET /failure/events`; `GET /operations` is read
  at the end. A non-operational state, a critical alarm raised in the window, a failure-policy
  activation or a failed operation fails the soak, even when recovery succeeded before the next
  sample (REL-002);
- an event excuses only what it declares (`expected_states`, `expected_alarm_codes`,
  `expected_failed_operations`) during its grace window. An unreachable controller or history
  endpoint, any termination or restart evidence (alarm codes containing `restart`, `crash`,
  `relapse`, `terminat`, `exited`, `killed`, `oom`, `watchdog` or `unexpected`) and the `error`
  state are never excused;
- the final state is operational.

The samples, including the raw history responses that produced findings, go to
`<run>/AT-33/logs/soak-samples.jsonl`. The step's `raw` holds the start and end of every action
and the final `/alarms`, `/failure/events` and `/operations` responses.

The soak has not been run; nothing is qualified.
