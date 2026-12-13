# services/privileged

Narrow privileged operation boundary for approved Ubuntu, KVM and network mutations. Authenticate and authorize each request; do not accept arbitrary shell commands from a GUI. Exact IPC, process supervision and elevation mechanism deferred.

**Requirements:** APP-002–004, PRE, VM, NET, FAIL, UPD.

**Status:** Reserved source boundary; no operational implementation or qualification. See [`vOPNsense.spec.md`](../../docs/vOPNsense.spec.md) and `docs/source-tree.md` for the normative requirements and design boundaries.
