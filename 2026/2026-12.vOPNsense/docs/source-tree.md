# vOPNsense — source-tree design

**Status:** proposed source organization, not an approved implementation architecture or proof of feasibility. The normative requirements are in `vOPNsense.spec.md` (Draft 5). If these notes conflict with the specification, the specification prevails.

## Responsibilities and dependency boundaries

The `services/` packages are logical Rust responsibility boundaries, **not** a commitment to a separate process per package. The planned long-running controller owns desired/applied state, lifecycle, authorized requests and health. The privileged boundary owns only necessary elevated operations. A specific IPC protocol, service framework, guest API, database, async runtime, GUI toolkit, and network forwarding implementation remain to be selected in detailed design and qualified against the specification.

- `shared/domain`, `shared/contracts`, `shared/storage`: common models, authenticated administration interfaces, persistence abstractions. Avoid coupling shared types to GUI toolkits or a particular guest adapter.
- `services/controller`: orchestration of host, virtualization, guest, network, security, proxy/cache and maintenance capabilities. Both UIs observe and administer the same controller.
- `services/privileged`: authorized host mutations; never expose an arbitrary shell execution API. Treat UI, browser, client input, and guest responses as untrusted at the privilege boundary.
- `services/host`, `virtualization`, `opnsense`: host inventory and approved changes, managed VM lifecycle, guest image/provisioning/plugin adaptation. OPNsense is normally responsible for router/data-plane behavior.
- `services/network`, `recovery`: routed topology, firewall/segmentation, transaction and failure semantics. Fail-open is explicit and validated, not a transparent bridge or automatic bypass on denial.
- `services/filtering`, `proxy`, `malware`, `cache`, `certificates`: policy and component integration. Client trust and authorization are distinct. Maintain actual plaintext coverage, quarantine and verified cache inventory; do not assume stock plugins meet the spec.
- `services/telemetry`, `maintenance`: event truth, protected persistence, backups, updates, and compatibility evidence.
- `ui/shared`, `ui/native`, `ui/web`: equivalent administrative functionality with four tabs in the specified order. UI closure must not change appliance lifecycle. The UI is not an independent controller or privileged execution surface.
- `scripts/`: thin launch, bootstrap, administrative and qualification wrappers; the PowerShell trust utility is the required client-side exception. Avoid duplicating core Rust policy logic in shell.
- `packaging/`: reviewed future install/service/authorization/guest/client bundle assets. No active units, credentials, private keys or operational configurations in Git.
- `bazel/`: shared build definitions, toolchain and dependency policies. Root `MODULE.bazel` and `BUILD.bazel` are the workspace entry points; all current package targets are structural filegroups.
- `tests/`: shared fixtures and separate integration, acceptance, feasibility, performance and soak suites. The actual appliance and physical test peers are necessary for release qualification.

## Intended build products (reserved, not defined targets)

| Logical product | Source location | Purpose |
|---|---|---|
| `vopnsensed` | `services/controller/` | Single appliance controller |
| `vopnsense-privileged` | `services/privileged/` | Least-privilege host operation boundary |
| `vopnsense-native` | `ui/native/` | Native desktop client |
| Local browser UI assets | `ui/web/` | Browser client; local-only administration |
| `Install-vOPNsenseCA.ps1` | `scripts/client/` | Client public CA trust lifecycle |

These names and process boundaries are proposed for organization; no implementation of them has been built. Actual product targets and version locks are deferred. The only Bazel target offered now is `//:skeleton` (and package-local structural filegroups).

## Trust and runtime ownership

The source tree is not the runtime data root. At initial configuration, the operator selects an absolute persistent runtime directory independent of the repository (DAT-001). `.data/` may later contain bootstrap information and is ignored; never silently write runtime data to the project or OS disk. Runtime images are stored in `<runtime-root>/images/`; actual guest storage, cache, telemetry, backups, certificate identity and protected secrets must obey the specification. Do not check in runtime configs, private keys, client traffic, guest disk images or evidence containing secrets. Public CA bundles are generated per appliance only after authorized provisioning; none is supplied here.

Normal routed and authorized inspected traffic is controlled by OPNsense and the selected supported plugins. The controller/GUI should not be inserted into the packet path merely to present telemetry. Any design needed for post-decryption Suricata, streamed AV/quarantine, fallback routing or residency proof must be justified by feasibility evidence. Preserve all mandatory requirements, or obtain an approved amendment.
