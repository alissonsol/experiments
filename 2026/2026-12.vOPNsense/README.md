# vOPNsense

Source-code skeleton for the dedicated Ubuntu 26.04 / KVM / OPNsense network appliance defined in [vOPNsense.spec.md](docs/vOPNsense.spec.md) (Draft 5, Q01–Q89 and A01). **Repository scaffold only — not an implemented, deployed or qualified network appliance.**

## Specification and design

- [Normative software requirements specification](docs/vOPNsense.spec.md) — copied byte-for-byte from Draft 5; SHA-256 recorded in `docs/vOPNsense.spec.sha256`.
- [Source-tree design](docs/source-tree.md) — logical Rust service and UI boundaries, proposed products and trust model.
- [Script inventory](docs/script-inventory.md) — reserved entry points, including PowerShell CA enrollment.
- [Qualification index](docs/qualification.md) — FG-01–08, AT-01–39, performance and soak remain unexecuted.

## Repository structure

```text
vOPNsense/
├── MODULE.bazel, BUILD.bazel, .bazelrc
├── build.sh, run.sh
├── bazel/       # toolchains, dependencies and reusable rules
├── shared/      # domain, contracts, storage
├── services/    # controller, privileged, host, VM, OPNsense, network,
│                # recovery, filtering, proxy, malware, cache, CA, telemetry, maintenance
├── ui/          # shared presentation contracts, native and browser clients
├── scripts/     # bootstrap, host, ops, client, dev, qualification
├── packaging/   # reserved service, authorization, guest and client assets
├── tests/       # integration, acceptance, feasibility, performance, soak, fixtures
└── docs/        # specification, source-tree design, scripts, qualification
```

Every component has a responsibility README, and Rust-owned components have minimal source placeholders. Logical service folders do not imply one daemon per folder. The actual Rust rules/toolchains, GUI framework, IPC, storage and component integration choices remain for detailed design and feasibility coding. No dependency versions are guessed or locked in this scaffold.

## Check the skeleton (no root required)

```bash
./scripts/dev/check-tree.sh
# Optional: requires Bazel or Bazelisk already installed.
./build.sh --skeleton
```

The Bazel module is deliberately dependency-free and exposes the structural `//:skeleton` filegroup. It does **not** compile Rust or build a working appliance. The ordinary `./build.sh`, `./run.sh`, deployment/qualification wrappers, and client CA script fail explicitly until implemented. No script in this skeleton installs software, starts a service or VM, changes network settings, or changes certificate trust. The structural check does not satisfy any mandatory appliance acceptance test.

## Initial GitHub check-in

Extract the archive into a parent directory such as `~/git` (it contains the `vOPNsense/` directory). From that directory:

```bash
cd ~/git/vOPNsense
./scripts/dev/check-tree.sh
git init -b main
git add .
git status --short
git commit -m "Initial vOPNsense source skeleton and Draft 5 specification"
```

To push to your own new empty GitHub repository, configure its actual remote URL and push `main`. No remote, existing Git history, private data, credentials, or license grant is included; choose the repository visibility and license before publication. If an existing repository is intended, review and merge the extracted files rather than reinitializing or overwriting its history.

The operator-selected runtime data root must be outside the repository. Project-local `.data/` is ignored and reserved for optional bootstrap metadata. Do not commit runtime images, CA private keys, real telemetry or credentials. The specification governs all implementation and qualification work.
