# bazel

Bazel build support. Root `MODULE.bazel` declares a dependency-free structural module. Each package exports a structural filegroup; `//:skeleton` is the aggregate. A successful structural build does not compile the appliance or satisfy DEV-005.

**Status:** Reserved source boundary; no operational implementation or qualification. See [`vOPNsense.spec.md`](../docs/vOPNsense.spec.md) and `docs/source-tree.md` for the normative requirements and design boundaries.
