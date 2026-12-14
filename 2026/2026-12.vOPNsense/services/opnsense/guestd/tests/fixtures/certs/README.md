# Test-only mTLS material

Throw-away ECDSA P-256 certificates for the `vop-guestd` mTLS tests
(`tests/server_mtls.rs`). They protect nothing: the CA keys were deleted
after issuance, and the leaf keys exist only for these tests.

* `ca.pem` — test mgmt CA; `server.pem`/`server.key` (SAN 127.0.0.1,
  serverAuth) and `client.pem`/`client.key` (clientAuth) chain to it.
* `rogue-ca.pem`, `rogue-client.pem`/`rogue-client.key` — an unrelated CA
  and client, which the server must reject.
