The [production](https://github.com/uebelack/node-app-attest/blob/7f20c1cf577d0ffaff4ec71406e99c902f94f2bf/test/fixtures/attestation-production.json)
and [development](https://github.com/uebelack/node-app-attest/blob/7f20c1cf577d0ffaff4ec71406e99c902f94f2bf/test/fixtures/attestation-development.json)
attestations are public interoperability examples from node-app-attest. Its MIT
license is included in `node-app-attest-LICENSE`. Both certificates and receipts
are historical. Positive enrollment tests set the clock in an isolated Workerd
test instance to the original issuance window. The deployed Worker always uses
server time.

`apple-assertion.json` contains the [passing assertion, key and payload from the
same version](https://github.com/uebelack/node-app-attest/blob/7f20c1cf577d0ffaff4ec71406e99c902f94f2bf/test/verifyAssertion.test.js#L4-L25).
It tests Apple's 37-byte assertion layout independently of this Worker's
challenge protocol. The Worker tests sign fresh challenges with the same flags.
