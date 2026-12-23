# End-to-end proof

`bash e2e/run.sh` runs the whole hosted pipeline against a deliberately
vulnerable API and proves the result:

- `vulnapp/` is a tiny API with a cross-tenant invoice leak (BOLA): any valid
  token can read any invoice, ignoring tenant.
- The script signs up, adds the API as a target, proves ownership via
  `/.well-known/trustproof-verify.txt`, and runs a server-side scan.
- TrustProof reports the leak as critical and writes `reproduce.sh`. The script
  then runs that proof of concept, which re-exploits the flaw and exits 1.

This is a self-test against invented data on localhost. Only test systems you
own or have written permission to test.
