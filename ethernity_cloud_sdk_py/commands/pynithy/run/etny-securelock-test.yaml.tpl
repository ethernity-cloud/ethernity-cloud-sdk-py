name: __ENCLAVE_NAME__
version: "0.3"
__PREDECESSOR__

security:
  attestation:
    tolerate: [hyperthreading, outdated-tcb, software-hardening-needed]
    # Substituted per network by publish.py: mainnet lists the advisories it
    # accepts, a testnet takes the wildcard ["*"] so an operator's platform is
    # not refused for a TCB level that has no bearing on a test network.
    ignore_advisories: __IGNORE_ADVISORIES__

services:
   - name: application
     image_name: application_image
     mrenclaves: [ "__MRENCLAVE__" ]
     command: /usr/local/bin/python /etny-securelock/securelock.py
     pwd: /
     environment:
        # SCONE enclaves start with no HOME; several libs (and the Python
        # runtime) call os.path.expanduser('~') at import/startup and abort
        # with "$HOME is not defined", which kills the enclave before it can
        # emit its public key. Provide a writable HOME so startup succeeds.
        HOME: /tmp
        # A CAS-provisioned enclave takes its environment from this session,
        # not from the image's ENV; publish.py fills in the ESR registry address.
        __ESR_ENVIRONMENT__

images:
   - name: application_image
     injection_files:
       - path: /app/__ENCLAVE_NAME__/ca.pem
         content: $$SCONE::CA_CERT:crt$$
       - path: /app/__ENCLAVE_NAME__/cert.pem
         content: $$SCONE::SERVER_CERT:crt$$
       - path: /private/__ENCLAVE_NAME__/key.pem
         content: $$SCONE::SERVER_CERT:privatekey$$
       # The securelock's suite-2 seed, the secret SUITE2_KEY, as 64
       # lower-case hex digits (spec secret-kinds.json injection), which
       # securelock.py reads as its MLKEM1024-P384 decapsulation key.
       - path: /private/__ENCLAVE_NAME__/SUITE2_KEY
         content: $$SCONE::SUITE2_KEY$$

secrets:
   - name: CA_KEY
     kind: private-key
     key_type: P-384
     migrate: true
   - name: CA_CERT
     kind: x509-ca
     private_key: CA_KEY
     valid_for: 3560d
   - name: SERVER_KEY
     kind: private-key
     key_type: P-384
     migrate: false
   - name: SERVER_CERT
     issuer: CA_CERT
     kind: x509
     endpoint: server
     private_key: SERVER_KEY
   - name: SUITE2_KEY
     kind: hybrid-kem-seed
     key_type: MLKEM1024-P384
