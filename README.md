# cf_tlsa_publish

This is a small program to facilitate publishing TLSA records to Cloudflare.
Dependencies are kept to a minimum. This is currently in use as part of a NixOS
configuration that utilizes the `security.acme` module to manage certificates
and publish TLSA records for the `current + next` private keys.
