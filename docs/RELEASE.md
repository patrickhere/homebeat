# releasing homebeat

the pipeline: ci builds, patrick signs, agents verify. the private signing
key never enters the repo or ci.

## once: the keypair

    cargo run -p homebeat-release -- keygen --out homebeat-release.key

prints the public key hex. the public key lives in
`.github/workflows/release.yml` (`HOMEBEAT_UPDATE_PUBKEY`) and is baked into
every release build. the private key file (0600) stays wherever it was made;
losing it means every installed agent must be manually updated once, so keep
it somewhere real (password manager, encrypted drive).

## each release

1. tag: `git tag v0.2.0 && git push origin v0.2.0`
2. ci builds all 4 targets and opens a **draft** release with the binaries
3. locally, sign the manifest over the artifacts:

       gh release download v0.2.0 --pattern 'homebeat-*' --dir release
       cargo run -p homebeat-release -- sign 0.2.0 release --key homebeat-release.key

4. attach and publish:

       gh release upload v0.2.0 release/manifest.json
       gh release edit v0.2.0 --draft=false

agents on 0.1.x pick it up within a day (the daemon checks the manifest
daily) or immediately with `homebeat update`.

## what the manifest is

`manifest.json` carries the version, each artifact's url and sha256, and an
ed25519 signature over all of it. the signature is the gate: a tampered
manifest, a wrong key, or a hash mismatch all refuse, and the agent says so
instead of acting. the manifest is public - hosting a mirror of releases is
fine, nothing is secret except the private key.
