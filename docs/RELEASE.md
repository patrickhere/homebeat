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
3. locally, check the key matches the one baked into the builds (the
   `HOMEBEAT_UPDATE_PUBKEY` in release.yml), then sign the manifest over
   the artifacts:

       cargo run -p homebeat-release -- pubkey --key homebeat-release.key
       gh release download v0.2.0 --pattern 'homebeat-*' --dir release
       cargo run -p homebeat-release -- sign 0.2.0 release --key homebeat-release.key

4. attach and publish:

       gh release upload v0.2.0 release/manifest.json
       gh release edit v0.2.0 --draft=false

5. on the enrollment server, set `HOMEBEAT_RELEASE_DIR` to a dedicated
   directory for downloadable releases. for docker, mount that directory
   read-only and set the variable to its path inside the container.
   copy the four agent binaries into its `v0.2.0/` subdirectory. once all
   four are in place, copy the signed manifest to a temporary file in
   the release directory and rename it to `manifest.json`. keep older
   version directories available to downloads in progress.

agents fetch `/api/releases/manifest.json` from their enrollment server.
let that path and the versioned files under `/api/releases/` through the
reverse proxy without a browser login. only files placed in the feed for
distribution belong here. keep the signing key on the signing machine.

for existing 0.1.0 agents, sign with an absolute artifact base, for example
`--base https://beat.example.com/api/releases/v0.2.0`. set
`HOMEBEAT_MANIFEST_URL=https://beat.example.com/api/releases/manifest.json`
in the old service environment and restart it, or install the new agent once.
0.1.0 predates release gates. apply that transition one approved machine at a time.
new agents can resolve the signer's default version-relative artifact paths.

## what the manifest is

`manifest.json` carries the version, each artifact's url and sha256, and an
ed25519 signature over all of it. the signature is the gate: a tampered
manifest, a wrong key, or a hash mismatch all refuse, and the agent says so
instead of acting. the manifest is public - hosting a mirror of releases is
fine, nothing is secret except the private key.
