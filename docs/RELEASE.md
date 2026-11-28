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

   sign without `--base`: the manifest's links are then relative to
   wherever it is served, so every server's feed can carry the same signed
   file. a release signed with one server's address is not mirrored.

4. attach and publish:

       gh release upload v0.2.0 release/manifest.json
       gh release edit v0.2.0 --draft=false

5. the feed. a server with `HOMEBEAT_RELEASE_DIR` set mirrors each
   published release into that directory: at start and every six hours it
   reads the newest release's manifest, checks the release key's signature,
   downloads the four agents and checks each one's sha256, and puts the
   manifest in last. the directory must be writable by the server, and only
   release builds of the server carry the key it checks with (the
   Dockerfile bakes it in). `HOMEBEAT_RELEASE_MIRROR=off` stops the mirror
   for a feed kept by hand; then copy the four agents into `v0.2.0/` first
   and rename the manifest into place last. older version directories stay
   for downloads in progress.

agents fetch `/api/releases/manifest.json` from their enrollment server.
let that path and the versioned files under `/api/releases/` through the
reverse proxy without a browser login. a new release reaches each machine
only up to its channel's gate, so the mirror putting it in the feed is not
the rollout: raising the gate is.

## what the manifest is

`manifest.json` carries the version, each artifact's url and sha256, and an
ed25519 signature over all of it. the signature is the gate: a tampered
manifest, a wrong key, or a hash mismatch all refuse, and the agent says so
instead of acting. the manifest is public - hosting a mirror of releases is
fine, nothing is secret except the private key.
