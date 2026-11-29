{
  description = "homebeat, a small agent that tells you how the family's computers are doing";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" "x86_64-darwin" ];
      forAll = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
      version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
    in
    {
      # the agent only. no release key is baked in, so it never self-updates:
      # a new version arrives with the next flake update and rebuild
      packages = forAll (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "homebeat";
          inherit version;
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" "homebeat" ];
          # the tests read the real machine (system_profiler, the network
          # list), which the build sandbox hides. ci runs them on real boxes
          doCheck = false;
          meta.mainProgram = "homebeat";
        };
      });

      # services.homebeat.enable = true, then once by hand:
      #   sudo homebeat enroll https://your-server <token>
      # and the service starts checking in. the identity lives in
      # /var/lib/homebeat, outside the store, so rebuilds keep it
      nixosModules.default = { config, lib, pkgs, ... }:
        let cfg = config.services.homebeat;
        in {
          options.services.homebeat = {
            enable = lib.mkEnableOption "the homebeat agent";
            package = lib.mkOption {
              type = lib.types.package;
              default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
              description = "the homebeat package to run";
            };
          };

          config = lib.mkIf cfg.enable {
            environment.systemPackages = [ cfg.package ];
            # the same unit `homebeat install` writes on other distros
            systemd.services.homebeat = {
              description = "homebeat agent";
              after = [ "network-online.target" ];
              wants = [ "network-online.target" ];
              wantedBy = [ "multi-user.target" ];
              startLimitIntervalSec = 300;
              startLimitBurst = 5;
              # before enroll there is nothing to run: the unit is skipped,
              # not failed, so the rebuild that adds it stays green
              unitConfig.ConditionPathExists = "/var/lib/homebeat/identity.json";
              # the collectors shell out to these; a unit's PATH is bare
              path = with pkgs; [ coreutils iproute2 systemd smartmontools cups bash ];
              serviceConfig = {
                ExecStart = "${lib.getExe cfg.package} daemon";
                Restart = "on-failure";
                RestartSec = 60;
                StateDirectory = "homebeat";
                StateDirectoryMode = "0700";
              };
            };
            # enroll writes the identity last, and that write starts the
            # service. PathChanged, not PathExists: a stop by hand sticks
            systemd.paths.homebeat = {
              wantedBy = [ "multi-user.target" ];
              pathConfig.PathChanged = "/var/lib/homebeat/identity.json";
            };
          };
        };
    };
}
