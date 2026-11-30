{
  description = "onix-device-transfer: deterministic iPhone -> GrapheneOS / Mobile NixOS transfer companion for OnixOS";

  inputs = {
    # Matches OnixOS nixpkgs pin for toolchain consistency.
    nixpkgs.url = "github:NixOS/nixpkgs/6201e203d09599479a3b3450ed24fa81537ebc4e";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "x86_64-darwin"
        "aarch64-darwin"
      ];
      forAllSystems =
        f:
        nixpkgs.lib.genAttrs systems (
          system:
          f {
            pkgs = nixpkgs.legacyPackages.${system};
            inherit system;
          }
        );
    in
    {
      # Reusable Nickel contracts and OnixOS-compatible service module.
      lib = {
        path = "${self}/lib";
        modules = {
          device-transfer = "${self}/modules/device-transfer.ncl";
        };
      };

      packages = forAllSystems (
        { pkgs, ... }:
        let
          runtimeDeps = [
            pkgs.android-tools
            pkgs.curl
            pkgs.gnutar
            pkgs.nickel
            pkgs.openssh
          ] ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
            pkgs.libimobiledevice
            pkgs.usbmuxd
          ];

          onix-transfer = pkgs.rustPlatform.buildRustPackage {
            pname = "onix-transfer";
            version = "0.1.0";
            src = self;
            cargoLock.lockFile = ./Cargo.lock;

            nativeBuildInputs = [
              pkgs.makeWrapper
              pkgs.pkg-config
              pkgs.nickel
            ];

            nativeCheckInputs = [
              pkgs.bash
              pkgs.coreutils
              pkgs.gnused
              pkgs.gawk
              pkgs.findutils
              pkgs.nickel
            ];

            postInstall = ''
              wrapProgram $out/bin/onix-transfer \
                --prefix PATH : ${pkgs.lib.makeBinPath runtimeDeps}
            '';

            meta = with pkgs.lib; {
              description = "Deterministic iPhone to GrapheneOS / Mobile NixOS transfer companion for OnixOS";
              license = licenses.gpl3Plus;
              mainProgram = "onix-transfer";
            };
          };
        in
        {
          default = onix-transfer;
          inherit onix-transfer;
        }
      );

      apps = forAllSystems (
        { system, ... }:
        {
          default = {
            type = "app";
            program = "${self.packages.${system}.default}/bin/onix-transfer";
            meta = {
              description = "Deterministic iPhone to GrapheneOS / Mobile NixOS transfer CLI";
            };
          };
        }
      );

      devShells = forAllSystems (
        { pkgs, ... }:
        {
          default = pkgs.mkShell {
            packages = [
              pkgs.cargo
              pkgs.rustc
              pkgs.rustfmt
              pkgs.clippy
              pkgs.nickel
              pkgs.android-tools
              pkgs.sqlite
              pkgs.radicale
            ] ++ pkgs.lib.optionals pkgs.stdenv.isLinux [
              pkgs.libimobiledevice
              pkgs.ifuse
              pkgs.usbmuxd
            ];
          };
        }
      );

      checks = forAllSystems (
        { pkgs, system }:
        {
          nickel-contracts = pkgs.runCommand "onix-device-transfer-nickel-checks" {
            nativeBuildInputs = [ pkgs.nickel ];
          } ''
            cd ${self}
            nickel eval tests/device-transfer.ncl >/dev/null
            nickel export examples/iphone-to-pixel-grapheneos.ncl --format json >/dev/null
            nickel export examples/pixel-apps.ncl --format json >/dev/null
            touch $out
          '';

          rust-package = self.packages.${system}.onix-transfer;
        }
      );
    };
}
