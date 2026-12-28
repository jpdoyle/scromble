{
  description = "scromble: a no-nonsense single-file encryptor with data authentication";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs?ref=nixos-26.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        scromble = pkgs.rustPlatform.buildRustPackage rec {
          pname = "scromble";
          version = if (self ? rev) then self.rev else "dirty";
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          meta = {
            description = "A no-nonsense single-file encryptor with data authentication";
            homepage = "https://github.com/joedoyle/scromble";
            license = pkgs.lib.licenses.agpl3Plus;
            mainProgram = "scromble";
          };
        };
      in {
        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.cargo
            pkgs.rustc
            pkgs.rustfmt
            pkgs.clippy
          ];
          RUST_BACKTRACE = "full";
        };

        packages = {
          inherit scromble;
          default = scromble;
        };
      }
    );
}
