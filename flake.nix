{
  description = "scromble: a no-nonsense single-file encryptor with data authentication";

  inputs = {
    nixpkgs.url      = github:nixos/nixpkgs/nixos-25.11;
    flake-utils.url  = github:numtide/flake-utils;
  };

  outputs = { self, nixpkgs, flake-utils, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = import nixpkgs {
          inherit system;
        };

        # nixpkgs 25.05's importCargoLock fetches crates from
        # crates.io/api/v1/.../download, which 403s for non-cargo user agents
        # (upstream master switched it to the static.crates.io CDN, see
        # https://github.com/rust-lang/crates.io/issues/13482). Use a local
        # copy with that one-line fix until 25.05 gets the change.
        importCargoLock = pkgs.callPackage ./nix/import-cargo-lock.nix { };
      in
      rec {
        devShells.default = pkgs.mkShell {
          buildInputs = with pkgs; [ cargo rustc rustfmt clippy ];

          RUST_BACKTRACE="full";
        };

        packages.default = (pkgs.rustPlatform.buildRustPackage.override {
          inherit importCargoLock;
        }) rec {
          name = "scromble-${version}";
          version = if (self ? rev) then self.rev else "dirty";
          src = self;
          cargoLock = {
            # Pass the lock contents directly: this sandbox garbage-collects
            # unrooted eval-time path copies (a bare `lockFile` would copy
            # Cargo.lock to the store as a rootless path) within seconds.
            lockFileContents = builtins.readFile ./Cargo.lock;
          };
          meta = {
            description = "A no-nonsense single-file encryptor with data authentication";
            homepage = "https://github.com/joedoyle/scromble";
            license = pkgs.lib.licenses.agpl3Plus;
            mainProgram = "scromble";
          };
        };
      }
    );
}
