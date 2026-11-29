{
  description = "file encryption tool";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        inherit (pkgs) lib stdenv;

        # Read pname/version directly from Cargo.toml to avoid duplication.
        cargoToml = builtins.fromTOML (builtins.readFile ./Cargo.toml);

        # Emulator is needed only for cross-compilation: it allows running
        # the target binary on the build machine during postInstall.
        emulator = stdenv.hostPlatform.emulator pkgs.buildPackages;

        crypton = pkgs.rustPlatform.buildRustPackage {
          pname = cargoToml.package.name;
          version = cargoToml.package.version;

          src = lib.cleanSource ./.;
          cargoLock.lockFile = ./Cargo.lock;

          nativeBuildInputs = with pkgs; [
            installShellFiles # provides installShellCompletion
            pkg-config
          ];

          # Generate completions by running the already-built binary.
          # The canExecute guard is required for cross-compilation: the target
          # binary cannot run on the build machine, so completion installation
          # must be skipped.
          postInstall = lib.optionalString (stdenv.buildPlatform.canExecute stdenv.hostPlatform) ''
            installShellCompletion --cmd crypton \
              --bash <(${emulator} $out/bin/crypton --completions bash) \
              --zsh  <(${emulator} $out/bin/crypton --completions zsh) \
              --fish <(${emulator} $out/bin/crypton --completions fish)
          '';

          meta = with lib; {
            description = cargoToml.package.description or "File encryption tool";
            license = licenses.mit; # change if you use a different license
            platforms = platforms.unix;
            mainProgram = "crypton";
          };
        };
      in
      {
        packages = {
          default = crypton;
          inherit crypton;
        };

        devShells.default = pkgs.mkShell {
          inputsFrom = [ crypton ];
          packages = with pkgs; [
            rustc
            cargo
            rust-analyzer
            clippy
            rustfmt
          ];
          RUST_SRC_PATH = "${pkgs.rustc}/lib/rustlib/src/rust/library";
        };

        formatter = pkgs.nixpkgs-fmt;
      }
    );
}
