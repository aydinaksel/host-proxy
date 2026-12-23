{
  description = "Host-level reverse proxy routing public domains to local services";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    crane.url = "github:ipetkov/crane";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      rust-overlay,
      crane,
      flake-utils,
    }:
    {
      nixosModules.default = import ./nix/module.nix self;
    }
    // flake-utils.lib.eachDefaultSystem (
      system:
      let
        overlays = [ (import rust-overlay) ];
        pkgs = import nixpkgs {
          inherit system overlays;
        };

        rustToolchain = pkgs.rust-bin.stable."1.100.1".default;
        craneLib = (crane.mkLib pkgs).overrideToolchain rustToolchain;
        cargoPackage = craneLib.crateNameFromCargoToml { cargoToml = ./Cargo.toml; };

        commonArgs = {
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              (craneLib.fileset.commonCargoSources ./.)
              ./tests/fixtures
            ];
          };
          strictDeps = true;

          nativeBuildInputs = [
            pkgs.pkg-config
            pkgs.cmake
            pkgs.perl
          ];

          buildInputs = [
            pkgs.openssl
            pkgs.zstd
          ];

          ZSTD_SYS_USE_PKG_CONFIG = "1";
        };

        cargoArtifacts = craneLib.buildDepsOnly (
          commonArgs
          // {
            pname = "host-proxy-deps";
            inherit (cargoPackage) version;
          }
        );

        hostProxyBuild = craneLib.buildPackage (
          commonArgs
          // {
            inherit (cargoPackage) pname version;
            inherit cargoArtifacts;
          }
        );
      in
      {
        packages.default = hostProxyBuild;

        devShells.default = pkgs.mkShell {
          nativeBuildInputs = [
            rustToolchain
            pkgs.pkg-config
            pkgs.cmake
            pkgs.perl
          ];

          buildInputs = [
            pkgs.openssl
            pkgs.zstd
          ];

          ZSTD_SYS_USE_PKG_CONFIG = "1";
          RUSTC_WRAPPER = "${pkgs.sccache}/bin/sccache";
          SCCACHE_SERVER_PORT = toString (4200 + pkgs.lib.toInt (pkgs.lib.versions.minor pkgs.sccache.version));
          SCCACHE_CACHE_SIZE = "50G";
        };
      }
    );
}
