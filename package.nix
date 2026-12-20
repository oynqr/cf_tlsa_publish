{
  lib,
  aws-lc,
  pkg-config,
  rustPlatform,
  ...
}:

rustPlatform.buildRustPackage {
  pname = "cf_tlsa_publish";
  version = "0.0.1";

  src = ./.;

  cargoLock.lockFile = ./Cargo.lock;

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [ aws-lc ];

  meta = {
    license = with lib.licenses; [
      agpl3Only
    ];
    mainProgram = "cf_tlsa_publish";
    maintainers = [ lib.maintainers.oynqr ];
  };
}
