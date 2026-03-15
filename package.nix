{ lib, rustPlatform, ... }:

rustPlatform.buildRustPackage {
  pname = "cf_tlsa_publish";
  version = "0.0.1";

  src = ./.;

  cargoHash = lib.fakeHash;

  meta = {
    license = with lib.licenses; [
      agpl3Only
    ];
    mainProgram = "cf_tlsa_publish";
    maintainers = [ lib.maintainers.oynqr ];
  };
}
