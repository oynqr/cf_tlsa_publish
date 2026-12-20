{ lib, rustPlatform, ... }:

rustPlatform.buildRustPackage {
  pname = "cf_tlsa_publish";
  version = "0.0.1";

  src = ./.;

  cargoHash = "sha256-tJl3EdUHOQsGuTRTm1/gVXk/M5j+IsolSAVLCntcqd4=";

  meta = {
    license = with lib.licenses; [
      agpl3Only
    ];
    mainProgram = "cf_tlsa_publish";
    maintainers = [ lib.maintainers.oynqr ];
  };
}
