{
  lib,
  stdenv,
  rustPlatform,
  fetchNpmDeps,
  cargo-tauri,
  nodejs,
  npmHooks,
  pkg-config,
  wrapGAppsHook3,
  glib-networking,
  libayatana-appindicator,
  librsvg,
  openssl,
  webkitgtk_4_1,
  version,
}:

rustPlatform.buildRustPackage (finalAttrs: {
  pname = "frida-gui-helper";
  inherit version;

  src = lib.cleanSourceWith {
    src = ../.;
    filter =
      path: type:
      let
        relativePath = lib.removePrefix (toString ../.) (toString path);
      in
      !lib.hasPrefix "/src-tauri/target" relativePath
      && !lib.hasInfix "/node_modules/" relativePath
      && !lib.hasSuffix "/node_modules" relativePath
      && !lib.hasInfix "/dist/" relativePath
      && !lib.hasSuffix "/dist" relativePath;
  };

  cargoRoot = "src-tauri";
  buildAndTestSubdir = "src-tauri";
  cargoHash = "sha256-orCUzkHf9Jv8DKldiWFaIgTm2DEFYhc964maDKWm9qA=";

  npmRoot = "frontend";
  npmDeps = fetchNpmDeps {
    name = "${finalAttrs.pname}-${finalAttrs.version}-npm-deps";
    src = "${finalAttrs.src}/frontend";
    hash = "sha256-u1ToKS39EF0s0b12yCbQhGLNAd8GlroW3nxuko+OmNE=";
  };

  postPatch = ''
    substituteInPlace src-tauri/tauri.conf.json \
      --replace-fail '"beforeBuildCommand": "npm run build"' \
      '"beforeBuildCommand": "npm --prefix frontend run build"'
  '';

  nativeBuildInputs = [
    cargo-tauri.hook
    nodejs
    npmHooks.npmConfigHook
    pkg-config
    wrapGAppsHook3
  ];

  doCheck = false;

  buildInputs = [
    glib-networking
    libayatana-appindicator
    librsvg
    openssl
    webkitgtk_4_1
  ];

  postInstall = ''
    mkdir -p "$out/share/doc/${finalAttrs.pname}"
    cp README.md LICENSE "$out/share/doc/${finalAttrs.pname}/"
  '';

  meta = {
    description = "Tauri workbench for Frida on rooted Android devices";
    homepage = "https://github.com/2218164692/Frida-GUI-Helper";
    license = lib.licenses.mit;
    mainProgram = "frida-gui-helper";
    platforms = lib.platforms.linux;
  };
})
