{ pkgs }:

pkgs.mkShell {
  packages = with pkgs; [
    cargo-tauri
    nodejs_22
    rustc
    cargo
    rustfmt
    clippy
    pkg-config
    android-tools
  ];

  buildInputs = with pkgs; [
    glib-networking
    libayatana-appindicator
    librsvg
    openssl
    webkitgtk_4_1
  ];

  shellHook = ''
    echo "Frida GUI Helper development environment"
    echo "Run: npm --prefix frontend install && npm --prefix frontend run build"
  '';
}
