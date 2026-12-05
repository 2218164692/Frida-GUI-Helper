# NixOS / Home Manager

The flake provides a Linux package, a development shell, a package check, and a
Home Manager module for Frida GUI Helper. It uses the same Tauri and Linux
runtime libraries as the project's Unix CI job, while Cargo and npm dependencies
are fetched into fixed Nix inputs.

## Run or install

```bash
nix run github:2218164692/Frida-GUI-Helper
nix profile add github:2218164692/Frida-GUI-Helper

# From a clone:
nix develop
nix build
nix flake check
```

The package is built for `x86_64-linux`. It installs the Tauri desktop
application and does not bundle Android tools or Frida Python packages. The
application resolves `adb` and `frida` from the environment, so `adb` can be
supplied by the Home Manager module or another Nix module. Host-side Frida
tooling can be added separately with `pkgs.frida-tools`.

## Home Manager

Add the flake as an input and import its module:

```nix
{
  inputs.frida-gui-helper.url = "github:2218164692/Frida-GUI-Helper";
  inputs.frida-gui-helper.inputs.nixpkgs.follows = "nixpkgs";

  # In a Home Manager module:
  imports = [ inputs.frida-gui-helper.homeManagerModules.default ];

  programs.frida-gui-helper = {
    enable = true;
    tools.androidTools = true;
  };
}
```

Available options:

| Option | Default | Purpose |
| --- | --- | --- |
| `package` | This flake's package | Override the package to install |
| `installPackage` | `true` | Add the desktop application to `home.packages` |
| `tools.androidTools` | `false` | Install `adb` and `fastboot` |

The module does not download or manage `frida-server`; the application manages
its verified, single-ABI server cache when that feature is enabled in the UI.

## Limitations

The flake currently exposes `x86_64-linux`, matching the Linux build coverage in
CI. macOS and Windows remain available through the upstream release and source
build workflows.
