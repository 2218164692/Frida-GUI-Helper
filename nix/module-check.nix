{ pkgs, self }:

let
  module = import ./home-manager.nix self;
  evaluated = pkgs.lib.evalModules {
    specialArgs = { inherit pkgs; };
    modules = [
      module
      {
        options = {
          home = {
            packages = pkgs.lib.mkOption {
              type = pkgs.lib.types.listOf pkgs.lib.types.package;
              default = [ ];
            };
          };
        };

        config = {
          programs.frida-gui-helper.enable = true;
          programs.frida-gui-helper.installPackage = false;
          programs.frida-gui-helper.tools.androidTools = true;
        };
      }
    ];
  };
in
assert evaluated.config.programs.frida-gui-helper.enable;
assert !evaluated.config.programs.frida-gui-helper.installPackage;
assert builtins.elem pkgs.android-tools evaluated.config.home.packages;
pkgs.runCommand "frida-gui-helper-module-check" { } ''
  touch "$out"
''
