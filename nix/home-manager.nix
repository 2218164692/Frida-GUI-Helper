self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.programs.frida-gui-helper;
in
{
  options.programs.frida-gui-helper = {
    enable = lib.mkEnableOption "Frida GUI Helper";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "frida-gui-helper.packages.\${pkgs.stdenv.hostPlatform.system}.default";
      description = "Frida GUI Helper package to install.";
    };

    installPackage = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Whether to add Frida GUI Helper to home.packages.";
    };

    tools.androidTools = lib.mkEnableOption "ADB and Fastboot";
  };

  config = lib.mkIf cfg.enable {
    home.packages =
      lib.optional cfg.installPackage cfg.package
      ++ lib.optional cfg.tools.androidTools pkgs.android-tools;
  };
}
