self:
{
  config,
  lib,
  pkgs,
  ...
}:

let
  inherit (lib)
    mkEnableOption
    mkIf
    mkOption
    mkPackageOption
    types
    ;

  cfg = config.services.wag;
  json = pkgs.formats.json { };

  stateDir = "/var/lib/wag";
  runDir = "/run/wag";
  socket = "${runDir}/wag.sock";
  runtimeConfig = "${runDir}/config.json";
  generatedKey = "${stateDir}/wireguard.key";

  nonEmpty = lib.filterAttrs (_: v: v != null && v != [ ] && v != { } && v != "");

  tlsConfig =
    t:
    lib.optionalAttrs t.enable (
      { TLS = true; }
      // lib.optionalAttrs (t.certificateFile != null) {
        CertificatePath = toString t.certificateFile;
        PrivateKeyPath = toString t.privateKeyFile;
      }
    );

  webserverState =
    listenAddress: s:
    nonEmpty {
      inherit listenAddress;
      certificateFile = lib.mapNullable toString s.tls.certificateFile;
      privateKeyFile = lib.mapNullable toString s.tls.privateKeyFile;
    }
    // {
      domain = s.domain;
      tls = s.tls.enable;
    };

  privateKeyFile = if cfg.wireguard.privateKeyFile != null then cfg.wireguard.privateKeyFile else generatedKey;

  isV6 = lib.hasInfix ":" cfg.wireguard.address;

  baseConfig = lib.recursiveUpdate {
    Socket = socket;
    NumberProxies = cfg.numberProxies;
    NAT = cfg.nat.enable;
    NATExcludeRanges = cfg.nat.excludeRanges;
    ExposePorts = cfg.exposePorts;
    CheckUpdates = false;

    Webserver = {
      Lockout = cfg.mfa.lockout;

      Public = {
        ListenAddress = cfg.public.listenAddress;
        ExternalAddress = cfg.externalAddress;
      }
      // nonEmpty {
        Domain = cfg.public.domain;
      }
      // tlsConfig cfg.public.tls;

      Tunnel = {
        Port = toString cfg.tunnel.port;
        HelpMail = cfg.helpMail;
        MaxSessionLifetimeMinutes = cfg.mfa.maxSessionLifetimeMinutes;
        SessionInactivityTimeoutMinutes = cfg.mfa.sessionInactivityTimeoutMinutes;
        DefaultMethod = cfg.mfa.defaultMethod;
        Methods = cfg.mfa.methods;
        Issuer = cfg.mfa.issuer;
      }
      // nonEmpty { Domain = cfg.tunnel.domain; }
      // tlsConfig cfg.tunnel.tls
      // lib.optionalAttrs (cfg.mfa.oidc.issuerUrl != "") {
        OIDC = nonEmpty {
          IssuerURL = cfg.mfa.oidc.issuerUrl;
          ClientID = cfg.mfa.oidc.clientId;
          GroupsClaimName = cfg.mfa.oidc.groupsClaim;
          DeviceUsernameClaim = cfg.mfa.oidc.deviceUsernameClaim;
          Scopes = cfg.mfa.oidc.scopes;
        };
      }
      // lib.optionalAttrs (cfg.mfa.pam.service != "") {
        PAM.ServiceName = cfg.mfa.pam.service;
      };

      Management = {
        Enabled = cfg.management.enable;
        ListenAddress = cfg.management.listenAddress;
        Password.Enabled = cfg.management.passwordLogin;
      }
      // lib.optionalAttrs cfg.management.oidc.enable {
        OIDC = {
          Enabled = true;
          IssuerURL = cfg.management.oidc.issuerUrl;
          ClientID = cfg.management.oidc.clientId;
        };
      }
      // nonEmpty { Domain = cfg.management.domain; }
      // tlsConfig cfg.management.tls;

      Acme = nonEmpty {
        Email = cfg.acme.email;
        CAProvider = cfg.acme.caProvider;
      };
    };

    Wireguard = nonEmpty {
      DevName = cfg.wireguard.interface;
      ListenPort = cfg.wireguard.port;
      Address = cfg.wireguard.address;
      MTU = cfg.wireguard.mtu;
      DNS = cfg.wireguard.dns;
      LogLevel = cfg.wireguard.logLevel;
      PrivateKey = "";
    };

    Clustering = {
      Name = "default";
      ClusterState = "new";
      ETCDLogLevel = "error";
      DatabaseLocation = "${stateDir}/etcd";
      TLSManagerStorage = "${stateDir}/certificates";
      ListenAddresses = [ "https://127.0.0.1:2380" ];
      TLSManagerListenURL = "https://127.0.0.1:4455";
    };
  } cfg.extraSettings;

  baseConfigFile = json.generate "wag-config.json" baseConfig;

  desiredState = json.generate "wag-state.json" (
    {
      mode = cfg.state.mode;
      generalSettings = {
        help_mail = cfg.helpMail;
        external_address = cfg.externalAddress;
        dns = cfg.wireguard.dns;
        wireguard_config_filename = "wg0.conf";
        check_updates = false;
      };
      loginSettings = {
        session_inactivity_timeout_minutes = cfg.mfa.sessionInactivityTimeoutMinutes;
        max_session_lifetime_minutes = cfg.mfa.maxSessionLifetimeMinutes;
        lockout = cfg.mfa.lockout;
        default_mfa_method = cfg.mfa.defaultMethod;
        enabled_mfa_methods = cfg.mfa.methods;
        issuer = cfg.mfa.issuer;
        oidc = {
          issuer = cfg.mfa.oidc.issuerUrl;
          client_id = cfg.mfa.oidc.clientId;
          group_claim_name = cfg.mfa.oidc.groupsClaim;
          device_username_claim = cfg.mfa.oidc.deviceUsernameClaim;
          scopes = cfg.mfa.oidc.scopes;
          client_secret = "";
        };
        pam.service_name = cfg.mfa.pam.service;
      }
      // lib.optionalAttrs (cfg.mfa.oidc.clientSecretFile != null) {
        oidcClientSecretFile = toString cfg.mfa.oidc.clientSecretFile;
      };
    }
    // lib.optionalAttrs cfg.state.manageUsers {
      users = lib.mapAttrs (
        _: u:
        lib.mapAttrs (
          _: d:
          nonEmpty {
            inherit (d) publicKey ip;
            presharedKeyFile = if d.presharedKeyFile == null then "" else toString d.presharedKeyFile;
          }
        ) u.devices
      ) cfg.users;
      groups = lib.mapAttrs' (n: g: lib.nameValuePair "group:${n}" g.members) cfg.groups;
      policies = lib.mapAttrs (_: p: {
        inherit (p) mfa public deny;
      }) cfg.policies;
    }
    // {
      webservers = {
        public = webserverState cfg.public.listenAddress cfg.public;
        tunnel = webserverState "" cfg.tunnel;
      }
      // lib.optionalAttrs cfg.management.enable {
        management = webserverState cfg.management.listenAddress cfg.management;
      };
      acme = nonEmpty {
        email = cfg.acme.email;
        caProvider = cfg.acme.caProvider;
        cloudflareTokenFile = lib.mapNullable toString cfg.acme.cloudflareTokenFile;
      };
    }
    // lib.optionalAttrs (cfg.webhooks != { }) {
      webhooks = lib.mapAttrs (
        _: w:
        nonEmpty {
          inherit (w) action asUsername asDeviceTag;
          asRegistrationToken = w.asRegistrationToken;
          asDeviceIp = w.asDeviceIp;
          authHeaderFile = toString w.authHeaderFile;
        }
      ) cfg.webhooks;
    }
    // lib.optionalAttrs (cfg.webadmins != { }) {
      webadmins = lib.mapAttrs (_: a: { initialPasswordFile = toString a.initialPasswordFile; }) cfg.webadmins;
    }
  );

  prepareConfig = pkgs.writeShellScript "wag-prepare-config" ''
    set -euo pipefail
    umask 077

    key=${lib.escapeShellArg (toString privateKeyFile)}
    if [ ! -s "$key" ]; then
      ${lib.getExe' pkgs.wireguard-tools "wg"} genkey > "$key"
    fi

    gid=$(${pkgs.getent}/bin/getent group wag | cut -d: -f3)

    args=(--rawfile key "$key" --argjson gid "$gid")
    filter='.Wireguard.PrivateKey = ($key | rtrimstr("\n")) | .GID = $gid'

    ${lib.optionalString (cfg.mfa.oidc.clientSecretFile != null) ''
      args+=(--rawfile oidc ${lib.escapeShellArg (toString cfg.mfa.oidc.clientSecretFile)})
      filter+=' | .Webserver.Tunnel.OIDC.ClientSecret = ($oidc | rtrimstr("\n"))'
    ''}
    ${lib.optionalString cfg.management.oidc.enable ''
      args+=(--rawfile mgmt ${lib.escapeShellArg (toString cfg.management.oidc.clientSecretFile)})
      filter+=' | .Webserver.Management.OIDC.ClientSecret = ($mgmt | rtrimstr("\n"))'
    ''}
    ${lib.optionalString (cfg.acme.cloudflareTokenFile != null) ''
      args+=(--rawfile cf ${lib.escapeShellArg (toString cfg.acme.cloudflareTokenFile)})
      filter+=' | .Webserver.Acme.CloudflareDNSToken = ($cf | rtrimstr("\n"))'
    ''}

    ${lib.getExe pkgs.jq} "''${args[@]}" "$filter" ${baseConfigFile} > ${runtimeConfig}
  '';

  applyScript = pkgs.writeShellScript "wag-apply" ''
    set -euo pipefail
    export WAG_SOCKET=${socket}

    for _ in $(seq 1 120); do
      if ${lib.getExe cfg.package} version >/dev/null 2>&1; then
        exec ${lib.getExe cfg.package} apply -file ${desiredState}
      fi
      sleep 1
    done

    echo "wag control socket did not come up" >&2
    exit 1
  '';

  backupScript = pkgs.writeShellScript "wag-backup" ''
    set -euo pipefail
    umask 077
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.gnutar
        pkgs.zstd
        pkgs.systemd
        pkgs.findutils
      ]
    }

    mkdir -p ${lib.escapeShellArg cfg.backup.directory}
    archive=${lib.escapeShellArg cfg.backup.directory}/wag-$(date +%Y%m%dT%H%M%S).tar.zst

    wasActive=false
    if systemctl is-active --quiet wag.service; then wasActive=true; fi
    restart() {
      if [ "$wasActive" = true ]; then systemctl start wag.service wag-apply.service; fi
    }
    trap restart EXIT

    systemctl stop wag-apply.service wag.service
    tar -C /var/lib -c wag | zstd -q -o "$archive.partial"
    mv "$archive.partial" "$archive"

    ls -1 ${lib.escapeShellArg cfg.backup.directory}/wag-*.tar.zst | sort -r | tail -n +${toString (cfg.backup.keep + 1)} | xargs -r rm --
  '';

  restoreScript = pkgs.writeShellScriptBin "wag-restore" ''
    set -euo pipefail
    export PATH=${
      lib.makeBinPath [
        pkgs.coreutils
        pkgs.gnutar
        pkgs.zstd
        pkgs.systemd
      ]
    }

    if [ $# -ne 1 ] || [ ! -f "$1" ]; then
      echo "usage: wag-restore <archive from ${cfg.backup.directory}>" >&2
      exit 1
    fi

    systemctl stop wag-apply.service wag.service
    previous=/var/lib/wag.before-restore.$(date +%Y%m%dT%H%M%S)
    mv /var/lib/wag "$previous"
    zstd -dc "$1" | tar -C /var/lib -x
    systemctl start wag.service wag-apply.service
    echo "restored $1, the previous state is kept in $previous"
  '';

  wgIf = cfg.wireguard.interface;
  tunnelPort = toString cfg.tunnel.port;

  exposedRanges =
    proto:
    lib.concatMap (
      p:
      let
        parts = lib.splitString "/" p;
        bounds = lib.splitString "-" (builtins.head parts);
      in
      lib.optional (builtins.elemAt parts 1 == proto) {
        from = lib.toInt (builtins.head bounds);
        to = lib.toInt (lib.last bounds);
      }
    ) cfg.exposePorts;

  nftRules = ''
    chain input {
      type filter hook input priority filter; policy accept;
      iifname "${wgIf}" jump wag-input
    }

    chain wag-input {
      ct state established,related accept
      ${lib.optionalString (cfg.numberProxies == 0) ''
        tcp dport ${tunnelPort} accept
        tcp dport 80 accept
      ''}
      ${lib.concatMapStringsSep "\n" (
        p:
        let
          parts = lib.splitString "/" p;
        in
        "${builtins.elemAt parts 1} dport ${lib.replaceStrings [ ":" ] [ "-" ] (builtins.head parts)} accept"
      ) cfg.exposePorts}
      meta l4proto { icmp, ipv6-icmp } accept
      drop
    }

    chain forward {
      type filter hook forward priority filter; policy accept;
      ct state established,related accept
      iifname "${wgIf}" accept
      oifname "${wgIf}" accept
    }
    ${lib.optionalString cfg.nat.enable ''

      chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ${lib.concatMapStringsSep "\n" (
          r: ''iifname "${wgIf}" ${if lib.hasInfix ":" r then "ip6" else "ip"} daddr ${r} return''
        ) cfg.nat.excludeRanges}
        iifname "${wgIf}" masquerade
      }
    ''}
  '';

  tlsOptions = what: {
    enable = mkEnableOption what;
    certificateFile = mkOption {
      type = types.nullOr types.path;
      default = null;
      description = "Static certificate. Without one, wag obtains certificates with ACME.";
    };
    privateKeyFile = mkOption {
      type = types.nullOr types.path;
      default = null;
    };
  };

  peerType = types.submodule {
    options = {
      publicKey = mkOption {
        type = types.str;
        description = "WireGuard public key of the device. The private key stays on the device.";
      };
      ip = mkOption {
        type = types.str;
        default = "";
        description = "Static tunnel address. Empty lets wag pick one.";
      };
      presharedKeyFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = "File with the WireGuard preshared key shared with the device. Without one the device is created without a preshared key.";
      };
    };
  };
in
{
  options.services.wag = {
    enable = mkEnableOption "Wag, a WireGuard manager with MFA and per-route access control";

    package = mkPackageOption { wag = self.packages.${pkgs.stdenv.hostPlatform.system}.wag; } "wag" { };

    externalAddress = mkOption {
      type = types.str;
      example = "vpn.example.com:51820";
      description = "Address clients connect to, written into the generated WireGuard configs.";
    };

    helpMail = mkOption {
      type = types.str;
      example = "admin@example.com";
      description = "Shown to users in the web interface.";
    };

    openFirewall = mkOption {
      type = types.bool;
      default = false;
      description = ''
        Open the WireGuard UDP port in the host firewall. The public registration port is
        opened with `public.openFirewall`.
      '';
    };

    numberProxies = mkOption {
      type = types.ints.unsigned;
      default = 0;
      description = "Number of trusted reverse proxies in front of wag.";
    };

    wireguard = {
      interface = mkOption {
        type = types.str;
        default = "wg0";
        description = "Interface wag creates. It must not exist, and must not be declared in `networking.wireguard`.";
      };
      port = mkOption {
        type = types.port;
        default = 51820;
      };
      address = mkOption {
        type = types.str;
        default = "10.7.7.1/24";
        description = "Server address and range of the tunnel.";
      };
      mtu = mkOption {
        type = types.ints.unsigned;
        default = 1420;
      };
      dns = mkOption {
        type = types.listOf types.str;
        default = [ ];
        description = "DNS servers written into client configs.";
      };
      logLevel = mkOption {
        type = types.ints.unsigned;
        default = 0;
      };
      privateKeyFile = mkOption {
        type = types.nullOr types.path;
        default = null;
        description = ''
          File with the server's WireGuard private key. If null, a key is generated once at
          ${generatedKey} and kept.
        '';
      };
    };

    firewall.backend = mkOption {
      type = types.enum [
        "nftables"
        "iptables"
        "none"
      ];
      default = "nftables";
      description = ''
        Who sets up the packet filter rules wag needs (forwarding, NAT, and what is reachable
        on the host from inside the tunnel).

        - `nftables`: wag runs with `-noiptables` and an equivalent nftables table is generated.
        - `iptables`: stock wag behaviour. It changes the global FORWARD policy to DROP.
        - `none`: wag adds nothing, you write the rules yourself.
      '';
    };

    nat = {
      enable = mkOption {
        type = types.bool;
        default = true;
        description = "Masquerade tunnel traffic.";
      };
      excludeRanges = mkOption {
        type = types.listOf types.str;
        default = [ ];
        example = [
          "10.0.0.0/8"
          "192.168.0.0/16"
        ];
        description = "Destinations that are not masqueraded.";
      };
    };

    exposePorts = mkOption {
      type = types.listOf types.str;
      default = [ ];
      example = [
        "443/tcp"
        "100-200/udp"
      ];
      description = "Ports on the VPN server clients may reach through the tunnel.";
    };

    public = {
      listenAddress = mkOption {
        type = types.str;
        default = "127.0.0.1:8080";
        description = "Registration endpoint, where devices are enrolled with a token.";
      };
      domain = mkOption {
        type = types.str;
        default = "";
      };
      tls = tlsOptions "TLS on the registration endpoint";
      openFirewall = mkOption {
        type = types.bool;
        default = false;
        description = "Open the registration port on the host firewall.";
      };
    };

    tunnel = {
      port = mkOption {
        type = types.port;
        default = 8081;
        description = "Port of the MFA portal. It only listens on the tunnel address.";
      };
      domain = mkOption {
        type = types.str;
        default = "";
      };
      tls = tlsOptions "TLS on the MFA portal";
    };

    management = {
      enable = mkEnableOption "the management web interface";
      listenAddress = mkOption {
        type = types.str;
        default = "127.0.0.1:4433";
        description = "Keep this on loopback and use an SSH forward.";
      };
      domain = mkOption {
        type = types.str;
        default = "";
      };
      tls = tlsOptions "TLS on the management interface";
      passwordLogin = mkOption {
        type = types.bool;
        default = true;
        description = "Allow administrators to log in with a password.";
      };
      oidc = {
        enable = mkEnableOption "single sign-on for the management interface";
        issuerUrl = mkOption {
          type = types.str;
          default = "";
        };
        clientId = mkOption {
          type = types.str;
          default = "";
        };
        clientSecretFile = mkOption {
          type = types.nullOr types.path;
          default = null;
        };
      };
    };

    mfa = {
      methods = mkOption {
        type = types.listOf (
          types.enum [
            "totp"
            "webauthn"
            "oidc"
            "pam"
          ]
        );
        default = [
          "totp"
          "webauthn"
        ];
      };
      defaultMethod = mkOption {
        type = types.enum [
          "totp"
          "webauthn"
          "oidc"
          "pam"
        ];
        default = "totp";
      };
      issuer = mkOption {
        type = types.str;
        default = "wag";
        description = "Name shown in authenticator apps.";
      };
      lockout = mkOption {
        type = types.ints.positive;
        default = 5;
        description = "Failed attempts before a device is locked.";
      };
      maxSessionLifetimeMinutes = mkOption {
        type = types.int;
        default = 1440;
        description = "-1 disables the limit.";
      };
      sessionInactivityTimeoutMinutes = mkOption {
        type = types.int;
        default = 60;
        description = "-1 disables the limit.";
      };

      oidc = {
        issuerUrl = mkOption {
          type = types.str;
          default = "";
        };
        clientId = mkOption {
          type = types.str;
          default = "";
        };
        clientSecretFile = mkOption {
          type = types.nullOr types.path;
          default = null;
        };
        groupsClaim = mkOption {
          type = types.str;
          default = "";
        };
        deviceUsernameClaim = mkOption {
          type = types.str;
          default = "";
        };
        scopes = mkOption {
          type = types.listOf types.str;
          default = [ ];
        };
      };

      pam.service = mkOption {
        type = types.str;
        default = "";
        description = ''
          PAM service used by the `pam` method. When set, a `wag` service with the same name
          can be declared in `security.pam.services`.
        '';
      };
    };

    acme = {
      email = mkOption {
        type = types.str;
        default = "";
      };
      caProvider = mkOption {
        type = types.str;
        default = "";
        description = "Defaults to the Let's Encrypt staging directory when empty.";
      };
      cloudflareTokenFile = mkOption {
        type = types.nullOr types.path;
        default = null;
      };
    };

    state = {
      mode = mkOption {
        type = types.enum [
          "authoritative"
          "additive"
        ];
        default = "authoritative";
        description = ''
          - `authoritative`: users, groups, policies, devices and local web admins that are
            not declared here are removed.
          - `additive`: declared things are created and updated, nothing is deleted, so the
            web interface and CLI can be used alongside.
        '';
      };
      manageUsers = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Manage users, groups, policies and devices from Nix. When false only the settings
          and web admins are applied and these stay editable at runtime.
        '';
      };
    };

    users = mkOption {
      type = types.attrsOf (
        types.submodule {
          options.devices = mkOption {
            type = types.attrsOf peerType;
            default = { };
            description = "Devices of the user by name (this is wag's device tag).";
          };
        }
      );
      default = { };
      description = ''
        VPN users. MFA enrolment (TOTP, WebAuthn) is done by the user at first login and is
        never declared.
      '';
    };

    groups = mkOption {
      type = types.attrsOf (
        types.submodule {
          options.members = mkOption {
            type = types.listOf types.str;
            default = [ ];
          };
        }
      );
      default = { };
      description = "Groups, referenced in policies as `group:<name>`. Members must be in `users`.";
    };

    policies = mkOption {
      type = types.attrsOf (
        types.submodule {
          options = {
            mfa = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Routes that need MFA.";
            };
            public = mkOption {
              type = types.listOf types.str;
              default = [ ];
              description = "Routes any enrolled device may reach without MFA.";
            };
            deny = mkOption {
              type = types.listOf types.str;
              default = [ ];
            };
          };
        }
      );
      default = { };
      example = lib.literalExpression ''
        {
          "*".public = [ "10.0.0.53/32" ];
          "group:admins".mfa = [ "10.0.0.0/24" ];
        }
      '';
      description = "Keyed by `*`, `group:<name>` or a username. The most specific route wins.";
    };

    webadmins = mkOption {
      type = types.attrsOf (
        types.submodule {
          options.initialPasswordFile = mkOption {
            type = types.path;
            description = "File with the password set when the admin is first created. It must be changed at first login and is never applied again.";
          };
        }
      );
      default = { };
      description = "Local management interface administrators.";
    };

    backup = {
      enable = mkEnableOption ''
        scheduled backups of wag's state, which holds every user's MFA enrolment. Wag is
        stopped for a few seconds while it is archived, because its embedded database is
        only consistent then. Restore with `wag-restore <archive>`'';
      directory = mkOption {
        type = types.path;
        default = "/var/backup/wag";
        description = "Where the archives are written. They contain secrets, so keep this on trusted storage.";
      };
      schedule = mkOption {
        type = types.str;
        default = "daily";
        description = "systemd calendar expression.";
      };
      keep = mkOption {
        type = types.ints.positive;
        default = 7;
        description = "Number of archives to keep.";
      };
    };

    webhooks = mkOption {
      type = types.attrsOf (
        types.submodule {
          options = {
            action = mkOption {
              type = types.enum [
                "create_token"
                "delete_device"
                "delete_user"
              ];
            };
            authHeaderFile = mkOption {
              type = types.path;
              description = "File with the 32 character secret callers send to authenticate. A changed secret is only picked up when the webhook is otherwise changed.";
            };
            asUsername = mkOption {
              type = types.str;
              default = "";
              description = "JSON attribute holding the username.";
            };
            asDeviceTag = mkOption {
              type = types.str;
              default = "";
            };
            asRegistrationToken = mkOption {
              type = types.str;
              default = "";
            };
            asDeviceIp = mkOption {
              type = types.str;
              default = "";
            };
          };
        }
      );
      default = { };
      description = "Webhooks, keyed by their id.";
    };

    extraSettings = mkOption {
      type = json.type;
      default = { };
      description = "Merged over the generated config.json (only read on the first start).";
    };
  };

  config = mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.mfa.oidc.issuerUrl == "" || cfg.mfa.oidc.clientSecretFile != null;
        message = "services.wag.mfa.oidc.clientSecretFile is required when an OIDC issuer is set.";
      }
      {
        assertion = lib.elem cfg.mfa.defaultMethod cfg.mfa.methods;
        message = "services.wag.mfa.defaultMethod must be one of services.wag.mfa.methods.";
      }
      {
        assertion = !(lib.elem "oidc" cfg.mfa.methods) || cfg.mfa.oidc.issuerUrl != "";
        message = "The oidc method is enabled but services.wag.mfa.oidc.issuerUrl is empty.";
      }
      {
        assertion = !(lib.elem "pam" cfg.mfa.methods) || cfg.mfa.pam.service != "";
        message = "The pam method is enabled but services.wag.mfa.pam.service is empty.";
      }
      {
        assertion =
          !cfg.management.oidc.enable
          || (
            cfg.management.oidc.issuerUrl != ""
            && cfg.management.oidc.clientId != ""
            && cfg.management.oidc.clientSecretFile != null
          );
        message = "services.wag.management.oidc needs issuerUrl, clientId and clientSecretFile.";
      }
      {
        assertion = !cfg.management.enable || cfg.management.passwordLogin || cfg.management.oidc.enable;
        message = "The management interface needs password login or OIDC enabled.";
      }
      {
        assertion = lib.all (g: lib.all (m: cfg.users ? ${m}) g.members) (lib.attrValues cfg.groups);
        message = "A member of a services.wag.groups entry is not declared in services.wag.users.";
      }
    ];

    users.groups.wag = { };

    environment.etc."wag/state.json".source = desiredState;

    environment.systemPackages = [ cfg.package ] ++ lib.optional cfg.backup.enable restoreScript;
    environment.variables.WAG_SOCKET = socket;

    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
    }
    // lib.optionalAttrs isV6 { "net.ipv6.conf.all.forwarding" = 1; };

    networking.firewall = {
      allowedUDPPorts = lib.optional cfg.openFirewall cfg.wireguard.port;
      allowedTCPPorts = lib.optional cfg.public.openFirewall (
        lib.toInt (lib.last (lib.splitString ":" cfg.public.listenAddress))
      );
    };

    networking.firewall.interfaces.${wgIf} = mkIf (cfg.firewall.backend != "none") {
      allowedTCPPorts = lib.optionals (cfg.numberProxies == 0) [
        cfg.tunnel.port
        80
      ];
      allowedTCPPortRanges = exposedRanges "tcp";
      allowedUDPPortRanges = exposedRanges "udp";
    };

    networking.nftables = mkIf (cfg.firewall.backend == "nftables") {
      enable = true;
      tables.wag = {
        family = "inet";
        content = nftRules;
      };
    };

    systemd.services.wag = {
      description = "Wag WireGuard manager";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      path = lib.optional (cfg.firewall.backend == "iptables") pkgs.iptables;

      environment.WAG_SOCKET = socket;
      restartTriggers = [ baseConfigFile ];

      serviceConfig = {
        ExecStartPre = prepareConfig;
        ExecStart = "${lib.getExe cfg.package} start -config ${runtimeConfig}${lib.optionalString (cfg.firewall.backend != "iptables") " -noiptables"}";

        User = "root";
        Group = "wag";
        StateDirectory = "wag";
        StateDirectoryMode = "0700";
        RuntimeDirectory = "wag";
        RuntimeDirectoryMode = "0750";
        WorkingDirectory = stateDir;

        Restart = "on-failure";
        RestartSec = 10;
        RestartPreventExitStatus = 3;
        KillSignal = "SIGINT";

        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        ProtectControlGroups = true;
        ProtectKernelModules = true;
        ProtectKernelLogs = true;
        ProtectClock = true;
        ProtectHostname = true;
        LockPersonality = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
        ];
        CapabilityBoundingSet = [
          "CAP_NET_ADMIN"
          "CAP_NET_BIND_SERVICE"
          "CAP_NET_RAW"
        ]
        ++ lib.optionals (lib.elem "pam" cfg.mfa.methods) [
          "CAP_DAC_READ_SEARCH"
          "CAP_SETUID"
          "CAP_SETGID"
          "CAP_AUDIT_WRITE"
        ];
        DeviceAllow = [ "/dev/net/tun rw" ];
        DevicePolicy = "closed";
      };
    };

    systemd.services.wag-backup = mkIf cfg.backup.enable {
      description = "Back up the wag state";
      serviceConfig = {
        Type = "oneshot";
        ExecStart = backupScript;
      };
    };

    systemd.timers.wag-backup = mkIf cfg.backup.enable {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnCalendar = cfg.backup.schedule;
        Persistent = true;
        RandomizedDelaySec = "10m";
      };
    };

    systemd.services.wag-apply = {
      description = "Apply the declared wag state (users, groups, policies, settings)";
      wantedBy = [ "multi-user.target" ];
      after = [ "wag.service" ];
      requires = [ "wag.service" ];
      restartTriggers = [ desiredState ];
      partOf = [ "wag.service" ];

      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "root";
        Group = "wag";
        ExecStart = applyScript;
        PrivateTmp = true;
        ProtectHome = true;
        ProtectSystem = "strict";
        NoNewPrivileges = true;
      };
    };
  };
}
