% TSSH(1)
% Lonny Wong
% January 1, 2027

---
footer: tssh
header: User Commands
---

# NAME

tssh - Highly OpenSSH-compatible SSH client with extended features

# SYNOPSIS

**tssh** [**-h**&nbsp;|&nbsp;**\--help**] [**-46AafGgMNnsTtVvXxY**] [**-c**&nbsp;*cipher_spec*]
   [**-D**&nbsp;*bind_spec*]... [**-e**&nbsp;*escape_char*] [**-F**&nbsp;*config_file*]
   [**-i**&nbsp;*identity_file*]... [**-J**&nbsp;*destination*] [**-L**&nbsp;*forward_spec*]...
   [**-l**&nbsp;*login_name*] [**-O**&nbsp;*ctl_cmd*] [**-o**&nbsp;*key=value*]... [**-p**&nbsp;*port*]
   [**-R**&nbsp;*forward_spec*]... [**-S**&nbsp;*ctl_path*] [**-W**&nbsp;*host:port*]
   [**\--attach**] [**\--client**] [**\--debug**] [**\--debug-file**&nbsp;*path*]
   [**\--dns**&nbsp;*server*] [**\--download-path**&nbsp;*path*] [**\--dragfile**] [**\--enc-secret**]
   [**\--ex-config**&nbsp;*path*] [**\--install-path**&nbsp;*path*] [**\--install-trzsz**]
   [**\--install-tsshd**] [**\--kcp**] [**\--list-hosts**] [**\--new-host**]
   [**\--quic**] [**\--reconnect**] [**\--relay**] [**\--remove-host-key**]
   [**\--tcp**] [**\--tracelog**] [**\--trzsz-bin-path**&nbsp;*path*]
   [**\--trzsz-version**&nbsp;*version*] [**\--tsshd-bin-path**&nbsp;*path*]
   [**\--tsshd-path**&nbsp;*path*] [**\--tsshd-port**&nbsp;*port-spec*]
   [**\--tsshd-version**&nbsp;*version*] [**\--udp**] [**\--upload-file**&nbsp;*path*]...
   [**\--zmodem**] [*destination*&nbsp;[*command*&nbsp;[*argument*&nbsp;...]]]

# DESCRIPTION

**tssh** is an SSH client designed as a drop-in replacement for the OpenSSH
client. It supports common OpenSSH client options and SSH configuration, and
adds an interactive host selector, batch login, password and keyboard-interactive
authentication helpers, file transfer, and other features.

When *destination* is omitted, **tssh** opens an interactive host-selection
prompt. The prompt can search configured hosts and, in supported terminals,
select multiple hosts for batch login. A destination may be a host alias from
the SSH configuration file or `[user@]hostname[:port]`.

In addition to ordinary TCP SSH, **tssh** can use the UDP transport provided
by **tsshd**. UDP mode supports reconnection and session roaming over changing
network paths. The server must have **tsshd** installed and its UDP listening
ports must be reachable from the client.

**tssh** also integrates with **trzsz** for file transfer and with **lrzsz**
for ZMODEM transfers. These features require the corresponding tools and
configuration; see the project documentation for details.

**tssh** can also be selected as the SSH transport by **scp** and **sftp**
using their **-S** option.

The positional arguments are:

**destination**
:   Host alias from the SSH configuration file, or
    `[user@]hostname[:port]`.

**command**
:   Command to execute on the remote host instead of starting a login
    shell.

**argument**
:   Additional arguments passed to the remote command.

# OPTIONS

## OpenSSH-compatible options

**-4**
:   Force **tssh** to use IPv4 addresses only.

**-6**
:   Force **tssh** to use IPv6 addresses only.

**-A**
:   Enable forwarding of the SSH agent connection.

**-a**
:   Disable forwarding of the SSH agent connection.

**-c** *cipher_spec*
:   Select the cipher specification used to encrypt the session.

**-D** *bind_spec*
:   Set up a local dynamic application-level port forwarding. **tssh**
    acts as a SOCKS5 proxy on the local TCP port or Unix-domain socket.
    The TCP form is **[bind_addr:]port**. This option may be specified
    more than once.

**-e** *escape_char*
:   Set the console escape character. The default is **~**.

**-F** *config_file*
:   Use an alternative per-user SSH configuration file instead of the
    default. This command-line option takes precedence over **ConfigPath**
    in the tssh configuration file.

**-f**
:   Run **tssh** in the background. This option implies **-n**.

**-G**
:   Show the host configuration and exit.

**-g**
:   Allow remote hosts to connect to locally forwarded ports.

**-i** *identity_file*
:   Read the specified private key for public-key authentication. This
    option may be specified more than once.

**-J** *destination*
:   Connect to the target host through one or more jump hosts. Multiple
    jump hosts may be separated by commas.

**-L** *forward_spec*
:   Forward a local TCP port or Unix-domain socket to a destination reachable
    from the remote side. A TCP forwarding specification has the form
    **[bind_addr:]port:host:hostport**. A socket forwarding specification
    can use **[bind_addr:]port:remote_socket**,
    **local_socket:host:hostport**, or **local_socket:remote_socket**.
    Both TCP and UDP forwarding are supported. Prefix the specification
    with **udp/** (also **udp:**, **udp_**, or **udp-**) to request UDP
    forwarding; UDP forwarding requires UDP mode. See **UDP PORT
    FORWARDING**. This option may be specified more than once.

**-l** *login_name*
:   Log in to the remote machine using the specified user name.

**-M**
:   Enable master mode for connection sharing.

**-N**
:   Do not execute a remote command. This is useful for port forwarding
    and master connections.

**-n**
:   Do not read from standard input.

**-O** *ctl_cmd*
:   Send a control command to a multiplexing master. For TCP masters,
    **tssh** supports the same control commands as OpenSSH. UDP masters
    support **check**, **exit**, **stop**, **forward**, and **cancel**.

**-o** *key*=*value*
:   Set an OpenSSH configuration option or a tssh-specific configuration
    directive. OpenSSH options follow the syntax described in
    **ssh_config**(5). See **CONFIGURATION** for tssh-specific directives.
    The option argument may be separated from **-o** by a space or
    attached directly to it. Both **key=value** and **key value** formats
    are supported. Quote arguments containing spaces so the shell passes
    each configuration option as a single argument.
    This option may be specified more than once, with one configuration
    option per occurrence. For example:

    ```sh
    tssh -oUser=alice -o "Port 2222" example.org
    tssh -o ProxyCommand="ssh proxy nc %h %p" example.org
    ```

**-p** *port*
:   Connect to the remote host using the specified port.

**-R** *forward_spec*
:   Forward a remote TCP port or Unix-domain socket to a destination reachable
    from the local side. A TCP forwarding specification has the form
    **[bind_addr:]port:host:hostport**. A socket forwarding specification
    can use **[bind_addr:]port:local_socket**,
    **remote_socket:host:hostport**, or **remote_socket:local_socket**.
    Both TCP and UDP forwarding are supported. Prefix the specification
    with **udp/** (also **udp:**, **udp_**, or **udp-**) to request UDP
    forwarding; UDP forwarding requires UDP mode. See **UDP PORT
    FORWARDING**. This option may be specified more than once.

**-S** *ctl_path*
:   Specify the control socket path for connection multiplexing.

**-s**
:   Request invocation of a remote subsystem. The subsystem name must be
    specified as the remote command. This option cannot be combined with
    **-N** or **-W**.

**-T**
:   Disable pseudo-terminal allocation.

**-t**
:   Request pseudo-terminal allocation.

**-V**
:   Show detailed version information and exit.

**-v**
:   Show the short version number and exit.

**-W** *host*:*port*
:   Forward standard input and standard output to the specified host and
    port on the remote side. This is commonly used with **ProxyCommand**.
    This option sets **ClearAllForwardings** to **yes** unless
    **ClearAllForwardings** is explicitly set with **-o** on the command line.

**-X**
:   Enable untrusted X11 forwarding.

**-x**
:   Disable X11 forwarding.

**-Y**
:   Enable trusted X11 forwarding.

## tssh-specific options

**\--attach**
:   Attach to an existing UDP session. This option implies `--udp`.

**\--client**
:   Force the trzsz process on a jump host to run in client mode.

**\--debug**
:   Enable verbose debugging output, equivalent to the verbosity of
    OpenSSH **-vvv**.

**\--debug-file** *path*
:   Write debug logs to the specified file. This option also enables
    **\--debug**.

**\--dns** `[udp://|tcp://]host[:port]`
:   Use the specified DNS server instead of the system resolver. The
    default port is 53. The **udp://** or **tcp://** prefix selects the
    DNS transport. This option overrides **CustomDnsServer**.

**\--download-path** *path*
:   Set the local destination directory for files received through trzsz
    (**tsz**) or ZMODEM (**sz**).

**\--dragfile**
:   Enable dragging files and directories into the terminal to upload them
    to the remote host.

**\--enc-secret**
:   Obfuscate a secret for use in the tssh configuration. This is not
    secure encryption and must not be used as a substitute for protecting
    the configuration file and its contents.

**\--ex-config** *path*
:   Use an alternative tssh extended configuration file.

**-h**, **\--help**
:   Show help and exit.

**\--install-path** *path*
:   Set the remote installation directory used by `--install-trzsz` and
    `--install-tsshd`. The default is **~/.local/bin/**.

**\--install-trzsz**
:   Install **trzsz** on the remote host.

**\--install-tsshd**
:   Install **tsshd** on the remote host.

**\--kcp**
:   Use KCP as the transport protocol for SSH over UDP.

**\--list-hosts**
:   List hosts found in the SSH configuration.

**\--new-host**
:   Add a host to the SSH configuration using the interactive setup prompt.

**\--quic**
:   Use QUIC as the transport protocol for SSH over UDP.

**\--reconnect**
:   Restart **tssh** and reconnect after the process exits. In foreground
    mode, **tssh** prompts before restarting; in background mode, it
    restarts automatically. This option does not resume the previous SSH
    session.

**\--relay**
:   Force the trzsz process on a jump host to run in relay mode.

**\--remove-host-key**
:   Remove the matching host key entry from the user known-hosts files
    before connecting. A backup of a modified file is saved with the
    **.old** suffix.

**\--tcp**
:   Force standard TCP SSH, overriding **UdpMode** from the SSH
    configuration.

**\--tracelog**
:   Enable trace logs for trzsz detection and debugging.

**\--trzsz-bin-path** *path*
:   Use the specified local trzsz installation archive instead of
    downloading one.

**\--trzsz-version** *version*
:   Install the specified trzsz version.

**\--tsshd-bin-path** *path*
:   Use the specified local tsshd installation archive instead of
    downloading one.

**\--tsshd-path** *path*
:   Specify the path to the **tsshd** executable on the remote host. If
    this option is not set, the server searches for **tsshd** in **PATH**.

**\--tsshd-port** *port-spec*
:   Specify the UDP ports on which **tsshd** listens. The value may contain
    comma-separated port numbers and port ranges. The default range is
    **61001-61999**.

**\--tsshd-version** *version*
:   Install the specified tsshd version.

**\--udp**
:   Use SSH over UDP, in conjunction with **tsshd** on the remote host.
    QUIC is the default UDP transport protocol.

**\--upload-file** *path*
:   Upload the specified local file or directory to the remote host. This
    option may be specified more than once.

**\--zmodem**
:   Enable ZMODEM file transfer using **lrzsz** (**rz** and **sz**). The
    required **lrzsz** programs must be available on the local and remote
    hosts.

# CONFIGURATION

## SSH configuration

By default, **tssh** reads the per-user SSH configuration from
**~/.ssh/config**. On non-Windows systems, it also reads
**/etc/ssh/ssh_config** when the default per-user configuration path is used.
The user configuration takes precedence over the system configuration.

The **-F** command-line option selects an alternative per-user SSH
configuration file. The **ConfigPath** setting in the tssh configuration file
can also change this path. Standard OpenSSH configuration options can be used
in these files; see **ssh_config**(5). The built-in parser supports common
OpenSSH configuration syntax. Set **UseOpenSSHConfig** to **yes** to evaluate
the configuration with **ssh -G**, including **Match** blocks and
**Match exec**. This requires an **ssh** client that supports the **-G**
option.

`tssh` also supports tssh-specific directives in SSH configuration files.
When such a directive is placed in **~/.ssh/config** and the file must remain
compatible with OpenSSH, prefix the directive with **#!!**. OpenSSH treats the
line as a comment, while **tssh** treats it as an active tssh directive.

## tssh configuration

The tssh configuration file uses **key = value** entries. The primary path is
**$XDG_CONFIG_HOME/tssh/tssh.conf**. If **XDG_CONFIG_HOME** is not set, the
path defaults to **~/.config/tssh/tssh.conf**. The legacy **~/.tssh.conf** is
also read when it exists. If both files define the same setting, the value in
the XDG configuration file takes precedence; the legacy file supplies settings
that are not defined in the XDG file.

The following settings are supported:

**Language**
:   Select the interactive prompt language: **english** or **chinese**.

**ConfigPath**
:   Path to the per-user SSH configuration file. The default is
    **~/.ssh/config**. The **-F** command-line option takes precedence.

**ExConfigPath**
:   Path to the tssh extended configuration file. The default is
    **~/.ssh/password**. The **--ex-config** command-line option selects an
    alternative file. See **FILES** for its scope and precedence.

**UseOpenSSHConfig**
:   When set to **yes**, use **ssh -G** to evaluate the OpenSSH
    configuration, including **Match** blocks. The default is **no**.

**FuzzyHostSelection**
:   Enable fuzzy matching when selecting a host by a partial name. The
    default is **yes**.

**DefaultUploadPath**
:   Initial directory shown in the file-selection dialog for uploads. If
    unset, the last-used directory is used.

**DefaultDownloadPath**
:   Automatically save downloaded files to this directory instead of showing a
    destination dialog. If unset, the destination dialog is shown for each
    download. Do not set this globally in **tssh.conf**. If needed, configure it
    only in a matching **Host** block for a trusted host in **~/.ssh/config**
    or **~/.ssh/password**. A compromised or untrusted server could initiate
    an incoming transfer that is saved without a destination prompt; an
    existing file could also be overwritten if its name is known. Downloaded
    files are not executed automatically, but may be dangerous if they are
    later opened or run.

**AllowedAutoUploadDirs**
:   Directories from which files may be uploaded without showing a file-selection
    dialog. Paths must be absolute or start with **~/**. Multiple paths may
    be separated by spaces; quote paths that contain spaces. Do not set this
    globally in **tssh.conf**. Configure it only in a matching **Host** block
    for a trusted host, and allow access only to the directories that host
    needs. A compromised server could request files from these directories
    without an additional file-selection prompt.

**DragFileUploadCommand**
:   Default command used for drag-and-drop uploads. A per-host setting in
    the SSH configuration takes precedence over this global setting.

**ProgressColorPair**
:   Two colors used for the transfer progress-bar gradient.

**ZmodemAutoRename**
:   Automatically rename files when a name conflict occurs during ZMODEM
    transfers. The default is **no**.

**PromptThemeLayout**, **PromptThemeColors**
:   Configure the host-selection prompt layout and colors.

**PromptPageSize**
:   Number of hosts displayed on each page of the host-selection prompt.
    The default is **10**.

**PromptDefaultMode**
:   Initial mode of the host-selection prompt: **normal** or **search**.
    The default is **normal**.

**PromptDetailItems**
:   Fields displayed in the host-selection prompt. The default is
    **Alias Host Port User GroupLabels IdentityFile ProxyCommand ProxyJump
    RemoteCommand UdpMode TsshdPath**.

**PromptCursorIcon**, **PromptSelectedIcon**
:   Customize the cursor and selected-host icons in the host-selection
    prompt.

**PromptSearchPointer**
:   Set the search input cursor style. The value **pipe** displays a
    vertical bar; the default is a solid block.

**SetTerminalTitle**
:   Set the local terminal title after login. The value **yes** sets the
    title to the remote host; **rtt** also includes the connection
    round-trip time. The title is not reset when the session ends.

**CustomDnsServer**
:   Set the default DNS server. The `--dns` command-line option overrides
    this setting.

## Host-specific tssh directives

The following directives can be placed in the extended configuration file
(**~/.ssh/password** by default) or in a matching **Host** block in
**~/.ssh/config**. Prefix tssh-only directives in **~/.ssh/config** with
**#!!** so that OpenSSH treats them as comments. The extended file is not a
general-purpose OpenSSH configuration file: ordinary SSH settings such as
**HostName**, **User**, and **Port** are not read from it. The UDP forwarding
directives described in **UDP PORT FORWARDING** are also read from this file.

### Authentication secrets

**Password**, **Passphrase**, **QuestionAnswer***N*, and **TotpSecret***N*
configure passwords, private-key passphrases, keyboard-interactive answers,
and TOTP shared secrets. **OtpCommand***N* runs a local command to obtain a
one-time password. The **N** suffix is a one-based question or entry number.
These settings can also be associated with a question by using the hexadecimal
encoding of the prompt as the directive name (for example,
**otp636f64653a20** for the prompt `code: `).

- Prefix a secret key with **enc** (for example, **encPassword** or
  **encQuestionAnswer1**) to use a value generated by **\--enc-secret**. OTP
  command values can also be encrypted (for example, **encOtpCommand1**).
- Append **Command** to a supported secret key (for example,
  **PasswordCommand**) to run a local command and use its standard output as
  the secret value.
- When multiple forms are configured for the same secret, the encrypted value
  is tried first, followed by the command result and then the plain-text value.

The encoded values are obfuscation, not secure encryption; protect the
configuration files and any commands that retrieve secrets.

### Automated interactive login

**Expect** and **CtrlExpect** directives automate responses to interactive
prompts. The **CtrlExpect** family has the same directives with a **Ctrl**
prefix and is used to handle authentication prompts while a new OpenSSH
control master is logging in. This applies in non-UDP mode when
**ControlMasterBackend** is set to **openssh**. The **N** suffix is the
one-based interaction step number.

- **ExpectCount**: Number of prompt/response steps. The default is **0**
  (disabled).
- **ExpectTimeout**: Overall timeout in seconds. The default is **30**;
  **0** disables the timeout.
- **ExpectPattern***N*: Wildcard pattern to wait for at step *N*.
- **ExpectRegex***N*: Go regular expression to match raw server output at
  step *N*. If both **ExpectRegex***N* and **ExpectPattern***N* are set,
  the regular expression takes precedence.
- **ExpectSendPass***N*: Encrypted password or secret to send at step *N*.
  **tssh** sends a carriage return after the secret. If both this directive
  and **ExpectSendText***N* are set, **ExpectSendPass***N* takes precedence.
- **ExpectSendText***N*: Text to send at step *N*. The escape sequences
  `\r`, `\n`, `\t`, and `\\` represent carriage return, newline, tab,
  and a literal backslash. An unescaped `|` separates text segments and
  inserts a delay between them.
- **ExpectSendTotp***N* and **ExpectSendEncTotp***N*: Plain-text or
  encrypted TOTP secret used to generate the one-time code for step *N*.
- **ExpectSendOtp***N* and **ExpectSendEncOtp***N*: Local command or
  encrypted command used to obtain the one-time code for step *N*.
- **ExpectCaseSendText***N* and **ExpectCaseSendPass***N*: Optional
  responses to alternative prompts encountered before the main pattern at
  step *N*. Each directive may be repeated. The text form takes a prompt
  pattern followed by the response; the password form takes a prompt pattern
  followed by an encrypted secret.
- **ExpectPassSleep**: Set to **each** to pause between password characters,
  or **enter** to pause only before sending the final Enter. The default is
  **no** delay.
- **ExpectSleepMS**: Delay in milliseconds used when the password or text
  sender inserts a delay. The default is **100** milliseconds.

**ExpectRegex***N* matches the server's raw output, while **ExpectPattern***N*
matches the escaped output. Capture groups from regular-expression matches
can be referenced by subsequent **ExpectSendText***N* values: use **%1** for
a numbered capture, **%{10}** for a capture index greater than 9, or
**%{name}** for a named capture group. The tokens **%h**, **%p**, **%r**,
**%n**, **%l**, **%L**, and **%j** are also expanded in regular expressions
and send-text values; expanded values are treated as literal text in regular
expressions. Use **%%** for a literal percent sign.

### Host selection

**HideHost**
:   Set to **yes** to omit the matching host alias from the interactive
    host selector.

**GroupLabels**
:   Add one or more labels to a host for grouping and filtering in the
    interactive host selector. Labels are separated by whitespace; values
    from multiple matching configuration entries are combined.

### File transfer

**EnableTrzsz**
:   Set to **no** to disable trzsz file transfer integration.

**EnableDragFile**
:   Set to **yes** to enable drag-and-drop uploads.

**EnableZmodem**
:   Set to **yes** to enable ZMODEM (**rz**/**sz**) integration without
    specifying **\--zmodem** on the command line.

**AllowedAutoUploadDirs**
:   Directories from which files may be uploaded without a file-selection
    dialog. Paths must be absolute or start with **~/**; quote paths that
    contain spaces. Configure this only for trusted hosts and only for the
    directories each host needs. A compromised server may request files
    from these directories without an additional selection prompt.

**DragFileUploadCommand**
:   Command used for drag-and-drop uploads. A host-specific value overrides
    the global **DragFileUploadCommand** in **tssh.conf**.

**DefaultUploadPath** and **DefaultDownloadPath**
:   Set the initial upload directory and automatic download destination.
    Configure **DefaultDownloadPath** only for trusted hosts; see
    **tssh configuration** above for its security implications.

**ZmodemAutoRename**
:   Set to **yes** to automatically rename incoming ZMODEM files when a
    file with the same name already exists. The default is **no**.

### Waypipe

**EnableWaypipe**
:   Set to **yes** to enable automatic Wayland forwarding through
    **waypipe**.

**WaypipeClientPath**, **WaypipeServerPath**
:   Paths to the local and remote **waypipe** executables. If unset,
    **waypipe** is searched for in **PATH** on the corresponding host.

**WaypipeClientOption**, **WaypipeServerOption**
:   Additional options passed to the local and remote **waypipe** processes.
    Do not specify options that select the socket, login shell, display,
    client, or server mode; **tssh** supplies those itself.

### Other

**ConsoleEscapeTime**
:   Number of seconds within which the **~** escape character must be
    entered after pressing Enter to open the tssh console. The default is
    **1** second; set to **0** to disable the console shortcut.

**ControlMasterBackend**
:   Select the program that provides a newly created control master in
    non-UDP mode. The default is **tssh**. Set this directive to **openssh**
    to use a separate OpenSSH process. This setting affects only newly
    created masters and does not replace an existing master.

**DnsSrvName**
:   Resolve the specified DNS SRV name to obtain the connection hostname
    and port. The SRV lookup uses the SSH service record `_ssh._tcp`.

**EnableOSC52**
:   Set to **yes** to allow remote applications to update the local
    clipboard using OSC 52 escape sequences.

**ServerAliveAlways**
:   Set to **yes** to send a keep-alive request at every
    **ServerAliveInterval**, even when data has recently been received from
    the server. By default, keep-alives follow the standard OpenSSH behavior
    and are sent only after a period with no received data.

# UDP MODE

UDP mode uses **tsshd** on the remote host. Enable it with `--udp`,
`--quic`, `--kcp`, or the **UdpMode** SSH configuration directive.
**UdpMode** accepts **no**, **yes**, **QUIC**, or **KCP**. **no** is the
default; **yes** selects QUIC. `--udp` also selects QUIC unless
`--kcp` or `--quic` is specified. Use `--tcp` to force a normal TCP
SSH connection even when **UdpMode** is enabled in the SSH configuration.

To start a UDP session, **tssh** first connects over SSH and starts a separate
**tsshd** process for the session. **tsshd** listens on an available UDP port
from the configured range and sends the connection details to **tssh** over
the SSH channel. The SSH connection is then closed and the interactive
session runs over UDP. The remote host must have **tsshd** installed, and the
selected UDP port must be reachable from the client.

The following SSH configuration directives control UDP mode. They can be
placed in **~/.ssh/config** (prefix them with **#!!** to keep the file
compatible with OpenSSH) or in the extended configuration file described in
**FILES**.

**TsshdPort**
:   UDP port numbers or ranges from which **tsshd** selects a listening
    port. The default is **61001-61999**. Multiple ports and ranges can be
    separated by commas, for example **6022,7022,8010-8020**. The
    **\--tsshd-port** option overrides this setting. **UdpPort** is
    recognized as a backward-compatible alias when **TsshdPort** is unset.

**TsshdPath**
:   Path to the remote **tsshd** executable. If unset, **tsshd** is searched
    for in the remote **PATH**. The `--tsshd-path` option overrides this
    setting.

**UdpAliveTimeout**
:   Maximum disconnection duration before both **tssh** and **tsshd** exit
    and the session can no longer be reconnected. The default is **1w3d**
    (10 days). Values may use **w**, **d**, **h**, **m**, and **s** units
    for weeks, days, hours, minutes, and seconds.

**UdpHeartbeatTimeout**
:   Disconnection duration before **tssh** starts trying to reconnect
    through a new network path. The default is **3** seconds.

**UdpReconnectTimeout**
:   Disconnection duration before **tssh** displays a connection-lost
    notification. The default is **15** seconds.

**UdpReconnectExitKey**
:   Shortcut used to exit or detach while waiting for reconnection. It
    accepts **none**, **ctrl+** followed by a letter, or **^** followed by
    a letter. The default is **^d** (Ctrl+D).

**ShowNotificationOnTop**, **ShowFullNotifications**
:   Control the placement and detail of connection-loss notifications.
    Both default to **yes**.

**UdpProxyMode**
:   Transport used by the UDP proxy. The default is **UDP**. Set it to
    **TCP** when UDP traffic is blocked; this may increase latency.

**UdpMTU**
:   Maximum transmission unit for UDP packets. The default is **1400**.

**UdpSessionAttach**
:   Allow attaching to an existing session. The default is **no**. When
    enabled, the current session is also made attachable.

**UdpSessionName**
:   Name used to find or create a session when session attachment is
    enabled or `--attach` is specified.

**UdpCompression**
:   Compression for UDP session output. The default is **zstd** when the
    server supports it. Set to **none** to disable compression.

Use `--attach` to request attachment to a UDP session. It implies
`--udp`. When **UdpSessionAttach** is enabled, the current session is also
made attachable for later logins. **UdpSessionName** selects the session name:
if a session with that name exists, **tssh** attaches to it; otherwise, a new
session with that name is created.

# CONNECTION MULTIPLEXING

Connection multiplexing allows multiple sessions to share a master connection.
Use **-M** and **-S** to start a master explicitly, or configure
**ControlMaster auto** and **ControlPath** in the SSH configuration to create
and reuse a master automatically. The transport mode used when creating a
new master determines whether it is a UDP or non-UDP master. UDP masters are
provided by **tssh**. For newly created non-UDP masters,
**ControlMasterBackend** determines whether **tssh** or OpenSSH provides
the master. Configure **ControlPersist** to keep the master running after
the initial client exits, allowing subsequent connections to reuse it.

## UDP multiplexing

In UDP mode, **tssh** provides its own connection multiplexing. Use **-M** and
**-S** to start a master explicitly, or configure **ControlMaster auto** and
**ControlPath** to create a master on the first login and reuse it for later
connections.

When a **tssh** client creates a master on its first login in UDP mode,
either explicitly with **-M** or automatically through **ControlMaster auto**
and **ControlPath**, it establishes an SSH connection and starts one **tsshd**
process on the destination host. The master then handles subsequent **tssh**
and OpenSSH clients, including **ssh**, **scp**, and **rsync**, that use the same
**ControlPath**.
These clients share that **tsshd** process and UDP connection, so they do not
need another SSH login or another **tsshd** process. Passenger mode is used by
default: clients pass the file descriptors needed for each session to the
master, which handles the session. OpenSSH clients can also use the features
of **tssh**'s UDP mode through this master.

If the **ControlPath** is already occupied by an OpenSSH master, a UDP-mode
**tssh** client can reuse the OpenSSH master's SSH connection to start
**tsshd** on the remote host. However, the OpenSSH master does not manage or
share that **tsshd** process or its UDP connection. Each UDP-mode **tssh**
session starts its own **tsshd** process and uses its own UDP connection.

If the **ControlPath** is already occupied by a **tssh** master created by a
login in non-UDP mode, a UDP-mode **tssh** client can reuse that master's SSH
connection to start **tsshd** on the remote host. However, the existing master
does not become a UDP master and does not manage or share that **tsshd**
process or its UDP connection. Each UDP-mode **tssh** session starts its own
**tsshd** process and uses its own UDP connection.

When a UDP-mode session reuses a non-UDP master through a jump host, whether
an OpenSSH master or a **tssh** master created in non-UDP mode, **tssh** starts
an additional **tsshd** process on the jump host to forward UDP traffic to the
destination host. This additional process is not needed when the session
reuses a UDP-mode **tssh** master.

For example, start a UDP master and use it from both **tssh** and OpenSSH:

```sh
tssh --udp -M -S ~/.ssh/ctl-%C host
tssh -S ~/.ssh/ctl-%C host
ssh -S ~/.ssh/ctl-%C host
tssh -O check -S ~/.ssh/ctl-%C host
```

## TCP multiplexing

When a new master is needed for a TCP connection and the **ControlPath**
is not already in use, **tssh** provides the master by default unless
**ControlMasterBackend** is set to **openssh**. Subsequent **tssh** and OpenSSH
clients can reuse the connection through the same **ControlPath**. The **tssh**
master creates sessions and handles the tssh-specific features it supports
within the master process, so both **tssh** and OpenSSH clients can use those
features through the shared master.

If the **ControlPath** is already occupied by an OpenSSH master, **tssh**
reuses its existing SSH connection without performing another SSH login. For
sessions that do not use tssh-specific features, **tssh** uses Passenger mode
and lets the OpenSSH master handle the session. For sessions that use
tssh-specific features, such as trzsz file transfer, **tssh** uses Proxy
mode: the OpenSSH master provides the SSH transport channel, while the **tssh**
client establishes and handles the session itself.

To use OpenSSH instead of **tssh** for a newly created master, set
**ControlMasterBackend** to **openssh** in non-UDP mode. **tssh** then starts
a separate OpenSSH process as the master. The resulting master can be used
like an existing OpenSSH master. **ControlMasterBackend** affects only newly
created masters and does not replace an existing master.

# UDP PORT FORWARDING

UDP port forwarding is available only when **tssh** is running in UDP mode.
The **-L** and **-R** command-line options accept UDP forwarding specifications
with a **udp/** prefix; the slash may also be written as **udp:**, **udp_**, or
**udp-**. For example:

    tssh --udp -L udp/127.0.0.1:9000:127.0.0.1:9001 host
    tssh --udp -R udp/127.0.0.1:9000:127.0.0.1:9001 host

The corresponding configuration directives are **UdpLocalForward** and
**UdpRemoteForward**. The supported local-forward forms are:

    UdpLocalForward [bind_address:]port host:hostport
    UdpLocalForward [bind_address:]port /remote_socket
    UdpLocalForward /local_socket host:hostport
    UdpLocalForward /local_socket /remote_socket

The supported remote-forward forms are:

    UdpRemoteForward [bind_address:]port host:hostport
    UdpRemoteForward [bind_address:]port /local_socket
    UdpRemoteForward /remote_socket host:hostport
    UdpRemoteForward /remote_socket /local_socket

**ForwardUdpTimeout** controls the idle timeout for a UDP forwarding session
and defaults to **5 minutes**.

# FILES

**$XDG_CONFIG_HOME/tssh/tssh.conf**
:   Main tssh configuration file. If **XDG_CONFIG_HOME** is unset, the
    default path is **~/.config/tssh/tssh.conf**. It is loaded before the
    legacy configuration file.

**~/.tssh.conf**
:   Legacy tssh configuration file. It is also loaded when present, but
    settings defined in the XDG configuration file take precedence.

**~/.ssh/config**
:   Default per-user SSH configuration file. Its path can be changed with
    **ConfigPath** or **-F**. It can contain both OpenSSH options and
    tssh-specific directives.

**~/.ssh/password**
:   Default tssh extended configuration file, configurable with
    **ExConfigPath** or **--ex-config**. This file is not a general-purpose
    OpenSSH configuration file; ordinary SSH settings such as **HostName**,
    **User**, and **Port** are not read from it. Tssh-specific directives
    may also be placed in **~/.ssh/config** (prefix them with **#!!** to
    keep the file compatible with OpenSSH). For a single-value tssh
    directive defined in more than one file, the value in this file takes
    precedence over the per-user SSH configuration file and the system SSH
    configuration file. Multi-value directives may collect values from
    more than one configuration source. Where supported, a command-line
    option or **-o** value can override a configured value.

**/etc/ssh/ssh_config**
:   System-wide SSH configuration file. It is read on non-Windows systems
    when the default per-user SSH configuration path is used.

**~/.ssh/known_hosts**, **~/.ssh/known_hosts2**
:   Default per-user files containing trusted remote host keys. The paths
    can be changed with **UserKnownHostsFile**.

**/etc/ssh/ssh_known_hosts**, **/etc/ssh/ssh_known_hosts2**
:   Default system-wide files containing trusted remote host keys. The
    paths can be changed with **GlobalKnownHostsFile**.

# ENVIRONMENT

**XDG_CONFIG_HOME**
:   Base directory for the XDG tssh configuration file. When unset,
    **~/.config** is used.

# EXAMPLES

Connect to a host alias from **~/.ssh/config**:

    tssh example

Connect to a host using a non-default port and user name:

    tssh -p 2222 -l alice example.org

Connect through a jump host:

    tssh -J bastion example.org

Connect using QUIC over UDP:

    tssh --udp example.org

Upload a local file to the remote host using the remote **trz** command:

    tssh --upload-file ./report.txt example.org '~/.local/bin/trz -d /tmp/'

Download files from the remote host using **tsz**:

    tssh -t --client --download-path /tmp/ example.org 'tsz -d /path/to/file'

# SEE ALSO

**ssh**(1), **ssh_config**(5), **ssh-keygen**(1), **scp**(1), **sftp**(1),
**mosh**(1), **tsshd**(1)

The full documentation is available in **README.en.md** and **README.cn.md**
in the source repository, and at
<https://trzsz.github.io/tssh>.
