% TSSHD(1) 
% Lonny Wong
% December 26, 2026

---
footer: tssh
header: User Commands
---

# NAME

tssh - Highly OpenSSH-compatible client with extended features

# SYNOPSIS

| **tssh** [-h] [-46AafgMNnSsTtVvXxY]
|      [-c *cipher_spec*] [-D [*bind_addr*:]*port*] [-F *configfile*]
|      [-i *identity_file*] [-J *destination*]
|      [-l *login_name*] [-L [*bind_addr*:]*port*:*host*:*hostport*]
|      [-O *ctl_cmd*] [-o *key*=*value*] [-p *port*]
|      [-R [*bind_addr*:]*port*:*host*:*hostport*] [-S *ctl_path*]
|      [-W *host:port*]
|      [*destination* [*command* [*argument* [*argument* ...]]]]

# DESCRIPTION

trzsz-ssh ( tssh ) is an ssh client designed as a drop-in replacement for the
openssh client. It aims to provide complete compatibility with openssh,
mirroring all its features, while also offering additional useful features not
found in the openssh client.

trzsz-ssh ( tssh ) with [tsshd](https://github.com/trzsz/tsshd) also supports
intermittent connectivity, allows roaming, and can be used on high-latency
links such as cellular data connections, unstable Wi-Fi, etc.

The positional arguments are:

| **destination**:   alias in ~/.ssh/config, or [user@]hostname[:port]
| **command**:  command to execute instead of a login shell
| **argument**:   command arguments separated by spaces

# OPTIONS

**-h**, **\--help**
:	show this help message and exit

**-v**
:	show short version number and exit

**-V**
:	show detailed version info and exit

**-4**
:	forces ssh to use IPv4 addresses only

**-6**
:	forces ssh to use IPv6 addresses only

**-A**
:	enable forwarding the ssh agent connection

**-a**
:	disable forwarding the ssh agent connection

**-c** *cipher_spec*
:	cipher specification for encrypting the session

**-D** [*bind_addr*:]*port*
:	dynamic port forwarding ( socks5 proxy )

**-F** *configfile*
:	an alternative per-user configuration file

**-f**
:	run as a background process, implies **-n**

**-g**
:	forwarding allows remote hosts to connect

**-i** *identity_file*
:	identity (private key) for public key auth

**-J** *destination*
:	jump hosts separated by comma characters

**-L** [*bind_addr*:]*port*:*host*:*hostport*
:	local port forwarding

**-l** *login_name*
:	the user to log in as on the remote machine

**-M**
:	enables master mode for multiplexing

**-N**
:	do not execute a remote command

**-n**
:	prevents reading from stdin

**-O** *ctl_cmd*
:	send command to a multiplex master

**-o** *key*=*value*
:	options in the format used in ~/.ssh/config, e.g.

	`tssh -o ProxyCommand="ssh proxy nc %h %p"`

**-p** *port*
:	port to connect to on the remote host

**-R** [*bind_addr*:]*port*:*host*:*hostport*
:	remote port forwarding

**-S** *ctl_path*
:	specify the control socket path

**-s**
:	request invocation of a subsystem

**-T**
:	disable pseudo-terminal allocation

**-t**
:	force pseudo-terminal allocation

**-W** *host*:*port*
:	forward stdin and stdout to host on port

**-X**
:	enables X11 forwarding

**-x**
:	disables X11 forwarding

**-Y**
:	enables trusted X11 forwarding

**\--attach**
:	[udp] attach to session (implies **\--udp**)

**\--client**
:	force trzsz run as a client on the jump server

**\--debug**
:	verbose mode for debugging, same as ssh's -vvv

**\--dns** [udp://|tcp://]*host*[:*port*]
:	custom DNS server

**\--download-path** *path*
:	[tools] the local saving path for downloading

**\--dragfile**
:	enable drag files and directories to upload

**\--enc-secret**
:	[tools] encode secret for configuration

**\--install-path** *path*
:	[tools] install path, default: `~/.local/bin/`

**\--install-trzsz**
:	[tools] install trzsz to the remote server

**\--install-tsshd**
:	[tools] install tsshd to the remote server

**\--kcp**
:	[udp] use KCP protocol for ssh over UDP

**\--list-hosts**
:	[tools] list all hosts in configuration

**\--new-host**
:	[tools] add new host to configuration

**\--quic**
:	[udp] use QUIC protocol for ssh over UDP

**\--reconnect**
:	reconnect or restart after process exits

**\--relay**
:	force trzsz run as a relay on the jump server

**\--remove-host-key**
:	remove the known_hosts entry before connecting

**\--tcp**
:	force standard TCP SSH (overrides UdpMode)

**\--tracelog**
:	enable trzsz detect trace logs for debugging

**\--trzsz-bin-path** *path*
:	[tools] trzsz binary installation package path

**\--trzsz-version** *x.x.x*
:	[tools] install the specified version of trzsz

**\--tsshd-bin-path** *path*
:	[tools] tsshd binary installation package path

**\--tsshd-path** *path*
:	[udp] tsshd absolute path on the server

**\--tsshd-port** *low*-*high*
:	[udp] port range that tsshd listens on

**\--tsshd-version** *x.x.x*
:	[tools] install the specified version of tsshd

**\--udp**
:	ssh over UDP like mosh (default: QUIC)

**\--upload-file** *path*
:	[tools] upload the local file to remote server

**\--zmodem**
:	enable zmodem lrzsz ( rz / sz ) feature

# FILES

**~/.tssh.conf**, **$XDG_CONFIG_HOME/tssh/tssh.conf**
:	config file, lore bla bla (TODO: which has prio if both?)

**~/.ssh/config**
:	**ssh** user config file (TODO: which has prio, above or this here?)

# SEE ALSO

**tsshd**(1), **ssh**(1), **ssh_config**(5), **mosh**(1)

The README.en.md and README.cn.md files distributed with tssh contains the full
documentation.
