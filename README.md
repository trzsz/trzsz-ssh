## trzsz-ssh(tssh): Highly OpenSSH-compatible client with extended features


[![MIT License](https://img.shields.io/badge/license-MIT-green.svg?style=flat)](https://choosealicense.com/licenses/mit/)
[![GitHub Release](https://img.shields.io/github/v/release/trzsz/trzsz-ssh)](https://github.com/trzsz/trzsz-ssh/releases)
[![WebSite](https://img.shields.io/badge/WebSite-https%3A%2F%2Ftrzsz.github.io%2Ftssh-blue?style=flat)](https://trzsz.github.io/tssh)
[![中文文档](https://img.shields.io/badge/%E4%B8%AD%E6%96%87%E6%96%87%E6%A1%A3-https%3A%2F%2Ftrzsz.github.io%2Fcn%2Ftssh-blue?style=flat)](https://trzsz.github.io/cn/tssh)

trzsz-ssh ( tssh ) is an ssh client designed as a drop-in replacement for the openssh client. It aims to provide complete compatibility with openssh, mirroring all its features, while also offering additional useful features not found in the openssh client.

trzsz-ssh ( tssh ) with [tsshd](https://github.com/trzsz/tsshd) also supports intermittent connectivity, allows roaming, and can be used on high-latency links such as cellular data connections, unstable Wi-Fi, etc.

### Basic Features

trzsz-ssh ( tssh ) works exactly like the openssh client. The following common features have been implemented:

|    Features    |                                  <br /> Support Options <br /><img src="https://github.com/fake-image.png" width="800" height="0" />                                  |
| :------------: | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------: |
|   Pseudo TTY   |                                                                        `-t` `-T` `RequestTTY`                                                                         |
|   Algorithms   |                                                                    `-c` `Ciphers` `KexAlgorithms`                                                                     |
|   SSH Proxy    |                                                                 `-J` `-W` `ProxyJump` `ProxyCommand`                                                                  |
|    Network     |                                                              `-4` `-6` `AddressFamily` `ConnectTimeout`                                                               |
|    Command     |                                                       `-s` `RemoteCommand` `LocalCommand` `PermitLocalCommand`                                                        |
|  Multiplexing  |                                                     `-M` `-S` `-O` `ControlMaster` `ControlPath` `ControlPersist`                                                     |
|   SSH Agent    |                                               `-a` `-A` `ForwardAgent` `IdentityAgent` `IdentitiesOnly` `SSH_AUTH_SOCK`                                               |
|  X11 Forward   |                                          `-x` `-X` `-Y` `ForwardX11` `ForwardX11Trusted` `ForwardX11Timeout` `XAuthLocation`                                          |
|  Basic Login   |                                   `-l` `-p` `-i` `-F` `HostName` `Port` `User` `IdentityFile` `CertificateFile` `SendEnv` `SetEnv`                                    |
|  Canonicalize  |                                      `CanonicalizeHostname` `CanonicalDomains` `CanonicalizeMaxDots` `CanonicalizeFallbackLocal`                                      |
| Authentication |                                 `PubkeyAuthentication` `PasswordAuthentication` `KbdInteractiveAuthentication` `GSSAPIAuthentication`                                 |
|  Known Hosts   |                                `UserKnownHostsFile` `GlobalKnownHostsFile` `StrictHostKeyChecking` `VerifyHostKeyDNS` `HashKnownHosts`                                |
|  Port Forward  | `-g` `-f` `-N` `-n` `-L` `-R` `-D` `LocalForward` `RemoteForward` `DynamicForward` `GatewayPorts` `ClearAllForwardings` `StreamLocalBindUnlink` `StreamLocalBindMask` |
|     Others     |                                                                        `-e` `-G` `EscapeChar`                                                                         |

### Extra Features

trzsz-ssh ( tssh ) offers additional useful features:

|                             English                             |                                        中文                                         |
| :-------------------------------------------------------------: | :---------------------------------------------------------------------------------: |
|            [Login Prompt](README.en.md#login-prompt)            |            [登录界面](README.cn.md#%E7%99%BB%E5%BD%95%E7%95%8C%E9%9D%A2)            |
|            [Custom Theme](README.en.md#custom-theme)            |            [主题风格](README.cn.md#%E4%B8%BB%E9%A2%98%E9%A3%8E%E6%A0%BC)            |
|        [Trzsz ( trz / tsz )](README.en.md#support-trzsz)        |                [支持 trz tsz](README.cn.md#%E6%94%AF%E6%8C%81-trzsz)                |
|        [Zmodem ( rz / sz )](README.en.md#support-zmodem)        |                [支持 rz sz](README.cn.md#%E6%94%AF%E6%8C%81-zmodem)                 |
|        [Support scp sftp](README.en.md#support-scp-sftp)        |              [支持 scp sftp](README.cn.md#%E6%94%AF%E6%8C%81-scp-sftp)              |
|             [Batch Login](README.en.md#batch-login)             |            [批量登录](README.cn.md#%E6%89%B9%E9%87%8F%E7%99%BB%E5%BD%95)            |
|            [Group Labels](README.en.md#group-labels)            |            [分组标签](README.cn.md#%E5%88%86%E7%BB%84%E6%A0%87%E7%AD%BE)            |
|   [Automated Interaction](README.en.md#automated-interaction)   |            [自动交互](README.cn.md#%E8%87%AA%E5%8A%A8%E4%BA%A4%E4%BA%92)            |
|       [Remember Password](README.en.md#remember-password)       |            [记住密码](README.cn.md#%E8%AE%B0%E4%BD%8F%E5%AF%86%E7%A0%81)            |
|    [Custom Configuration](README.en.md#custom-configuration)    |            [个性配置](README.cn.md#%E4%B8%AA%E6%80%A7%E9%85%8D%E7%BD%AE)            |
|      [Comments of Config](README.en.md#comments-of-config)      |            [配置注释](README.cn.md#%E9%85%8D%E7%BD%AE%E6%B3%A8%E9%87%8A)            |
|     [Wayland Integration](README.en.md#wayland-integration)     |               [Wayland 集成](README.cn.md#wayland-%E9%9B%86%E6%88%90)               |
|   [Clipboard Integration](README.en.md#clipboard-integration)   |      [剪贴板集成](README.cn.md#%E5%89%AA%E8%B4%B4%E6%9D%BF%E9%9B%86%E6%88%90)       |
|             [SSH Console](README.en.md#ssh-console)             |             [SSH 控制台](README.cn.md#ssh-%E6%8E%A7%E5%88%B6%E5%8F%B0)              |
|          [Other Features](README.en.md#other-features)          |            [其他功能](README.cn.md#%E5%85%B6%E4%BB%96%E5%8A%9F%E8%83%BD)            |
|          [Reconnect Mode](README.en.md#reconnect-mode)          |            [重连模式](README.cn.md#%E9%87%8D%E8%BF%9E%E6%A8%A1%E5%BC%8F)            |
|           [UDP Mode ( mosh )](README.en.md#udp-mode)            |              [UDP 模式 ( mosh )](README.cn.md#udp-%E6%A8%A1%E5%BC%8F)               |
|     [UDP Port Forwarding](README.en.md#udp-port-forwarding)     |        [UDP 端口转发](README.cn.md#udp-%E7%AB%AF%E5%8F%A3%E8%BD%AC%E5%8F%91)        |
| [Connection Multiplexing](README.en.md#connection-multiplexing) | [连接多路复用](README.cn.md#%E8%BF%9E%E6%8E%A5%E5%A4%9A%E8%B7%AF%E5%A4%8D%E7%94%A8) |

### Installation

> 💡 **Note**: The package is named `trzsz-ssh` in Homebrew, while it’s usually named `tssh` elsewhere.

- Install with scoop / winget / choco on Windows

  <details><summary><code>scoop install tssh</code> / <code>winget install tssh</code> / <code>choco install tssh</code></summary>

  ```sh
  scoop install tssh
  ```

  ```sh
  winget install tssh
  ```

  ```sh
  choco install tssh
  ```

  </details>

- Install with Homebrew on MacOS

  <details><summary><code>brew install trzsz-ssh</code></summary>

  ```sh
  brew install trzsz-ssh
  ```

  </details>

- Install with apt on Ubuntu

  <details><summary><code>sudo apt install tssh</code></summary>

  ```sh
  sudo apt update && sudo apt install software-properties-common
  sudo add-apt-repository ppa:trzsz/ppa && sudo apt update

  sudo apt install tssh
  ```

  </details>

- Install with apt on Debian

  <details><summary><code>sudo apt install tssh</code></summary>

  ```sh
  sudo apt install curl gpg
  curl -s 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x7074ce75da7cc691c1ae1a7c7e51d1ad956055ca' \
    | gpg --dearmor -o /usr/share/keyrings/trzsz.gpg
  echo 'deb [signed-by=/usr/share/keyrings/trzsz.gpg] https://ppa.launchpadcontent.net/trzsz/ppa/ubuntu jammy main' \
    | sudo tee /etc/apt/sources.list.d/trzsz.list
  sudo apt update

  sudo apt install tssh
  ```

  </details>

- Install with dnf on Fedora / CentOS / RHEL

  <details><summary><code>sudo dnf install tssh</code></summary>

  ```sh
  sudo dnf copr enable @trzsz/trzsz
  sudo dnf install tssh
  ```

  </details>

- Install with yum on Legacy CentOS / RHEL

  <details><summary><code>sudo yum install tssh</code></summary>

  - Install with [gemfury](https://gemfury.com/) repository.

    ```sh
    echo '[trzsz]
    name=Trzsz Repo
    baseurl=https://yum.fury.io/trzsz/
    enabled=1
    gpgcheck=0' | sudo tee /etc/yum.repos.d/trzsz.repo

    sudo yum install tssh
    ```

  - Install with [wlnmp](https://www.wlnmp.com/install) repository. It's not necessary to configure the epel repository for tssh.

    ```sh
    curl -fsSL "https://sh.wlnmp.com/wlnmp.sh" | bash

    sudo yum install tssh
    ```

  </details>

- Install with yay on ArchLinux

  <details><summary><code>yay -S tssh</code></summary>

  ```sh
  yay -Syu
  yay -S tssh
  ```

  </details>

- Install with Chromebrew on ChromeOS

  <details><summary><code>crew install tssh</code></summary>

  ```sh
  crew install tssh
  ```

  </details>

- Install with pixi / conda / mamba from [conda-forge](https://github.com/conda-forge/tssh-feedstock)

  <details><summary><code>pixi global install tssh</code> / <code>conda install tssh</code> / <code>mamba install tssh</code></summary>

  ```sh
  pixi global install tssh
  ```

  ```sh
  conda install -c conda-forge tssh
  ```

  ```sh
  mamba install -c conda-forge tssh
  ```

  </details>

- Install with Go ( Requires go 1.26 or later )

  <details><summary><code>go install github.com/trzsz/trzsz-ssh/cmd/tssh@latest</code></summary>

  ```sh
  # latest release
  go install github.com/trzsz/trzsz-ssh/cmd/tssh@latest

  # latest development version (main branch)
  go install github.com/trzsz/trzsz-ssh/cmd/tssh@main
  ```

  The binaries are usually located in ~/go/bin/ ( C:\Users\your_name\go\bin\ on Windows ).

  </details>

- Build from source ( Requires go 1.26 or later )

  <details><summary><code>sudo make install</code></summary>

  ```sh
  git clone --depth 1 https://github.com/trzsz/trzsz-ssh.git
  cd trzsz-ssh
  make
  sudo make install
  ```

  </details>

- Download from the [GitHub Releases](https://github.com/trzsz/trzsz-ssh/releases) (or [Pre-Release](https://github.com/trzsz/trzsz-ssh/releases/tag/dev)) and install locally

  <details><summary><code>download and install locally</code></summary>

  ```sh
  sudo apt install /tmp/tssh_*.deb

  sudo dpkg -i /tmp/tssh_*.deb

  sudo dnf install /tmp/tssh_*.rpm

  sudo yum install /tmp/tssh_*.rpm

  sudo rpm -i /tmp/tssh_*.rpm

  tar zxvf tssh_*.tar.gz && sudo cp tssh_*/tssh /usr/bin/
  ```

  </details>

### Development

The `github.com/trzsz/trzsz-ssh/tssh` can be used as a library, for example:

```go
package main

import (
	"log"
	"os"

	"github.com/trzsz/trzsz-ssh/tssh"
)

func main() {
	// Example 1: execute command on remote server
	client, err := tssh.SshLogin(&tssh.SshArgs{Destination: "root@192.168.0.1"})
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		log.Fatal(err)
	}
	defer session.Close()
	output, err := session.CombinedOutput("whoami")
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("I'm %s", string(output))

	// Example 2: run the tssh program
	code := tssh.TsshMain([]string{"-t", "root@192.168.0.1", "bash -l"})
	os.Exit(code)
}
```

### Contributing

Welcome and thank you for considering contributing. We appreciate all forms of support, from coding and testing to documentation and CI/CD improvements.

- Fork and clone the repository `https://github.com/trzsz/trzsz-ssh.git`.

- Make your changes just ensure that the unit tests `go test ./tssh` pass.

- Build the binary `go build -o ./bin/ ./cmd/tssh` and test it `./bin/tssh`.

- Once you are happy with your changes, please submit a pull request.

### Screenshot

![tsshd attach](https://trzsz.github.io/images/tsshd_attach.gif)

![tssh tiny](https://trzsz.github.io/images/tssh_tiny.gif)

![tssh simple](https://trzsz.github.io/images/tssh_simple.gif)

![tssh table](https://trzsz.github.io/images/tssh_table.gif)

![tssh trzsz](https://trzsz.github.io/images/tssh_trzsz.gif)

![tssh batch](https://trzsz.github.io/images/tssh_batch.gif)

### Contact

Feel free to email the author <lonnywong@qq.com>, or create an [issue](https://github.com/trzsz/trzsz-ssh/issues). Welcome to join the QQ group: 318578930.

### Sponsor

[❤️ Sponsor trzsz ❤️](https://github.com/trzsz), buy the author a drink 🍺 ? Thank you for your support!
