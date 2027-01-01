## trzsz-ssh(tssh): Highly OpenSSH-compatible SSH client with extended features

[![MIT License](https://img.shields.io/badge/license-MIT-green.svg?style=flat)](https://choosealicense.com/licenses/mit/)
[![GitHub Release](https://img.shields.io/github/v/release/trzsz/trzsz-ssh)](https://github.com/trzsz/trzsz-ssh/releases)
[![WebSite](https://img.shields.io/badge/WebSite-https%3A%2F%2Ftrzsz.github.io%2Ftssh-blue?style=flat)](https://trzsz.github.io/tssh)
[![中文文档](https://img.shields.io/badge/%E4%B8%AD%E6%96%87%E6%96%87%E6%A1%A3-https%3A%2F%2Ftrzsz.github.io%2Fcn%2Ftssh-blue?style=flat)](https://trzsz.github.io/cn/tssh)

trzsz-ssh ( tssh ) is an ssh client designed as a drop-in replacement for the openssh client. It aims to provide complete compatibility with openssh, mirroring all its features, while also offering additional useful features not found in the openssh client.

trzsz-ssh ( tssh ) with [tsshd](https://github.com/trzsz/tsshd) also supports intermittent connectivity, allows roaming, and can be used on high-latency links such as cellular data connections, unstable Wi-Fi, etc.

### Why to do

- `tssh` login prompt supports searching and selecting the servers to log in to, if you can't remember them.

- `tssh` has built-in support for [trzsz](https://trzsz.github.io/) ( trz / tsz ), no longer need to open a new session to transfer files.

- `tssh` supports multiple selection and batch login, and supports executing the preset remote command.

- `tssh` supports remember password, supports automated interaction, improving your login efficiency.

- `tssh` instead of `trzsz ssh` on Windows, solves the issue of slow upload speed of `trz` on Windows.

- `tssh` with [tsshd](https://github.com/trzsz/tsshd) are similar to mosh, solved some of mosh's issues, such as SSH forwarding and ProxyJump.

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
  brew update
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

### Login Prompt

- Before use, you need to configure `~/.ssh/config` (for Windows, it is `C:\Users\xxx\.ssh\config`, replace `xxx` with your username).

- For how to configure `~/.ssh/config`, please refer to the documentation of [openssh](https://manpages.debian.org/bookworm/openssh-client/ssh_config.5.en.html). The built-in parser supports `Match all` and a standalone `Match host`; other criteria, combined criteria, and `Match exec` require `UseOpenSSHConfig` to be enabled (see configuration below).

- Running `tssh` without arguments will open the login prompt. If there are arguments except destination will also open the login prompt.

- If the destination is part of the aliases in `~/.ssh/config`, and can't completely match an alias, the login prompt will also be opened.

- If `#!! HideHost yes` is configured, or the alias contains `*` or `?` wildcard characters, it will not be displayed in the login prompt.

- `tssh` supports shortcuts, supports search, and supports multi-selection when used in `tmux`, `iTerm2`, and `Windows Terminal`, etc.

  | Action    | Global shortcuts                | Non search shortcuts | Shortcuts description      |
  | --------- | ------------------------------- | -------------------- | -------------------------- |
  | Confirm   | Enter                           |                      | Confirm and login          |
  | Quit/Exit | Ctrl+C Ctrl+Q                   | q Q                  | Cancel and quit            |
  | Move Prev | Ctrl+K Shift+Tab ↑              | k K                  | Move cursor up             |
  | Move Next | Ctrl+J Tab ↓                    | j J                  | Move cursor down           |
  | Page Up   | Ctrl+H Ctrl+U Ctrl+B PageUp ←   | h H u U b B          | Page up                    |
  | Page Down | Ctrl+L Ctrl+D Ctrl+F PageDown → | l L d D f F          | Page down                  |
  | Goto Home | Home                            | g                    | Go to the first item       |
  | Goto End  | End                             | G                    | Go to the last item        |
  | EraseKeys | Ctrl+E                          | e E                  | Erase search keywords      |
  | TglSearch | /                               |                      | Toggle search function     |
  | Tgl Help  | ?                               |                      | Toggle help information    |
  | TglSelect | Ctrl+X Ctrl+Space Alt+Space     | Space x X            | Toggle selection           |
  | SelectAll | Ctrl+A                          | a A                  | Select all current items   |
  | SelectOpp | Ctrl+O                          | o O                  | Select the opposite items  |
  | Open Wins | Ctrl+W                          | w W                  | Batch login in new windows |
  | Open Tabs | Ctrl+T                          | t T                  | Batch login in new tabs    |
  | Open Pane | Ctrl+P                          | p P                  | Batch login in new panes   |

### Custom Theme

- `tssh` supports a few themes. Choose one by setting `PromptThemeLayout` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ). Welcome to create more and better themes together.

- Each theme supports custom colors. Just configure the `PromptThemeColors` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ) to override the default colors as you prefer.

- Please [❤️vote❤️](https://github.com/trzsz/trzsz-ssh/issues/75) for your favorite theme. The theme with the highest number of votes will be set as the default theme in the next version.

#### tiny theme

- Configure `PromptThemeLayout = tiny` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ) to choose `tiny theme`.
  ![tssh tiny](https://trzsz.github.io/images/tssh_tiny.gif)

- Configure `PromptThemeColors` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ) and configure it in one line. `tiny theme` supports the following color items:

  <details><summary><code>tiny theme colors and default values:</code></summary>

  ```json
  {
    "help_tips": "faint",
    "shortcuts": "faint",
    "label_icon": "blue",
    "label_text": "default",
    "cursor_icon": "green|bold",
    "active_selected": "green|bold",
    "active_alias": "cyan|bold",
    "active_host": "magenta|bold",
    "active_group": "blue|bold",
    "inactive_selected": "green|bold",
    "inactive_alias": "cyan",
    "inactive_host": "magenta",
    "inactive_group": "blue",
    "details_title": "default",
    "details_name": "faint",
    "details_value": "default"
  }
  ```

  </details>

  <details><summary><code>tiny theme color enumerations which can be concatenated with `|`:</code></summary>

  ```
  default
  black
  red
  green
  yellow
  blue
  magenta
  cyan
  white
  bgBlack
  bgRed
  bgGreen
  bgYellow
  bgBlue
  bgMagenta
  bgCyan
  bgWhite
  bold
  faint
  italic
  underline
  ```

  </details>

#### simple theme

- Configure `PromptThemeLayout = simple` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ) to choose `simple theme`.
  ![tssh simple](https://trzsz.github.io/images/tssh_simple.gif)

- The custom colors and default values of `simple theme` are exactly the same as the `tiny theme`.

#### table theme

- Configure `PromptThemeLayout = table` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ) to choose `table theme`.
  ![tssh table](https://trzsz.github.io/images/tssh_table.gif)

- Configure `PromptThemeColors` in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ) and configure it in one line. `table theme` supports the following color items:

  <details><summary><code>table theme colors and default values:</code></summary>

  ```json
  {
    "help_tips": "faint",
    "shortcuts": "faint",
    "table_header": "10",
    "default_alias": "6",
    "default_host": "5",
    "default_group": "4",
    "selected_icon": "2",
    "selected_alias": "14",
    "selected_host": "13",
    "selected_group": "12",
    "default_border": "8",
    "selected_border": "10",
    "details_name": "4",
    "details_value": "3",
    "details_border": "8"
  }
  ```

  </details>

- For supported color enumerations, please refer to [lipgloss](https://github.com/charmbracelet/lipgloss#colors), except `help_tips` and `shortcuts` are the same as the `tiny theme`.

### Support trzsz

- [trzsz](https://trzsz.github.io/) needs to be installed on the server to use `trz / tsz` for uploading and downloading files. Choose either the [Go version](https://trzsz.github.io/go) ( ⭐ Recommended ), [Py version](https://trzsz.github.io/), or [Js version](https://trzsz.github.io/js).

- In the `~/.ssh/config` or `ExConfigPath` configuration file, configure `EnableDragFile` to `yes` to enable the drag and drop to upload feature.

  ```
  Host *
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    EnableDragFile yes
  ```

- If you want to overwrite the existing files when dragging files to upload, configure `DragFileUploadCommand` to `trz -y`:

  ```
  Host xxx
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    DragFileUploadCommand trz -y
  ```

- If you want to temporarily enable the drag and drop to upload feature, use `tssh --dragfile` to log in.

- In the `~/.ssh/config` or `ExConfigPath` configuration file, configure `EnableTrzsz` to `no` to disable the trzsz and zmodem feature.

  ```
  Host no_trzsz_nor_zmodem
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    EnableTrzsz no
  ```

- You can use the `--upload-file` argument to specify file or directory to upload directly in the command line, and you can specify the `trz` upload command arguments and save path after the server, such as:

  ```sh
  tssh --upload-file /path/to/file1 --upload-file /path/to/dir2 xxx_server '~/.local/bin/trz -d /tmp/'
  ```

- You can use `tsz` in the command line to directly download files and directories to your local computer. You can also use the `--download-path` argument to specify the path for local saving, such as:

  ```sh
  tssh -t --client --download-path /tmp/ xxx_server 'tsz -d /path/to/file1 /path/to/dir2'
  ```

![tssh trzsz](https://trzsz.github.io/images/tssh_trzsz.gif)

### Support zmodem

- In the `~/.ssh/config` or `ExConfigPath` configuration file, configure `EnableZmodem` to `yes` to enable the zmodem ( rz / sz ) feature.

  ```
  Host *
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    EnableZmodem yes
  ```

- If you want to use `rz` to upload when dragging files, configure `DragFileUploadCommand` to `rz`:

  ```
  Host xxx
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    EnableDragFile yes
    DragFileUploadCommand rz
  ```

- Not only the server, but also the local computer needs to install `lrzsz`. For Windows, you can download from [trzsz/lrzsz](https://github.com/trzsz/lrzsz/releases), unzip and add to `PATH` environment, or install it as follows:

  ```
  scoop install lrzsz / choco install lrzsz / winget install lrzsz
  ```

- If you want to temporarily enable the zmodem ( rz / sz ) feature, use `tssh --zmodem` to log in.

- About the progress, the transferred and speed are not precise. It just indicating that the transfer is in progress.

- You can use the `--upload-file` argument to specify file to upload directly in the command line, and `cd` to the save path and specify the `rz` command with arguments after the server, such as:

  ```sh
  tssh --zmodem --upload-file /path/to/file1 --upload-file /path/to/file2 xxx_server 'cd /tmp/ && rz -yeb'
  ```

- You can use `sz` in the command line to directly download files to your local computer. You can also use the `--download-path` argument to specify the path for local saving, such as:

  ```sh
  tssh -t --client --zmodem --download-path /tmp/ xxx_server 'sz /path/to/file1 /path/to/file2'
  ```

### Support scp sftp

- Using the `Remember Password` feature of `tssh`, you no longer need to manually enter your password. The same applies to `scp` and `sftp`.

- Using the `UDP Mode` feature of `tssh`, the SSH session uses an encrypted UDP channel for communication. The same applies to `scp` and `sftp`.

- As long as `scp` and `sftp` use the `-S` option to specify `tssh`, or configure an alias, you can use some of the features provided by `tssh`, such as:

  ```sh
  sftp -S tssh xxx
  scp -S tssh xxx @xxx:/tmp/
  alias tscp='scp -S tssh'
  alias tsftp='sftp -S tssh'
  ```

### Batch Login

- tssh supports selecting multiple servers in `iTerm2`( Requires [Python API](https://iterm2.com/python-api-auth.html), no need to `Allow all apps to connect` ),`tmux` and `Windows Terminal`, logging in to them in batches, and executing pre-specified commands in batches.

- Press `Space`, `x` or `Ctrl+X` to toggle select the current host. If it cann't be selected, it means that the current terminal is not supported yet. Please run `tmux` first.

- Press `a` or `Ctrl+A` to select all the hosts on the current page, `o` or `Ctrl+O` to select the opposite hosts on the current page, `d` or `l` move to next page.

- Press `p` or `Ctrl+P` will split panes for batch login, `w` or `Ctrl+W` will open new windows for batch login, `t` or `Ctrl+T` will open new tabs for batch login.

- Execute the `tssh` command without arguments, you can log in to servers in batches. And you can specify the commands to be executed in batches by `-o RemoteCommand`. And you can switch to an interactive shell after executing the specified command. `Windows Terminal` does not support semicolon `;`, you can use `|cat&&` instead. For example:

  ```sh
  tssh -t -o RemoteCommand='ping -c3 trzsz.github.io ; bash -l'
  tssh -t -o RemoteCommand="ping -c3 trzsz.github.io |cat&& bash -l"
  ```

![tssh batch](https://trzsz.github.io/images/tssh_batch.gif)

### Group Labels

- If there are a lot of servers, `GroupLabels` can be used to quickly find the target server when searching by `/`.

- After press `/` and search for a group label, press `Enter` to lock it. You can search for another group label by pressing `/` again, and press `Enter` to lock it too.

- In non-search mode, press `E` to erase the current search group labels. In search mode, press `Ctrl + E` to have the same effect.

- Supports configuring multiple group labels separated by spaces in one `GroupLabels`. Supports configuring multiple `GroupLabels`.

- Supports configuring group labels on multiple Host nodes in the form of wildcard \*, and `tssh` will summarize all the group labels.

  ```
  # The following testAA has group labels group1 group2 label3 label4 group5. Add `#!!` prefix to be compatible with openssh.
  Host test*
      #!! GroupLabels group1 group2
      #!! GroupLabels label3
  Host testAA
      #!! GroupLabels label4 group5
  ```

### Automated Interaction

- Supports automated interaction feature similar to `expect`. After logging into the server, it automatically matches the server's output and then enters input accordingly.

  ```
  Host auto
      #!! ExpectCount 2  # Configures the number of automated interactions, default is 0 which means no automated interaction
      #!! ExpectTimeout 30  # Configures the timeout for automated interaction (in seconds), default is 30 seconds
      #!! ExpectPattern1 *assword  # Configures the first automated interaction match expression
      # Configures the first automated input (encrypted). It was encoded by `tssh --enc-secret`, `tssh` will send \r (enter) automatically
      #!! ExpectSendPass1 d7983b4a8ac204bd073ed04741913befd4fbf813ad405d7404cb7d779536f8b87e71106d7780b2
      #!! ExpectPattern2 hostname*$  # Configures the second automated interaction match expression
      #!! ExpectSendText2 echo tssh expect\r  # Configures the second automated input (plaintext), specify \r to send enter
      # Choose either ExpectSendPass? or ExpectSendText? for each interaction; if both are configured, ExpectSendPass? has higher priority
  ```

- Supports configuring `ExpectRegex?` to match the raw server output with Go regular expressions and capture dynamic content for later input:

  ```
  Host bastion
      #!! ExpectCount 3  # Configures the number of automated interactions, default is 0 which means no automated interaction
      #!! ExpectRegex1 Opt>  # Configures the first automated interaction regular expression. Choose either ExpectRegex? or ExpectPattern?; if both are configured, ExpectRegex? takes precedence
      #!! ExpectSendText1 ls 192.0.2.10\r  # Run the query command
      #!! ExpectRegex2 (\d{3}):.*192\.0\.2\.10  # Match the output and capture the target server id (for example 006)
      #!! ExpectSendText2 q\r  # Exit the query result
      #!! ExpectRegex3 Shell\]\$  # Match the shell prompt
      #!! ExpectSendText3 open %1\r  # Reference the first capture group of ExpectRegex2 and enter the id automatically
  ```

  - `ExpectRegex?` uses Go regular expression syntax and matches the raw output returned by the server, not the escaped output shown by `--debug`.
  - Capture group indices increase globally across all `ExpectRegex?` matches. For example, the first match assigns `%1` to `%3` and the second match starts at `%4`; an index never changes after it is assigned.
  - Indices greater than 9 use the `%{10}` syntax, and `%1` is equivalent to `%{1}`.
  - Named captures remain available across all matches and can be referenced as `%{name}`, for example `(?P<id>\d{3})`. Named captures are recommended for references that span multiple steps.
  - `ExpectRegex?` expands `%h`, `%p`, `%r`, `%n`, `%l`, `%L`, and `%j`; `%%` means a literal `%`. Expanded values are treated as literal text and their regex metacharacters are escaped, so `%n` expanding to `192.0.2.10` becomes `192\.0\.2\.10` without manual escaping.
  - If both `ExpectRegex?` and `ExpectPattern?` are configured, `ExpectRegex?` takes precedence.
  - If the target server IP needs to be specified on the command line, set the `Host` alias to the target IP and `HostName` to the bastion host, then use `%n` in `ExpectSendText?`.
  - If the server output is a TUI list (using ESC cursor control instead of newlines), `.*` can match across rows; use `[^\x1b\r\n]*` to stay within one row.

- Before each `ExpectPattern?` match, one or multiple optional matches can be configured as follows:

  ```
  Host case
      #!! ExpectCount 1  # Configures the number of automated interactions, default is 0 which means no automated interaction
      #!! ExpectPattern1 hostname*$  # Configures the first automated interaction match expression
      #!! ExpectSendText1 ssh xxx\r  # Configures the first automated input, can also use ExpectSendPass1 then configure with encrypted text
      #!! ExpectCaseSendText1 yes/no y\r  # Before matching ExpectPattern1, if encountering yes/no, then send y and enter
      #!! ExpectCaseSendText1 y/n yes\r   # Before matching ExpectPattern1, if encountering y/n, then send yes and enter
      #!! ExpectCaseSendPass1 token d7... # Before matching ExpectPattern1, if encountering token, then decode d7... and send
  ```

- When the server's output is matched, generate the `totp` 2FA code, and send it:

  ```
  Host totp
      #!! ExpectCount 2  # Configures the number of automated interactions, default is 0 which means no automated interaction
      #!! ExpectPattern1 token:  # Configures the first automated interaction match expression
      #!! ExpectSendTotp1 xxxxx  # Configure the secret (plain text) of totp, generally obtained by scanning the QR code
      #!! ExpectPattern2 token:  # Configures the second automated interaction match expression
      # The following ciphertext was generated by encoding the secret of totp with `tssh --enc-secret`.
      #!! ExpectSendEncTotp2 821fe830270201c36cd1a869876a24453014ac2f1d2d3b056f3601ce9cc9a87023
  ```

- When the server's output is matched, execute the specified command to obtain the one-time password, and send it:

  ```
  Host otp
      #!! ExpectCount 2  # Configures the number of automated interactions, default is 0 which means no automated interaction
      #!! ExpectPattern1 token:  # Configures the first automated interaction match expression
      #!! ExpectSendOtp1 oathtool --totp -b xxxxx  # Configure the command line to obtain the one-time password
      #!! ExpectPattern2 token:  # Configures the second automated interaction match expression
      # The following ciphertext was generated by encoding `oathtool --totp -b xxxxx` with `tssh --enc-secret`.
      #!! ExpectSendEncOtp2 77b4ce85d087b39909e563efb165659b22b9ea700a537f1258bdf56ce6fdd6ea70bc7591ea5c01918537a65433133bc0bd5ed3e4
  ```

- Some servers may not support sending data continuously. For example, sending `1\r` requires a slight delay after `1` before sending `\r`. You can use `\|` to separate them.

  ```
  Host sleep
      #!! ExpectCount 2  # Configures the number of automated interactions, default is 0 which means no automated interaction
      #!! ExpectSleepMS 100  # Number of milliseconds to sleep between separate inputs, default is 100ms
      #!! ExpectPattern1 x>  # Configures the first automated interaction match expression
      #!! ExpectSendText1 1\|\r  # Configures the first automated input, send 1, sleep 100ms, send \r.
      #!! ExpectPattern2 y>  # Configures the second automated interaction match expression
      #!! ExpectSendText2 \|1\|\|\r  # Configures the second automated input, sleep 100ms, send 1, sleep 200ms, send \r.
  ```

- Some servers may not support sending password continuously. Then you need to configure `ExpectPassSleep`, which is `no` by default, and can be configured as `each` or `enter`:

  - Configuring `ExpectPassSleep each` will sleep for a short period of time for each character send, the default is 100 milliseconds, and you can configure `ExpectSleepMS` to adjust it.
  - Configuring `ExpectPassSleep enter` will only sleep for a short period of time before `\r` send, the default is 100 milliseconds, and you can configure `ExpectSleepMS` to adjust it.

- If you don’t know how to configure `ExpectPattern2`, you can first configure `ExpectCount` to `2`, then use `tssh --debug` to log in, you will see the output captured by `expect`, and you can directly copy the last part of the output to configure `ExpectPattern2`. Replacing `2` with any other number will also work.

### Remember Password

- It is recommended to use public key authentication to log in. Please refer to openssh documentation.

- If you can only log in with a password, it is recommended to at least set the permissions of the configuration file:

  ```sh
  chmod 700 ~/.ssh && chmod 600 ~/.ssh/password ~/.ssh/config
  ```

- The passwords configured below for `test1` and `test2` are `123456`, and the passwords for other aliases starting with `test` are `111111`:

  ```
  # If configured in ~/.ssh/config, you can add `#!!` prefix to be compatible with openssh.
  Host test1
      # The following ciphertext was generated by encoding `123456` with `tssh --enc-secret`.
      #!! encPassword 756b17766f45bdc44c37f811db9990b0880318d5f00f6531b15e068ef1fde2666550

  # If configured in ~/.ssh/password, there is no need to consider whether it's compatible with openssh.
  Host test2
      # The following ciphertext was generated by encoding `123456` with `tssh --enc-secret`.
      encPassword 051a2f0fdc7d0d40794b845967df4c2d05b5eb0f25339021dc4e02a9d7620070654b

  # ~/.ssh/config and ~/.ssh/password support wildcards, and tssh will use the first matched value.
  # Here we want test2 to use a different password from other test*, so we put test* behind test2.

  Host test*
      Password 111111  # supports plain text, but it is recommended to encrypt with `tssh --enc-secret`.
  ```

- If you are still prompted to enter password after remembering password, it may be need to [remember answers](#remember-answers). Try configuring `encQuestionAnswer1`:

  ```
  Host test1
      # The following ciphertext was generated by encoding `123456` with `tssh --enc-secret`.
      #!! encQuestionAnswer1 756b17766f45bdc44c37f811db9990b0880318d5f00f6531b15e068ef1fde2666550
  ```

- When creating a new OpenSSH master in non-UDP mode with `ControlMasterBackend openssh`, use the `Automated Interaction` described above with the `Ctrl` prefix to automatically handle password prompts during the master's login, for example:

  ```
  Host ctrl
      #!! CtrlExpectCount 1  # Configure the number of automated interactions, typically only requires entering the password once
      #!! CtrlExpectPattern1 *assword    # Configure the matching expression for the password prompt
      #!! CtrlExpectSendPass1 d7983b...  # Configure the password encoded by `tssh --enc-secret`
  ```

- Support remember `Passphrase` for private keys ( It's recommended to use `ssh-agent` ). Support configuring `Passphrase` together with `IdentityFile`. Support configuring `Passphrase` using private key filename instead of host alias. For example:

  ```
  # Configuring Passphrase together with IdentityFile. Add `#!!` prefix to be compatible with openssh.
  Host test1
      IdentityFile /path/to/id_rsa
      # The following ciphertext was generated by encoding `123456` with `tssh --enc-secret`.
      #!! encPassphrase 6f419911555b0cdc84549ae791ef69f654118d734bb4351de7e83163726ef46d176a

  # Configure the Passphrase corresponding to the private key ~/.ssh/id_ed25519 in ~/.ssh/config
  # The wildcard * can be added to prevent the filename from appearing in the tssh server list.
  Host id_ed25519*
      # The following ciphertext was generated by encoding `111111` with `tssh --enc-secret`.
      #!! encPassphrase 3a929328f2ab1be0ba3fccf29e8125f8e2dac6dab73c946605cf0bb8060b05f02a68

  # If configured in ~/.ssh/password, the wildcard * is not required and will not appear in the server list.
  Host id_rsa
      Passphrase 111111  # supports plain text, but it is recommended to encrypt with `tssh --enc-secret`.
  ```

- Still ask for password after `Remember Password`? Maybe it's `keyboard interactive authentication`, please refer to `Remember Answers` below.

### External Password Manager

- For any secret configuration (e.g. `Password`, `Passphrase`, `QuestionAnswer1`, `TotpSecret1`), you can use an external command to retrieve the secret at runtime by adding a `Command` suffix to the key name. The command's stdout (trimmed) is used as the secret value.

- The following tokens are supported in the command and will be expanded before execution:

  | Token | Expansion |
  | ----- | --------- |
  | `%n`  | Host alias (the `Host` value in ssh config) |
  | `%h`  | Remote hostname (`HostName`) |
  | `%r`  | Remote username (`User`) |
  | `%p`  | Remote port (`Port`) |
  | `%%`  | Literal `%` |

- Priority: `enc{Key}` (encrypted) > `{Key}Command` (external command) > `{Key}` (plain text).

- Examples with various password managers:

  ```
  # gopass (https://github.com/gopass-io/gopass)
  Host server1
      #!! PasswordCommand gopass show -o ssh/%n
      #!! PassphraseCommand gopass show -o ssh/%n/passphrase

  # pass (https://www.passwordstore.org)
  Host server2
      #!! PasswordCommand pass show ssh/%n

  # 1Password CLI
  Host server3
      #!! PasswordCommand op read "op://Vault/ssh-%n/password"

  # macOS Keychain
  Host server4
      #!! PasswordCommand security find-generic-password -a %r -s %n -w

  # Bitwarden CLI
  Host server5
      #!! PasswordCommand bw get password ssh-%n

  # HashiCorp Vault
  Host server6
      #!! PasswordCommand vault kv get -field=password secret/ssh/%n

  # Use for all hosts with a single command
  Host *
      #!! PasswordCommand gopass show -o ssh/%n
  ```

### Remember Answers

- In addition, there is a keyboard interactive authentication. The server returns some questions, and log in by providing the correct answers. Many custom one-time passwords are implemented by it.

- For those with one question and a fixed answer, just configure `QuestionAnswer1`. For those with multiple questions, the answer to each question can be configured by serial number, or by the hex code of the question.

- Login with `tssh --debug`, the hex code of the questions will be output, so that you will know how to configure with the hex code. For example:

  ```
  # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
  Host test1
      # The following ciphertext was generated by encoding `TheAnswer1` with `tssh --enc-secret`.
      encQuestionAnswer1 4f6b79d0e4e48fc56ee29c61bd19559a322cd07f7d27f2a7f33978671be1b522d549252b22ee
  Host test2
      # The following ciphertext was generated by encoding `TheAnswer1` with `tssh --enc-secret`.
      encQuestionAnswer1 09d6936c104f7bbd62e3b4dc43d746496a368776b85d37b1ce8cecc2ace1b920af0ca5a1812b
      QuestionAnswer2 TheAnswer2  # supports plain text, but it is recommended to encrypt with `tssh --enc-secret`.
      QuestionAnswer3 TheAnswer3
  Host test3
      # The `6e616d653a20` is the hex code of `name: `, the `enc` prefix indicates that it's ciphertext.
      # The following ciphertext was generated by encoding `my_name` with `tssh --enc-secret`.
      enc6e616d653a20 775f2523ab747384e1661aba7779011cb754b73f2e947672c7fd109607b801d70902d1
      636f64653a20 my_code  # The `636f64653a20` is the hex code of `code: `, `my_code` is plain answer.
  ```

- For `totp` 2FA code, you can configure them as follows (configure by serial number or hex code of the question):

  ```
  Host totp
      TotpSecret1 xxxxx  # Configure the secret (plain text) of totp by serial number
      totp636f64653a20 xxxxx  # Configure the secret of totp by the hex code of the question `code: ` that is `636f64653a20`
      # The following ciphertext was generated by encoding the secret of totp with `tssh --enc-secret`. Add the `enc` prefix for configuration.
      encTotpSecret2 8ba828bd54ff694bc8c4619f802b5bed73232e60a680bbac05ba5626269a81a00b
      enctotp636f64653a20 8ba828bd54ff694bc8c4619f802b5bed73232e60a680bbac05ba5626269a81a00b
  ```

- For one-time password that can be obtained by the command line, you can configure them as follows (configure by serial number or hex code of the question):

  ```
  Host otp
      OtpCommand1 oathtool --totp -b xxxxx  # Configure the command line to obtain the one-time password by serial number
      otp636f64653a20 oathtool --totp -b xxxxx  # Configure the command line by the hex code of the question `code: ` that is `636f64653a20`
      # The following ciphertext was generated by encoding `oathtool --totp -b xxxxx` with `tssh --enc-secret`. Add the `enc` prefix for configuration.
      encOtpCommand2 77b4ce85d087b39909e563efb165659b22b9ea700a537f1258bdf56ce6fdd6ea70bc7591ea5c01918537a65433133bc0bd5ed3e4
      encotp636f64653a20 77b4ce85d087b39909e563efb165659b22b9ea700a537f1258bdf56ce6fdd6ea70bc7591ea5c01918537a65433133bc0bd5ed3e4
  ```

- You can write a program to obtain the one-time password. Specify the `%q` argument if you want to get the question. Just output the one-time password to stdout and exit with 0, and the debugging information can be output to stderr (you can see it when running `tssh --debug`). Configuration example (the serial number represents the number of questions, generally there is only one question, just configure `OtpCommand1`):

  ```
  Host custom_otp_command
      #!! OtpCommand1 /path/to/your_own_program %q
      #!! OtpCommand2 python C:\your_python_code.py %q
  ```

- When creating a new OpenSSH master in non-UDP mode with `ControlMasterBackend openssh`, use the `Automated Interaction` described above with the `Ctrl` prefix to automatically handle OTP prompts during the master's login, for example:

  ```
  Host ctrl_totp
      #!! CtrlExpectCount 1  # Configure the number of automated interactions
      #!! CtrlExpectPattern1 code:  # Configure the matching expression for the password prompt (totp 2FA)
      #!! CtrlExpectSendTotp1 xxxxx  # Configure the secret (plain text) of totp, generally obtained by scanning the QR code
      #!! CtrlExpectSendEncTotp1 622ada31cf...  # Or configure the encrypted secret of totp encoded using `tssh --enc-secret`

  Host ctrl_otp
      #!! CtrlExpectCount 1  # Configure the number of automated interactions
      #!! CtrlExpectPattern1 token:  # Configure the matching expression for the password prompt (one-time password)
      #!! CtrlExpectSendOtp1 oathtool --totp -b xxxxx  # Configure the command line to obtain the one-time password
      #!! CtrlExpectSendEncOtp1 77b4ce85d0...  # Or configure the encrypted command line encoded using `tssh --enc-secret`
  ```

### Custom Configuration

The following custom configurations are supported in `$XDG_CONFIG_HOME/tssh/tssh.conf` (or `~/.tssh.conf`, `C:\Users\your_name\.tssh.conf` on Windows):

- `ConfigPath`: SSH configuration file. Default: `~/.ssh/config`.

  ```
  ConfigPath = ~/.ssh/config
  ```

- `ExConfigPath`: Extended configuration file. Default: `~/.ssh/password`.

  ```
  ExConfigPath = ~/.ssh/password
  ```

- `DefaultUploadPath`: Initial directory shown in the file dialog when selecting files to upload. Defaults to the last-used directory.

  ```
  DefaultUploadPath = ~/Downloads
  ```

- `DefaultDownloadPath`: Automatically save downloaded files to this directory instead of prompting each time. Leave empty to show the destination selection dialog for every incoming transfer.

  ```
  DefaultDownloadPath = ~/Downloads
  ```

  > ⚠️ **Security Warning:** Avoid setting `DefaultDownloadPath` globally in `tssh.conf`, as it applies to all servers. If a server is compromised, an attacker could initiate file transfers and have files saved directly to the configured directory without prompting you to choose a destination. Existing files could also be overwritten if the attacker knows their filenames. Downloaded files are not executed automatically, but they could pose a security risk if you accidentally open or run them later.
  >
  > Leaving `DefaultDownloadPath` empty preserves the destination selection dialog for every incoming transfer. This gives you a chance to notice unexpected transfers and cancel them before any files are downloaded. If you need a default download path, configure it in your SSH config (such as `~/.ssh/config`) for specific trusted hosts only.

- `AllowedAutoUploadDirs`: Directories allowed for automatic uploads without showing a file selection dialog. You can configure one or multiple paths separated by spaces. Wrap paths containing spaces in single or double quotes. Paths must be absolute or start with `~/`.

  ```
  AllowedAutoUploadDirs = ~/Downloads/ '/Users/username/My Documents/'
  ```

  > ⚠️ **Security Warning:** Avoid setting `AllowedAutoUploadDirs` globally in `tssh.conf`, as it applies to all servers. If a server is compromised and the attacker knows or can guess the absolute paths of the configured directories, they could request that the client automatically upload files from those directories without prompting you for confirmation. Configure this option in your SSH config (such as `~/.ssh/config`) for specific trusted hosts only, and limit the allowed directories to those actually needed by each host.

- `DragFileUploadCommand`: Default command used for drag-and-drop file uploads. A per-host setting in SSH config takes precedence over this global setting.

  ```
  DragFileUploadCommand = trz -y
  ```

- `ProgressColorPair`: Colors used for the progress bar gradient. Specify two colors without the `#` prefix.

  ```
  ProgressColorPair = B14FFF 00FFA3
  ```

- `ZmodemAutoRename`: Whether to automatically rename files when name conflicts occur during Zmodem (`rz`/`sz`) transfers. Valid values: `on`, `true`, `yes`, `1`, `off`, `false`, `no`, and `0`. Default: `no`.

  ```
  ZmodemAutoRename = no
  ```

- `PromptThemeLayout` and `PromptThemeColors`: Configure the layout and colors of the host selection prompt.

  ```
  PromptThemeLayout = simple
  PromptThemeColors = {"active_host": "magenta|bold", "inactive_host": "magenta"}
  ```

- `PromptPageSize`: Number of hosts displayed per page in the host selection prompt. Default: `10`.

  ```
  PromptPageSize = 10
  ```

- `PromptDefaultMode`: Default input mode in the host selection prompt. The default is `normal` (similar to Vim's normal mode). Set to `search` to start in search mode.

  ```
  PromptDefaultMode = search
  ```

- `PromptDetailItems`: Fields displayed in the host selection prompt. The default is:

  ```
  PromptDetailItems = Alias Host Port User GroupLabels IdentityFile ProxyCommand ProxyJump RemoteCommand UdpMode TsshdPath
  ```

- `PromptCursorIcon` and `PromptSelectedIcon`: Customize the cursor and selected-host icons in the host selection prompt.

  ```
  PromptCursorIcon = 🧨
  PromptSelectedIcon = 🍺
  ```

- `PromptSearchPointer`: Cursor style in the search input of the host selection prompt. Set to `pipe` to display a vertical bar (`|`). The default is a solid block (`█`).

  ```
  PromptSearchPointer = pipe
  ```

- `SetTerminalTitle`: Automatically set the terminal title after login. The title is not reset after exiting. Configure `PROMPT_COMMAND` in your local shell. Set this to `rtt` to include the current connection RTT in the title (e.g. `server 12ms`).

  ```
  SetTerminalTitle = yes
  ```

- `UseOpenSSHConfig`: Use `ssh -G` to evaluate the OpenSSH configuration, including `Match` blocks. The login prompt evaluates every host alias, including commands in `Match exec`.

  ```
  UseOpenSSHConfig = yes
  ```

- `FuzzyHostSelection`: Enable fuzzy matching for partially matched host names. When enabled, tssh displays a selection menu of possible matches. Default: `yes`.

  ```
  FuzzyHostSelection = yes
  ```

### Comments of Config

- The comments in the `tssh` configuration are basically the same as `openssh`, with some additional extended support, see the following table for details:

  | Comments              |   openssh    |     tssh      |
  | :-------------------- | :----------: | :-----------: |
  | Starting with `#`     | Is a comment | Is a comment  |
  | Starting with `#!!`   | Is a comment | Not a comment |
  | `Key Value # Comment` |  It depends  | Is a comment  |
  | `Key=Value # Comment` |  It depends  | Not a comment |

- Configuration starting with `#` are always considered by `openssh` to be a comment; `tssh` considers configuration starting with `#!!` not to be a comment, and other configurations starting with `#` are comments.

- `Key Value # Comment` configuration (without `=` sign), `openssh` considers the content after `#` to be a comment in some cases, and considers it not to be a comment in some other cases; `tssh` always considers the content after `#` to be a comment.

- `Key=Value # Comment` configuration (with `=` sign), `openssh` considers the content after `#` to be a comment in some cases, and considers it not to be a comment in some other cases; `tssh` always considers the content after `#` not to be a comment.

### Wayland Integration

- In the `~/.ssh/config` or `ExConfigPath` configuration file, configure `EnableWaypipe` to `yes` to enable the Wayland (waypipe) integration feature.

  ```
  Host xxx
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    EnableWaypipe yes
  ```

- Once Wayland (waypipe) integration is enabled, there is no need to explicitly use the waypipe program any more, tssh will automatically run the waypipe program in the background.

- If the waypipe program cannot be found in the PATH on the client-side, you can specify the path to the waypipe program using the `WaypipeClientPath` configuration.

- If the waypipe program cannot be found in the PATH on the server-side, you can specify the path to the waypipe program using the `WaypipeServerPath` configuration.

- You can configure certain options for the waypipe program using `WaypipeClientOption` and `WaypipeServerOption` as needed. Note that you should not specify the options `-s`, `--socket`, `--login-shell`, `--display`, `client`, or `server`. Configuration example:

  ```
  Host xxx
    #!! EnableWaypipe yes
    #!! WaypipeClientPath /usr/bin/waypipe
    #!! WaypipeServerPath /usr/bin/waypipe
    #!! WaypipeClientOption -c lz4
    #!! WaypipeServerOption -c lz4
  ```

### Clipboard Integration

- In the `~/.ssh/config` or `ExConfigPath` configuration file, configure `EnableOSC52` to `yes` to enable the clipboard integration feature.

  ```
  Host *
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    EnableOSC52 yes
  ```

- Clipboard integration allows remote servers to write to the local clipboard via OSC52 sequences.

- On Linux, clipboard integration requires `xclip` or `xsel` command to be installed.

### SSH Console

- The `tssh` console is similar to OpenSSH escape sequences, and is planned to provide more user-friendly and powerful SSH control features. Currently supported features include:

  - Send the escape character '~' ( ~ : equivalent to typing `~`, can be used as a remedy after accidentally triggering the console).
  - Suspend the current SSH process ( ^Z : equivalent to `Ctrl + Z`, but it applies to `tssh` itself, not the process on the remote server).
  - Terminate the current SSH session ( . : equivalent to Exit / Kill, can be used to kill the `tssh` process when it freezes due to network issues or other reasons).

- The character between `(` and `:` are shortcuts, compatible with OpenSSH escape sequences. For example, typing `~.` quickly after a newline will quickly terminate the current SSH session.

- The escape character for entering the SSH console can be configured via the `EscapeChar` option (default is `~`). The argument should be a single character, ‘^’ followed by a letter, and it should not conflict with other shortcut keys.

- The `ConsoleEscapeTime` option configures how many seconds after pressing the `Enter` key should the `~` key be pressed to enter the SSH console. The default value is `1` second, which can be configured to `0` to disable the console feature:

  ```
  Host xxx
    #!! ConsoleEscapeTime 1
  ```

### Other Features

- Run `tssh --enc-secret`, enter the password or answer, and you can get the ciphertext for configuration (the encryption result for the same password is different each time):

  - The `remember password` and `remember answer` mentioned above can be configured as ciphertext by adding `enc` prefix to prevent screen snooping.
  - If the password contains special characters such as `#`, you have to configure it with ciphertext.

  ```
  Host server2
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    encPassword de88c4dbdc95d85303682734e2397c4d8dd29bfff09ec53580f31dd40291fc8c7755
    encQuestionAnswer1 93956f6e7e9f2aef3af7d6a61f7046dddf14aa4bbd9845dbb836fe3782b62ac0d89f
  ```

- Run `tssh --new-host` to easily add SSH configuration in the TUI interface, and you can log in immediately after completion.

- Run `tssh --install-trzsz` to install [trzsz](https://github.com/trzsz/trzsz-go) to the server automatically.

  - It is installed to the `~/.local/bin/` directory by default. You can specify the installation directory through `--install-path /path/to/install`.
  - If the `--install-path` installation directory contains `~/`, single quotes must be added, such as `--install-path '~/path'`.
  - If obtaining the latest version of `trzsz` fails, you can specify it through `--trzsz-version x.x.x`.
  - If downloading the `trzsz` installation package fails, you can download and specify it through `--trzsz-bin-path /path/to/trzsz.tar.gz`.
  - Note: `--install-trzsz` does not support Windows server, and does not support jump server (unless using `ProxyJump`).

- Run `tssh --install-tsshd` to install [tsshd](https://github.com/trzsz/tsshd) to the server automatically.

  - It is installed to the `~/.local/bin/` directory by default. You can specify the installation directory through `--install-path /path/to/install`.
  - If the `--install-path` installation directory contains `~/`, single quotes must be added, such as `--install-path '~/path'`.
  - If obtaining the latest version of `tsshd` fails, you can specify it through `--tsshd-version x.x.x`.
  - If downloading the `tsshd` installation package fails, you can download and specify it through `--tsshd-bin-path /path/to/tsshd.tar.gz`.
  - Note: `--install-tsshd` does not support Windows server, and does not support jump server (unless using `ProxyJump`).

- `ServerAliveInterval` works the same as OpenSSH by default: a keepalive is sent only when no data has been received from the server for the configured interval. If a proxy, firewall, or bastion only tracks client-to-server activity, continuous server output such as tmux status refreshes or log output prevents keepalives from being sent. Configure `ServerAliveAlways yes` to send a keepalive every `ServerAliveInterval` regardless of server output:

  ```
  Host server1
    ServerAliveInterval 5
    ServerAliveCountMax 6
    # If configured in ~/.ssh/config, add `#!!` prefix to be compatible with openssh.
    #!! ServerAliveAlways yes
  ```

- If `SetTerminalTitle = rtt` is set in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ), the terminal title will display the current connection RTT (round-trip time), for example: server 12ms. For non-UDP mode, `ServerAliveInterval` must also be configured for RTT to be displayed.

- About changing the terminal title, it can be achieved without `tssh`. It only needs to be configured in the server's shell configuration file (such as `~/.bashrc`):

  ```sh
  # Set fixed server title
  PROMPT_COMMAND='echo -ne "\033]0;Fixed server title\007"'

  # Dynamically changing title based on environment variables
  PROMPT_COMMAND='echo -ne "\033]0;${USER}@${HOSTNAME}: ${PWD}\007"'
  ```

  - If `SetTerminalTitle = yes` is set in `$XDG_CONFIG_HOME/tssh/tssh.conf` ( or `~/.tssh.conf` ), the terminal title is automatically set after login, but `PROMPT_COMMAND` on the server overrides the title set by `tssh`.
  - `tssh` does not reset to the original title after exiting, you need to set `PROMPT_COMMAND` in the local shell so that it overrides the title set by `tssh`.

- DNS SRV: Say you have a home network with multiple hosts, but you only have one external IP address. Set up SRV records as follows, and make similar configurations in `~/.ssh/config`:

  ```sh
  $ dig +short _ssh._tcp.myhost.mydomain.com SRV
  1 1 22029 gateway.mydomain.com.
  ```

  ```
  Host xxx
    #!! DnsSrvName myhost.mydomain.com
  ```

- Custom DNS Server: `tssh` can use a custom DNS server instead of the system resolver. This is useful when connecting through a VPN, testing internal DNS, or using public DNS services.

  - Configure a default DNS server in `$XDG_CONFIG_HOME/tssh/tssh.conf` (or `~/.tssh.conf`):

    ```
    CustomDnsServer = 1.1.1.1
    ```

  - You can also specify it for a single connection:

    ```sh
    tssh --dns 8.8.8.8 server
    ```

  - You can also specify a custom port or use DNS over TCP:

    ```
    CustomDnsServer = tcp://1.1.1.1:5353
    ```

    ```sh
    tssh --dns tcp://1.1.1.1:5353 server
    ```

  - If no port is specified, port `53` is used by default. The `--dns` option overrides `CustomDnsServer`.

### Reconnect Mode

- In foreground mode (not `-f`), use `--reconnect` to be prompted to restart the tssh process and log in to the remote server when it exits.

- In background mode (use `-f`), use `--reconnect` to automatically restart the tssh process and log in to the remote server when it exits.

- **Note:** `--reconnect` only restarts the tssh process and logs in; it does **not** resume the previous SSH session. To resume an existing session, please use UDP mode described below.

### UDP Mode

- Install [tsshd](https://github.com/trzsz/tsshd?tab=readme-ov-file#installation) on the server, use `tssh --udp xxx` to log in (latency-sensitive users can specify `--kcp` option), or configure as follows in `~/.ssh/config` to omit `--udp` or `--kcp` option:

  ```
  Host xxx
      #!! UdpMode  ( yes | QUIC | KCP )
  ```

- The `tssh` plays the role of `ssh` on the client side, while the `tsshd` acts as `sshd` on the server side.

- The `tssh` first logs in to the server normally as an ssh client, and then starts a new `tsshd` process on the server, where each session has its own `tsshd` process.

- The `tsshd` process listens on a random UDP port in the range 61001–61999 (configurable via `TsshdPort`), and sends the port number and session secret keys back to the `tssh` process through the SSH channel. The SSH connection is then closed, and `tssh` communicates with `tsshd` over UDP.

![tsshd attach session](https://trzsz.github.io/images/tsshd_attach.gif)

### UDP Configurations

```
Host xxx
    #!! UdpMode yes
    #!! TsshdPort 61001-61999
    #!! TsshdPath ~/go/bin/tsshd
    #!! UdpAliveTimeout 1w3d
    #!! UdpHeartbeatTimeout 3
    #!! UdpReconnectTimeout 15
    #!! UdpReconnectExitKey ^d
    #!! ShowNotificationOnTop yes
    #!! ShowFullNotifications yes
    #!! UdpProxyMode UDP
    #!! UdpMTU 1400
    #!! UdpSessionAttach no
    #!! UdpSessionName xxx
    #!! UdpCompression zstd
```

- `UdpMode`: `no` (the default: tssh works in non-UDP mode), `yes` (default protocol: `QUIC`), `QUIC` ([QUIC](https://github.com/quic-go/quic-go) protocol: faster speed), `KCP` ([KCP](https://github.com/xtaci/kcp-go) protocol: lower latency).

- `TsshdPort`: Specifies the port range that tsshd listens on, default is [61001, 61999]. You can specify multiple discrete ports (e.g., `6022,7022`) or multiple discrete ranges (e.g., `8010-8020,9020-9030,10080`); tsshd will randomly choose an available port. You can also specify the port on the command line using `--tsshd-port`.

- `TsshdPath`: Specifies the path to the tsshd binary on the server, lookup in $PATH if not configured. You can also specify the path on the command line using `--tsshd-path`.

- `UdpAliveTimeout`: If the disconnection lasts longer than the time specified by `UdpAliveTimeout`, tssh and tsshd will both exit, and no longer support reconnection. Supported units: `w` for weeks, `d` for days, `h` for hours, `m` for minutes, `s` for seconds. The default is `1w3d` (10 days).

- `UdpHeartbeatTimeout`: If the disconnection lasts longer than the time specified by `UdpHeartbeatTimeout`, tssh will try to reconnect to the server by a new path. The default is 3 seconds.

- `UdpReconnectTimeout`: If the disconnection lasts longer than the time specified by `UdpReconnectTimeout`, tssh will display a notification indicating that the connection has been lost. The default is 15 seconds.

- `UdpReconnectExitKey`: Specifies the shortcut key to exit (or detach) while waiting for reconnection. It accepts `none`, `ctrl+<letter>`, and `^<letter>`. The default is `^d` (Ctrl+D).

- `ShowNotificationOnTop`: Whether the connection loss notification is displayed on the top. The default is yes, which may overwrite some of the previous output. Set it to `no` to display notifications on the current line of the cursor.

- `ShowFullNotifications`: Whether to display the full notifications or a brief notification. The default is yes, which may output several lines to the screen. Set it to `no` will output only one line.

- `UdpProxyMode`: The default transport protocol is `UDP`. If `UDP` traffic is blocked by firewalls in your network environment, you can set it to `TCP` to work around the restriction, though this may introduce additional latency.

- `UdpMTU`: Sets the maximum transmission unit (MTU) for UDP packets. Default is 1400.

- `UdpSessionAttach`: Defaults to `no`. When set to `yes`, it allows attaching to an existing session on the server. Meanwhile, the current session will also be made attachable, allowing you to re-attach to it later when logging in from other devices or networks.

- `UdpSessionName`: Customizes the session name. This only takes effect when `UdpSessionAttach` is set to `yes` or when logging in with the `--attach` argument. If a session with this name already exists on the server, it will attach directly; if not, a new session with this name will be created for automatic attachment in future logins.

- `UdpCompression`: Set to `zstd` to enable Zstandard compression for UDP session output. Defaults to `zstd` when supported by the server. Set to `none` to disable compression.

### UDP Port Forwarding

When running in UDP mode, UDP port forwarding is supported.

- Command-line `-L` / `-R` options are extended with a `udp/` prefix (the `/` can also be replaced with `:`, `_`, or `-`):

  ```
  -L udp/[bind_address:]port:host:hostport
  -L udp:[bind_address:]port:/remote_socket
  -L udp_/local_socket:host:hostport
  -L udp-/local_socket:/remote_socket

  -R udp/[bind_address:]port:host:hostport
  -R udp:[bind_address:]port:/local_socket
  -R udp_/remote_socket:host:hostport
  -R udp-/remote_socket:/local_socket
  ```

- Configuration is similar to `LocalForward` and `RemoteForward`, with an added `UDP` prefix (case-insensitive):

  ```
  UdpLocalForward [bind_address:]port host:hostport
  UdpLocalForward [bind_address:]port /remote_socket
  UdpLocalForward /local_socket host:hostport
  UdpLocalForward /local_socket /remote_socket

  UdpRemoteForward [bind_address:]port host:hostport
  UdpRemoteForward [bind_address:]port /local_socket
  UdpRemoteForward /remote_socket host:hostport
  UdpRemoteForward /remote_socket /local_socket
  ```

- `ForwardUdpTimeout`: Sets the idle timeout for UDP forwarding sessions; the corresponding forwarding session will be cleared automatically if no data is sent or received within this period to free resources. Default is 5 minutes.

### Connection Multiplexing

Use `-M` to explicitly create a master, or configure `ControlMaster auto` and `ControlPath` in `~/.ssh/config` to let `tssh` automatically create a master on the first login and reuse it for subsequent logins. The transport mode used when creating a new master determines whether it is a UDP or non-UDP master. UDP masters are provided by `tssh`. For newly created non-UDP masters, `ControlMasterBackend` determines whether `tssh` or OpenSSH provides the master.

Configure `ControlPersist` to keep the master running after the initial client exits, allowing subsequent connections to reuse it.

#### UDP Multiplexing

To explicitly create a UDP master:

```sh
tssh --udp -M -S ~/.ssh/ctl-%C xxx        # Create a UDP master
tssh -S ~/.ssh/ctl-%C xxx                 # Subsequent sessions, commands, and -L / -R / -D forwarding reuse the connection
ssh -S ~/.ssh/ctl-%C xxx                  # OpenSSH clients (ssh, scp, rsync, etc.) can also use the tssh master
tssh -O check -S ~/.ssh/ctl-%C xxx        # Supported commands: check | exit | stop | forward | cancel
```

- **Use a UDP-mode tssh master (recommended)**: When a `tssh` client creates a master on its first login in UDP mode, either explicitly with `-M` or automatically through `ControlMaster auto` and `ControlPath`, it establishes an SSH connection and starts one `tsshd` process on the destination host. Subsequent `tssh` and OpenSSH clients using the same `ControlPath` are handled by the `tssh` master and share that `tsshd` process and UDP connection. They do not need another SSH login or another `tsshd` process. Passenger mode is used by default: clients pass the file descriptors required for each session to the master, which handles the session. Therefore, OpenSSH clients can also use the features of tssh's UDP mode.

- **The ControlPath is already occupied by an OpenSSH master**: A UDP-mode `tssh` client can reuse the existing OpenSSH master's SSH connection to start a `tsshd` process on the destination host. However, the OpenSSH master does not manage or share that `tsshd` process or its UDP connection. Each UDP-mode `tssh` session starts its own `tsshd` process and uses its own UDP connection.

- **The ControlPath is already occupied by a tssh master created in non-UDP mode**: A UDP-mode `tssh` client can reuse the existing non-UDP `tssh` master's SSH connection to start a `tsshd` process on the destination host. However, the existing master does not become a UDP master and does not manage or share that `tsshd` process or its UDP connection. Each UDP-mode `tssh` session starts its own `tsshd` process and uses its own UDP connection.

- **Using a jump host with a non-UDP master**: When a UDP-mode `tssh` session reuses either an OpenSSH master or a `tssh` master created in non-UDP mode through a jump host, `tssh` starts an additional `tsshd` process on the jump host to forward UDP traffic to the destination host. This additional process is not needed when the session reuses a UDP-mode `tssh` master.

#### TCP Multiplexing

- **Use tssh as the master (recommended)**: When a new master is needed for a TCP connection and the `ControlPath` is not already in use, `tssh` provides the master by default unless `ControlMasterBackend openssh` is configured. Subsequent `tssh` and OpenSSH clients can reuse the connection through the same `ControlPath`. The `tssh` master creates sessions and handles the tssh-specific features it supports within the master process. This allows both `tssh` and OpenSSH clients to share the `tssh` master's connection and use the features provided by the master.

- **Connect tssh to an existing OpenSSH master**: If the `ControlPath` is already occupied by an OpenSSH master, `tssh` reuses its existing SSH connection without performing another SSH login. For sessions where tssh-specific features are disabled, `tssh` uses Passenger mode and lets the OpenSSH master handle the session. For sessions where tssh-specific features are enabled, such as trzsz file transfer, `tssh` uses Proxy mode. The OpenSSH master only provides the SSH transport channel, while the `tssh` client establishes and handles the session itself to support these features.

- **Use OpenSSH as the master**: If you want OpenSSH, rather than `tssh`, to provide a new master, set `ControlMasterBackend openssh` in non-UDP mode. When the `ControlPath` is not already in use and a new master needs to be created, `tssh` starts a separate OpenSSH process as the master. The resulting master can be used in the same way as an existing OpenSSH master. Note that `ControlMasterBackend` only affects newly created masters and does not replace an existing master.

### Troubleshooting

- In older versions of the Warp terminal, the features like blocks requires renaming `tssh` to `ssh`. It is recommended to create a soft link (friendly for updates):

  ```
  sudo ln -sv $(which tssh) /usr/local/bin/ssh
  ```

  - After the soft link, `ssh -V` should output `trzsz ssh` plus the version number. If not, it means that the soft link is unsuccessful, or `openssh` has a higher priority in `PATH`, and you need to soft link to another path or adjust the priority of `PATH`.

  - In order to make `tssh` search login also support the blocks feature, you need to create a `tssh` function in `~/.bash_profile` ( bash ) or `~/.zshrc` ( zsh ):

    ```sh
    tssh() {
        if [ $# -eq 0 ]; then
            ssh FAKE_DEST_IN_WARP
        else
            ssh "$@"
        fi
    }
    ```

  - The `--dragfile` argument may disable the Warp features, please refer to the previous section to configure `EnableDragFile` to enable the drag and drop to upload feature.

- In the Warp terminal, after dragging files and directories into the Warp terminal, the upload may not be triggered immediately. You need to press the `Enter` key once to make it upload.

- If you are using Windows7 or an older version of Windows10, and getting an error `enable virtual terminal failed`.

  - Try using `tssh` in [Cygwin](https://www.cygwin.com/), [MSYS2](https://www.msys2.org/) or [Git Bash](https://www.atlassian.com/git/tutorials/git-bash).

  - Since `v0.1.21`, the default Windows version no longer supports Windows7, you need to download the version with the `win7` keyword in [Releases](https://github.com/trzsz/trzsz-ssh/releases) to use.

- If the `tssh` specific configuration items are configured in `~/.ssh/config`, and openssh report an error `Bad configuration option`.

  - You can add `#!!` prefix to the items, openssh will treat it as a comment, while `tssh` will treat it as one of the valid configurations.

### Contact

Feel free to email the author <lonnywong@qq.com>, or create an [issue](https://github.com/trzsz/trzsz-ssh/issues). Welcome to join the QQ group: 318578930.

### Sponsor

[❤️ Sponsor trzsz ❤️](https://github.com/trzsz), buy the author a drink 🍺 ? Thank you for your support!
