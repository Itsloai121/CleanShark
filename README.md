<div align="center">

<img src="assets/banner.svg" alt="CleanShark: Wireshark that explains every packet in plain words" width="100%">

<br>

**An unofficial build of Wireshark for Kali Linux that turns each network packet into one plain sentence and warns you about risky ones.**

![C++](https://img.shields.io/badge/C%2B%2B_%7C_Lua-5b3fd1?style=for-the-badge) ![Platform](https://img.shields.io/badge/platform-Kali_Linux_64--bit-5b3fd1?style=for-the-badge) ![Version](https://img.shields.io/badge/version-4.6.10--1-5b3fd1?style=for-the-badge) ![License](https://img.shields.io/badge/license-GPL--2.0-5b3fd1?style=for-the-badge)

| 14 | 9 | 6 | 0 |
|:---:|:---:|:---:|:---:|
| security warnings | problems explained | traffic types, colour-coded | changes to your normal Wireshark |

[Introduction](#-part-1--introduction) · [Use it safely](#-part-2--how-to-use-it-and-run-it-safely) · [How it works](#-part-3--deep-dive-how-it-works) · [Security & scope](#-part-4--security-scope--metadata)

<img src="assets/demo.gif" alt="Clicking through packets in CleanShark: the card on the right explains a secure connection, then warns about a password sent without encryption" width="100%">

<sub>Recorded on Kali Linux with made-up sample traffic. No real network was captured.</sub>

</div>

---

## 💡 Part 1 · Introduction

### The problem

Everything your computer sends over a network travels in small pieces called **packets**. **Wireshark** is the best-known program for looking inside them. But it shows them the way engineers describe them: `51000 → 443 [SYN] Seq=0 Win=64240 Len=0`. A beginner can't tell whether that is normal or dangerous.

### The idea

Add a translator. CleanShark keeps all of Wireshark and adds a **Clean View** next to it. Click a packet and read what happened, who was involved, and whether something is wrong.

<img src="assets/how-it-helps.svg" alt="Raw packet bytes go through the Clean View plugin and become one plain sentence with a warning" width="100%">

| What you get | Why it helps |
|---|---|
| **One sentence per packet** | "Your PC starts a secure (encrypted) connection to shop.example.com" instead of codes |
| **Names instead of numbers** | It says *your PC*, *your router* and website names, and learns them from the traffic |
| **Security warnings** | Passwords sent without encryption, port scans, faked addresses and more |
| **Hide noise** | One button hides the background chatter so the interesting packets stand out |
| **Full details tab** | The complete Wireshark view is one click away when you are ready for it |

### The goal

> Anyone should be able to open a capture and understand what their computer was doing.

### How it compares

| | CleanShark | Wireshark |
|---|:---:|:---:|
| Reads the same capture files | ✅ | ✅ |
| Shows every technical detail | ✅ | ✅ |
| Explains each packet in a sentence | ✅ | ❌ |
| Warns about passwords sent in the open | ✅ | ❌ |
| Made and supported by the Wireshark project | ❌ | ✅ |
| Windows, macOS and other Linux packages | ❌ | ✅ |

<sub>Checked December 2026 with Wireshark 4.6.10 and the <a href="https://www.wireshark.org/docs/wsug_html_chunked/">Wireshark User's Guide</a>.</sub>

<details>
<summary><b>More pictures</b></summary>

<br>

<img src="assets/screen-alert.png" alt="A login form is selected and the card warns that a password was sent without encryption" width="100%">

<img src="assets/screen-secure.png" alt="An encrypted connection is selected and the card says that only the two ends can read it" width="100%">

</details>

---

## 🚀 Part 2 · How to use it and run it safely

### What you need

| Requirement | Why |
|---|---|
| Kali Linux, 64-bit Intel or AMD, up to date | The package is built against Kali's current libraries |
| Permission to look at the network | Captured traffic can contain other people's private data |

### Install

**1. Update Kali**, so the libraries match:

```bash
sudo apt update && sudo apt full-upgrade
```

**2. Download the package:**

```bash
wget https://github.com/Itsloai121/CleanShark/releases/latest/download/cleanshark_4.6.10-1_amd64.deb
```

**3. Install it:**

```bash
sudo apt install ./cleanshark_4.6.10-1_amd64.deb
```

**4. Allow yourself to capture**, then log out and back in:

```bash
sudo usermod -aG wireshark "$USER"
```

### Use it

Start **CleanShark** from the applications menu, or open a saved capture with:

```bash
cleanshark my-capture.pcapng
```

Double-click a network name, often `eth0`, to start capturing. Click any packet to read its card on the right.

### Run it safely

> [!WARNING]
> Capture only networks you own or have permission to test. Reading other people's traffic without permission is against the law in many countries.

- ✅ Don't run it with `sudo`. Step 4 gives your account the one permission it needs.
- ✅ Treat capture files as private. They can contain passwords, addresses and messages.
- ✅ Update CleanShark when a new version appears here. `apt upgrade` does **not** update it.

> [!TIP]
> No warning doesn't mean safe. Clean View looks for 14 known signs of trouble, and it can miss others.

<details>
<summary><b>What it warns about</b></summary>

<br>

| Warning | What it means |
|---|---|
| Web login or form with a password | It was sent without encryption, so anyone on the way can read it |
| FTP, Telnet, POP3, IMAP or SMTP login | Old services that send passwords in the open |
| Risky port | A connection to a port that hacking tools often use, such as 4444 |
| Port scan | One device tried 15 or more ports on another |
| Network sweep | One device tried the same port on 15 or more local devices |
| Possible ARP spoofing | Two devices claim the same address, a trick for spying on traffic |
| Unusually long website name | Can be data smuggled out through name lookups |
| File sharing to the internet | Windows file sharing should stay inside your network |
| Remote access from the internet | Someone outside is trying to reach a login port |

</details>

<details>
<summary><b>Something went wrong?</b></summary>

<br>

| What you see | What to do |
|---|---|
| No networks are listed, or "permission denied" | Do step 4, then log out and back in. Check with `groups`: it must list `wireshark` |
| `apt` says it can't satisfy the dependencies | Run step 1 again. If it still fails, Kali has moved on: [open an issue](https://github.com/Itsloai121/CleanShark/issues) and a new package can be built |
| The Clean View tab stays empty | Click a packet in the list. If it's still empty, look for an old copy of `clean_view.lua` in `~/.local/lib/wireshark/plugins` and remove it |
| You want the starting layout back | Close CleanShark, delete `~/.config/wireshark/profiles/Clean View`, and start it again |
| It says "your PC" for the wrong device | The capture is from another computer. Start it with `CLEANVIEW_ME="ips=192.168.1.10;gw=192.168.1.1;dns=192.168.1.1" cleanshark file.pcapng`, using that computer's addresses |

</details>

---

## 🔬 Part 3 · Deep-dive: how it works

### The big picture

```mermaid
flowchart TD
    A["Packet"] --> B["Wireshark<br>decodes it"]
    B --> C["Clean View<br>plugin"]
    C --> D["Sentence<br>and warnings"]
    D --> E["Card in<br>the window"]
```

**1. Wireshark decodes the packet.** This part is untouched, so the technical details are Wireshark's own.

**2. The plugin reads the result.** `clean_view.lua` looks at the decoded fields, picks the sentence that fits, and checks for warnings. It remembers earlier packets, which is how it notices a port scan.

**3. The window shows a card.** A new panel, written in C++, draws the sentence, the warnings and the key facts.

**4. It knows your computer.** At the start, it reads your own address, your router and your name servers from Linux, so it can write "your PC" instead of a number.

<details>
<summary><b>How the package is made</b></summary>

<br>

GitHub builds it from start to finish on a fresh Kali machine, and you can read every step in [build.yml](.github/workflows/build.yml):

1. Download Wireshark 4.6.10 from its official source and stop if it isn't the exact expected version.
2. Add the changes in `patches/` and the new files in `src/`.
3. Compile only the window and the capture helper.
4. Install the finished package on a second clean Kali, open a sample capture, and read the words on the screen to check that packets are explained.

To build it yourself on Kali:

```bash
sudo apt install $(cat packaging/build-deps.txt)
```

```bash
sh packaging/get-source.sh && sh packaging/build-deb.sh
```

The package appears in `dist/`.

</details>

<details>
<summary><b>What each file does</b></summary>

<br>

```text
plugin/clean_view.lua      turns decoded packets into sentences and warnings
src/clean_card_view.*      the Clean View card in the window
src/clean_net_info.*       finds your address, router and name servers on Linux
patches/clean-view.patch   connects the card to Wireshark's window, purple theme
profile/Clean View/        columns, row colours, filter buttons
packaging/                 download, compile, package, menu entry, icon
tests/make_sample.py       writes the made-up sample capture
tests/test_plugin.py       checks the sentences, warnings and filter buttons
tests/test_net_info.cpp    checks the Linux network code
tests/installed.sh         checks the installed package like a user would
versions.env               the exact Wireshark version it is built from
```

</details>

<details>
<summary><b>What is different from normal Wireshark</b></summary>

<br>

- The packet details pane has two tabs: **Clean View** and **Full details**.
- A dark purple theme is always on.
- The start page has no side panel with tips, events and sponsor messages.
- Command-line tools such as `tshark` are not included, because Kali already has them.

</details>

---

## 🔒 Part 4 · Security, Scope & Metadata

### Security

| Question | Answer |
|---|---|
| **What files does it read or change?** | It installs into `/opt/cleanshark` and adds a "Clean View" profile to `~/.config/wireshark`. Your other profiles stay as they are |
| **Does it use the internet?** | Clean View doesn't. It works from the packets alone |
| **Does it need special permissions?** | Only its small capture helper has network permissions, and only members of the `wireshark` group can run it. Kali's own Wireshark can be set up the same way |
| **Does it store personal data or passwords?** | Only in captures that you choose to save |

**Check your download.** `SHA256SUMS` on the [release page](https://github.com/Itsloai121/CleanShark/releases/latest) lists the correct fingerprint. Put it next to the package and run:

```bash
sha256sum --check --ignore-missing SHA256SUMS
```

**Uninstall:** `sudo apt remove cleanshark`. Your normal Wireshark stays.

**Found a bug?** Open an [issue](https://github.com/Itsloai121/CleanShark/issues). **Found a security problem?** Report it privately from the repo's [Security tab](https://github.com/Itsloai121/CleanShark/security), so it can be fixed before everyone knows about it.

### Scope

| ✅ It does | ❌ It doesn't |
|---|---|
| Explain common traffic: web, names, connections, ping, local network | Explain every one of the thousands of protocols in detail |
| Warn about well-known risky signs | Block traffic or replace a security product |
| Install next to Kali's Wireshark | Open encrypted messages |

**Known limits:** English only. Dark theme only. Kali changes often, so a package can stop installing after big library updates until it is built again.

### Metadata

| | |
|---|---|
| **Version** | 4.6.10-1 (Wireshark 4.6.10, first CleanShark build) |
| **Status** | Working, first release |
| **Language** | C++ with Qt 6, Lua |
| **Tested on** | Every change is built and tested on a clean Kali Linux by GitHub |
| **License** | [GPL-2.0-or-later](LICENSE), the same as Wireshark. The matching source code is attached to each release |
| **Author** | [Itsloai121](https://github.com/Itsloai121) for Clean View. Wireshark is by [Gerald Combs and contributors](https://www.wireshark.org/about.html) |

CleanShark is unofficial. The Wireshark project did not make it and does not support it. "Wireshark" is a registered trademark and is used here only to say what this is built from.

<details>
<summary><b>Changelog</b></summary>

<br>

| Version | What changed |
|---|---|
| **4.6.10-1** | First public version, for Kali Linux |

</details>

---

<div align="center">

**More from Itsloai121**

[Zenmap Glass](https://github.com/Itsloai121/ZenmapGlass): Zenmap that teaches you Nmap while you scan
<br>
[WinCore](https://github.com/Itsloai121/WinCore): seven small native tools for Windows

</div>
