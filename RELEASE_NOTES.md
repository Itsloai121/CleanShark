First public version of CleanShark: Wireshark 4.6.10 with Clean View, for 64-bit Kali Linux.

**Install**

```bash
sudo apt update && sudo apt full-upgrade
wget https://github.com/Itsloai121/CleanShark/releases/download/v4.6.10-1/cleanshark_4.6.10-1_amd64.deb
sudo apt install ./cleanshark_4.6.10-1_amd64.deb
sudo usermod -aG wireshark "$USER"
```

Log out and back in, then start **CleanShark** from the applications menu.

**Check the download:** put `SHA256SUMS` next to the package and run `sha256sum --check --ignore-missing SHA256SUMS`. It should answer `OK`.

The `.source.tar.xz` file is the matching source code. You only need it if you want to build CleanShark yourself.
