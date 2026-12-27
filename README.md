# WebFTP for QNAP

A two-pane FTP, FTPS and SFTP client that runs on an Intel or AMD based QNAP NAS.
It is a new program, not FileZilla code.

**Tested on one NAS only:** a QNAP TS-569 Pro running QTS 4.3.4 (4.3.4.2814). It may work on other Intel or
AMD models, but nobody has checked. ARM models are not supported.

## Install
1. Download `WebFTP_1.3.0.qpkg` from the [Releases page](https://github.com/ChrisGPlugs/webftp-qnap/releases).
2. In App Center, choose **Install Manually** and pick the file. It is not signed by QNAP, so expect a warning.

To update, install over the old version. Removing the app first deletes its saved sites.

## Open WebFTP
You need a QTS administrator account. There are two ways in.

**From the QTS desktop**
1. Sign in to QTS as an administrator.
2. Open the main menu and choose **WebFTP**. It opens in a window on the desktop.
3. It normally signs you in by itself. If it asks, use your QTS user name and password.

**Straight from a web browser**

From the QTS window, press **Open in new tab** (version 1.3.0 or later) and bookmark the page that opens. Or type the address:
1. Use the address you use for QTS, with WebFTP's port and nothing after it:
   - HTTPS: `https://YOUR-NAS-IP:8491/` (recommended, as it protects your password)
   - HTTP: `http://YOUR-NAS-IP:8490/`
2. Over HTTPS the browser may warn about the certificate, because the NAS uses its own. If you are
   sure it is your NAS, choose **Advanced** and continue.
3. Sign in with your QTS user name and password. If you are already signed in to QTS in that
   browser, WebFTP opens straight away.

Port 8491 only works with `https://` and port 8490 only with `http://`. Do not add `/cgi-bin/`.

## Connect to a server
1. Choose the protocol at the top, then fill in the server, user and password. Leave the port
   empty for the usual one. On a phone, tap **Quick connect** first.
2. Press **Connect**, or **Save** to test the connection and keep it under **Sites**.
3. Select files on either side, then press **Upload to server** or **Download to NAS**.

If QTS sign-in does not work, set a separate app password over SSH:

    /etc/init.d/WebFTP.sh set-password

Log file: `webftp.log` in the folder shown by
`/sbin/getcfg WebFTP Install_Path -f /etc/config/qpkg.conf`

## Saving a site
Fill in the boxes at the top and press Save. WebFTP connects first and offers to save the site
only if that works. If you are already connected, Save keeps the connection you are using.

## Layout
Drag the bars between the log, the file lists and the transfers, or the lines beside the Size and
Modified headings. Double-click one to put it back, or use Settings > Reset layout for all of them.
Drag the log up out of sight to hide it. Each browser remembers its own layout.

## Good to know
- Passive mode only; there is no active mode.
- The app runs with full rights to all shared folders, so only administrators can sign in.
  Do not forward ports 8490 or 8491 to the internet.
- Site passwords are encrypted in `data/sites.enc`. The key is beside it in `data/secret.key`,
  so protect copies of that folder. Removing the app deletes both.
- Queued transfers of saved sites survive a restart. Quick connections do not.

## Build
Needs Go 1.26 or later and QNAP's QDK (https://github.com/qnap-dev/QDK).

    CGO_ENABLED=0 GOARCH=amd64 go build -mod=vendor -trimpath -ldflags="-s -w -X main.version=1.3.0" -o qpkg/shared/webftp-x86_64 .
    CGO_ENABLED=0 GOARCH=386   go build -mod=vendor -trimpath -ldflags="-s -w -X main.version=1.3.0" -o qpkg/shared/webftp-x86 .
    cd qpkg && qbuild

`qpkg/qdk-fixes.patch` holds two small QDK fixes used for the supplied package: exact unpacking
of the data archive, and explicit paths for sourced files. `vendor/github.com/jlaffaye/ftp/parse.go`
has one marked change so that links reported by ProFTPD are recognised.

## Licence
Copyright (C) 2026 ChrisGPlugs

WebFTP is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 2 of
the License, or (at your option) any later version. It is distributed without any warranty.
See [LICENSE](LICENSE) for the full terms.

The libraries in `vendor` keep their own ISC and BSD licences, which are in their folders.
`qpkg/qdk-fixes.patch` changes QNAP's QDK, which is also GPL version 2 or later.
