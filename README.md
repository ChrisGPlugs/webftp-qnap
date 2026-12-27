# WebFTP for QNAP

A two-pane FTP, FTPS and SFTP client that runs on an Intel or AMD based QNAP NAS.
It is a new program, not FileZilla code.

**Tested on one NAS only:** a QNAP TS-569 Pro running QTS 4.3.4 (4.3.4.2814). It may work on other Intel or
AMD models, but nobody has checked. ARM models are not supported.

## Install
1. App Center > Install Manually (icon at the top right) > choose `WebFTP_1.2.0.qpkg`
   from the [Releases page](https://github.com/ChrisGPlugs/webftp-qnap/releases).
2. Open WebFTP from the QTS main menu, or go to `http://NAS-ADDRESS:8490` (HTTPS: `8491`).
3. Sign in with a QTS administrator account.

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

    CGO_ENABLED=0 GOARCH=amd64 go build -mod=vendor -trimpath -ldflags="-s -w -X main.version=1.2.0" -o qpkg/shared/webftp-x86_64 .
    CGO_ENABLED=0 GOARCH=386   go build -mod=vendor -trimpath -ldflags="-s -w -X main.version=1.2.0" -o qpkg/shared/webftp-x86 .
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
