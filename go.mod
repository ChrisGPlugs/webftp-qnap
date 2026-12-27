module webftp

go 1.26.0

require (
	github.com/jlaffaye/ftp v0.0.0
	github.com/pkg/sftp v0.0.0
	golang.org/x/crypto v0.54.0
	golang.org/x/crypto/x509roots/fallback v0.0.0
)

require (
	github.com/kr/fs v0.1.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/jlaffaye/ftp => ../dep/jlaffaye_ftp

replace github.com/pkg/sftp => ../dep/pkg_sftp

replace github.com/kr/fs => ../dep/kr_fs

replace golang.org/x/crypto => ../dep/golang_crypto

replace golang.org/x/crypto/x509roots/fallback => ../dep/golang_crypto/x509roots/fallback

replace golang.org/x/sys => ../dep/golang_sys

replace golang.org/x/term => ../dep/golang_term

replace golang.org/x/net => ../dep/golang_net

replace golang.org/x/text => ../dep/golang_text
