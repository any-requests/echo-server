// backup-open decrypts an echo-server encrypted database snapshot.
//
// The server seals /api/system/backup?encrypt=1 with AES-256-GCM in chunks,
// under a key HKDF-derived from the deployment's signing secret. The secret
// never leaves the server, so opening the file is an offline, operator-side
// operation: this command takes the secret and prints the SQLite bytes on
// stdout.
//
//	# the encrypted download
//	echo-server backup-open -key "$ECHO_SERVER_JWT_SECRET" -in backup.db.enc > backup.db
//	# when the secret lives in the database itself (no env override)
//	echo-server backup-open -key "$(sqlite3 echo.db "select value from config where key='jwt_secret'")" ...
//
// The chunk layout: one chunk per 1 MiB of plaintext, each chunk being
// nonce || ciphertext, concatenated with no length prefix. Each chunk is
// authenticated; a truncated file fails at the damaged chunk instead of
// silently producing a short database.
package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
)

const (
	keyInfo     = "echo-server-backup-v1"
	chunkBytes  = 1 << 20
	nonceLen    = 12
	gcmOverhead = 16
	chunkSealed = chunkBytes + nonceLen + gcmOverhead
)

func main() {
	keyStr := flag.String("key", "", "the deployment's signing secret (ECHO_SERVER_JWT_SECRET, or config.jwt_secret)")
	in := flag.String("in", "", "encrypted snapshot (default: stdin)")
	out := flag.String("out", "", "destination path for the SQLite file (default: stdout)")
	flag.Parse()

	if *keyStr == "" {
		fmt.Fprintln(os.Stderr, "usage: echo-server backup-open -key <signing secret> [-in file.enc] [-out file.db]")
		os.Exit(2)
	}
	if err := decrypt(*keyStr, *in, *out); err != nil {
		fmt.Fprintf(os.Stderr, "backup-open: %v\n", err)
		os.Exit(1)
	}
}

func decrypt(secret, inPath, outPath string) error {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, keyInfo, 32)
	if err != nil {
		return err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	if gcm.NonceSize() != nonceLen {
		return fmt.Errorf("unexpected nonce size %d", gcm.NonceSize())
	}

	var src io.Reader = os.Stdin
	if inPath != "" {
		f, err := os.Open(inPath)
		if err != nil {
			return err
		}
		defer f.Close()
		src = f
	}

	var dst io.Writer = os.Stdout
	if outPath != "" {
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		dst = f
	}

	br := bufio.NewReaderSize(src, chunkSealed)
	var total int64
	for {
		chunk := make([]byte, chunkSealed)
		n, rerr := io.ReadFull(br, chunk)
		if rerr == io.EOF {
			break
		}
		if rerr == io.ErrUnexpectedEOF {
			// A final short chunk is legitimate: the last plaintext chunk may
			// be smaller than 1 MiB, so its sealed size is smaller too. A file
			// truncated mid-chunk lands here as well, and gcm.Open rejects it.
			if n < nonceLen+gcmOverhead {
				return fmt.Errorf("truncated final chunk (%d bytes)", n)
			}
		} else if rerr != nil {
			return rerr
		}
		chunk = chunk[:n]
		nonce, ct := chunk[:nonceLen], chunk[nonceLen:]
		plain, err := gcm.Open(nil, nonce, ct, nil)
		if err != nil {
			return fmt.Errorf("chunk %d failed authentication (wrong key or damaged file): %w", total/chunkBytes, err)
		}
		if _, err := dst.Write(plain); err != nil {
			return err
		}
		total += int64(len(plain))
		if rerr == io.ErrUnexpectedEOF {
			// The short chunk is the file's last one.
			break
		}
		if n < chunkSealed {
			// This chunk was already short but ended exactly at EOF; the next
			// ReadFull will report io.EOF.
			if _, err := br.ReadByte(); errors.Is(err, io.EOF) {
				break
			}
			return errors.New("encrypted stream has trailing data after a short chunk")
		}
	}
	fmt.Fprintf(os.Stderr, "decrypted %d bytes\n", total)
	return nil
}
