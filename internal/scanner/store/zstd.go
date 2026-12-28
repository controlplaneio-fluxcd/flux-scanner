// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package store

import (
	"errors"
	"io"

	"github.com/klauspost/compress/zstd"
)

// maxWindow is the largest zstd window that a file of the store can ask
// for. It bounds the memory that reading a file takes, whatever its
// header says. Compress stays far below it.
const maxWindow = 32 << 20

// Compress writes src to dst as zstd with a checksum of the content.
// It is how every file of the store is written, and how an SBOM is
// compressed before it is uploaded.
func Compress(dst io.Writer, src io.Reader) error {
	enc, err := zstd.NewWriter(dst, zstd.WithEncoderCRC(true), zstd.WithEncoderConcurrency(1))
	if err != nil {
		return err
	}
	if _, err := io.Copy(enc, src); err != nil {
		return errors.Join(err, enc.Close())
	}
	return enc.Close()
}

// Decompress returns a reader of the content of src, which was written
// with Compress. A read fails when the content is damaged or cut short.
// The caller closes the reader.
func Decompress(src io.Reader) (io.ReadCloser, error) {
	dec, err := zstd.NewReader(src,
		zstd.WithDecoderConcurrency(1),
		zstd.WithDecoderMaxWindow(maxWindow),
	)
	if err != nil {
		return nil, err
	}
	return dec.IOReadCloser(), nil
}
