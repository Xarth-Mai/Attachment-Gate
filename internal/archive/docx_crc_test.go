package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestDOCXMissingImageCRC(t *testing.T) {
	var picture bytes.Buffer
	if err := png.Encode(&picture, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, member string
		body         []byte
		crc          uint32
		method       uint16
		pixels       uint64
		allowed      bool
	}{
		{"valid omitted PNG", "word/media/image1.png", picture.Bytes(), 0, zip.Store, 100, true},
		{"corrupt PNG", "word/media/image1.png", []byte("not PNG"), 0, zip.Store, 100, false},
		{"nonzero CRC", "word/media/image1.png", picture.Bytes(), 1, zip.Store, 100, false},
		{"non-image member", "word/document.xml", picture.Bytes(), 0, zip.Store, 100, false},
		{"pixel limit", "word/media/image1.png", picture.Bytes(), 0, zip.Store, 1, false},
		{"outside Word media", "media/image1.png", picture.Bytes(), 0, zip.Store, 100, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var data bytes.Buffer
			writer := zip.NewWriter(&data)
			header := &zip.FileHeader{Name: tc.member, Method: tc.method, CRC32: tc.crc, CompressedSize64: uint64(len(tc.body)), UncompressedSize64: uint64(len(tc.body))}
			out, err := writer.CreateRaw(header)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = out.Write(tc.body); err != nil {
				t.Fatal(err)
			}
			if err = writer.Close(); err != nil {
				t.Fatal(err)
			}
			root := t.TempDir()
			source := filepath.Join(root, "source.docx")
			if err = os.WriteFile(source, data.Bytes(), 0600); err != nil {
				t.Fatal(err)
			}
			if _, _, err = Extract(context.Background(), source, filepath.Join(root, "strict"), DefaultLimits()); ErrorCode(err) != CodeChecksum {
				t.Fatalf("strict extraction accepted: %v", err)
			}
			_, stats, err := ExtractDOCX(context.Background(), source, filepath.Join(root, "compatible"), DefaultLimits(), tc.pixels)
			if !tc.allowed {
				if err == nil {
					t.Fatal("unsafe omitted CRC accepted")
				}
				return
			}
			if err != nil || len(stats.MissingImageCRCs) != 1 {
				t.Fatalf("stats=%+v error=%v", stats, err)
			}
			sum := sha256.Sum256(data.Bytes())
			normalized := filepath.Join(root, "normalized.docx")
			if err = NormalizeImageCRCs(context.Background(), source, normalized, hex.EncodeToString(sum[:]), stats.MissingImageCRCs); err != nil {
				t.Fatal(err)
			}
			actual, err := os.ReadFile(normalized)
			if err != nil {
				t.Fatal(err)
			}
			if len(actual) != data.Len() {
				t.Fatal("normalization changed archive length")
			}
			reader, err := zip.OpenReader(normalized)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			part, err := reader.File[0].Open()
			if err != nil {
				t.Fatal(err)
			}
			defer part.Close()
			payload, err := io.ReadAll(part)
			if err != nil || !bytes.Equal(payload, tc.body) {
				t.Fatalf("PNG payload changed: %v", err)
			}
		})
	}
}
