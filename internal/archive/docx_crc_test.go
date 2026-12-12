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

func TestValidateOOXMLLightweight(t *testing.T) {
	t.Run("accepts_zero_crc_jpeg_and_high_compression_xml", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("word/document.xml")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(bytes.Repeat([]byte("<w:p><w:r><w:t>ok</w:t></w:r></w:p>"), 2000)); err != nil {
			t.Fatal(err)
		}
		imgBody := []byte("\xff\xd8\xff\xe0jpegdata")
		img, err := zw.CreateRaw(&zip.FileHeader{
			Name:               "word/media/photo.jpg",
			Method:             zip.Store,
			CRC32:              0,
			CompressedSize64:   uint64(len(imgBody)),
			UncompressedSize64: uint64(len(imgBody)),
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := img.Write(imgBody); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "ok.docx")
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateOOXML(context.Background(), path, DefaultLimits(), 40_000_000, true); err != nil {
			t.Fatalf("ValidateOOXML rejected valid OOXML: %v", err)
		}
	})

	t.Run("rejects_corrupt_nonzero_crc_as_invalid", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("word/document.xml")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("<w:document/>")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		raw := buf.Bytes()
		// Corrupt the first byte of central/local CRC to a non-zero wrong value
		idx := bytes.Index(raw, []byte("PK\x01\x02"))
		if idx < 0 {
			t.Fatal("missing central header")
		}
		raw[idx+16] ^= 0xff
		path := filepath.Join(t.TempDir(), "corrupt.docx")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateOOXML(context.Background(), path, DefaultLimits(), 40_000_000, true); ErrorCode(err) != CodeInvalid {
			t.Fatalf("expected CodeInvalid, got %v", err)
		}
	})

	t.Run("rejects_unsafe_path", func(t *testing.T) {
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		w, err := zw.Create("../evil.xml")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "traversal.docx")
		if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := ValidateOOXML(context.Background(), path, DefaultLimits(), 40_000_000, true); ErrorCode(err) != CodeUnsafePath {
			t.Fatalf("expected CodeUnsafePath, got %v", err)
		}
	})
}
