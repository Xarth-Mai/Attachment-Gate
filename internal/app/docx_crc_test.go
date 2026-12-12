package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/png"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/Xarth-Mai/Attachment-Gate/internal/manifest"
)

func missingCRCWord(t *testing.T, signature []byte) []byte {
	t.Helper()
	var imageData, data bytes.Buffer
	if err := png.Encode(&imageData, image.NewRGBA(image.Rect(0, 0, 2, 2))); err != nil {
		t.Fatal(err)
	}
	picture := append(imageData.Bytes(), signature...)
	w := zip.NewWriter(&data)
	for name, content := range map[string]string{
		"[Content_Types].xml": `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
		"word/document.xml":   `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Protected source text</w:t></w:r></w:p></w:body></w:document>`,
	} {
		out, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(out, content); err != nil {
			t.Fatal(err)
		}
	}
	out, err := w.CreateRaw(&zip.FileHeader{Name: "word/media/image1.png", Method: zip.Store, CompressedSize64: uint64(len(picture)), UncompressedSize64: uint64(len(picture))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = out.Write(picture); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestDOCXCRCNormalizationIsOptInAndRescanned(t *testing.T) {
	for _, tc := range []struct {
		name             string
		enabled, malware bool
	}{{"strict default", false, false}, {"compatible", true, false}, {"normalized malware", true, true}} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			input := filepath.Join(root, "in", "crc")
			output := filepath.Join(root, "out", "crc")
			if err := os.MkdirAll(filepath.Join(input, "blobs"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Dir(output), 0700); err != nil {
				t.Fatal(err)
			}
			var needle []byte
			if tc.malware {
				needle = []byte("MALWARE-IN-PNG-FIXTURE")
			}
			original := missingCRCWord(t, needle)
			writeTestBatch(t, input, "crc", []testUpload{{ID: "source", Blob: "blob", Name: "source.docx", Data: original}})
			socket := startFakeClamdServer(t, &fakeClamd{needle: needle})
			setting := "false"
			if tc.enabled {
				setting = "true"
			}
			config := "schema_version: 1\nroots:\n  quarantine: " + filepath.Dir(input) + "\n  results: " + filepath.Dir(output) + "\narchives:\n  allow_docx_missing_image_crc: " + setting + "\nmalware:\n  socket: " + socket + "\n"
			configPath := filepath.Join(root, "config.yaml")
			if err := os.WriteFile(configPath, []byte(config), 0600); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { makeDirectoriesWritable(output) })
			if err := Scan(context.Background(), ScanOptions{Input: input, Output: output, ConfigPath: configPath}); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(filepath.Join(output, "manifest.json"))
			if err != nil {
				t.Fatal(err)
			}
			var got manifest.Manifest
			if err = json.Unmarshal(data, &got); err != nil {
				t.Fatal(err)
			}
			file := got.Files[0]
			if tc.malware {
				if file.Decision != "rejected" || file.Reason.Code != "malware_found" {
					t.Fatalf("unexpected rejection: %+v", file)
				}
				return
			}
			if !tc.enabled {
				if file.Decision != "approved" || file.Action != "copied" {
					t.Fatalf("expected unpatched OOXML approval: %+v", file)
				}
				return
			}
			sum := sha256.Sum256(original)
			if file.Decision != "approved" || file.Action != "normalized" || file.Normalization == nil || file.Normalization.SourceSHA256 != hex.EncodeToString(sum[:]) || file.Normalization.SourceSize != int64(len(original)) {
				t.Fatalf("normalization receipt: %+v", file)
			}
			approved := filepath.Join(output, "approved", *file.OutputPath)
			reader, err := zip.OpenReader(approved)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			for _, entry := range reader.File {
				r, err := entry.Open()
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.Copy(io.Discard, r)
				_ = r.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			source, err := os.ReadFile(filepath.Join(input, "blobs", "blob"))
			if err != nil || !bytes.Equal(source, original) {
				t.Fatal("upload was modified")
			}
		})
	}
}
