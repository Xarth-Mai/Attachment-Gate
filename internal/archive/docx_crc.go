package archive

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"image/png"
	"io"
	"os"
	"regexp"
)

type ImageCRC struct {
	Name  string
	CRC32 uint32
}

var wordPNGName = regexp.MustCompile(`(?i)^word/media/[^/]+\.png$`)

func wordPNG(name string) bool { return wordPNGName.MatchString(name) }

func validPNGBytes(data []byte, maxPixels uint64) bool {
	if maxPixels == 0 {
		return false
	}
	cfg, err := png.DecodeConfig(bytes.NewReader(data))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || uint64(cfg.Width) > maxPixels/uint64(cfg.Height) {
		return false
	}
	_, err = png.Decode(bytes.NewReader(data))
	return err == nil
}

func validPNG(path string, maxPixels uint64) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	cfg, err := png.DecodeConfig(f)
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 || uint64(cfg.Width) > maxPixels/uint64(cfg.Height) {
		return false
	}
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return false
	}
	_, err = png.Decode(f)
	return err == nil
}

// NormalizeImageCRCs changes only zero local/central CRC fields, retaining all payload and metadata bytes
func NormalizeImageCRCs(ctx context.Context, source, destination, sourceSHA string, repairs []ImageCRC) (err error) {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	stat, err := input.Stat()
	if err != nil {
		return err
	}
	output, err := os.OpenFile(destination, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := output.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(destination)
		}
	}()
	hash := sha256.New()
	n, err := copyAtMost(ctx, io.MultiWriter(output, hash), input, stat.Size())
	if err != nil {
		return err
	}
	if n != stat.Size() || hex.EncodeToString(hash.Sum(nil)) != sourceSHA {
		return errors.New("DOCX input changed during CRC normalization")
	}
	reader, err := zip.OpenReader(source)
	if err != nil {
		return err
	}
	defer reader.Close()
	eocd := make([]byte, 22)
	eocdOffset := stat.Size() - 22 - int64(len(reader.Comment))
	if eocdOffset < 0 {
		return zip.ErrFormat
	}
	if _, err = output.ReadAt(eocd, eocdOffset); err != nil {
		return err
	}
	if string(eocd[:4]) != "PK\x05\x06" {
		return zip.ErrFormat
	}
	start := eocdOffset - int64(binary.LittleEndian.Uint32(eocd[12:16]))
	if start < 0 || start != int64(binary.LittleEndian.Uint32(eocd[16:20])) {
		return zip.ErrFormat
	}
	pending := make(map[string]uint32, len(repairs))
	for _, repair := range repairs {
		pending[repair.Name] = repair.CRC32
	}
	for position := start; position < eocdOffset; {
		if err := contextError(ctx); err != nil {
			return err
		}
		header := make([]byte, 46)
		if _, err = output.ReadAt(header, position); err != nil {
			return err
		}
		if string(header[:4]) != "PK\x01\x02" {
			return zip.ErrFormat
		}
		nameSize := int64(binary.LittleEndian.Uint16(header[28:30]))
		next := position + 46 + nameSize + int64(binary.LittleEndian.Uint16(header[30:32])) + int64(binary.LittleEndian.Uint16(header[32:34]))
		if next > eocdOffset {
			return zip.ErrFormat
		}
		name := make([]byte, nameSize)
		if _, err = output.ReadAt(name, position+46); err != nil {
			return err
		}
		if value, exists := pending[string(name)]; exists {
			if binary.LittleEndian.Uint32(header[16:20]) != 0 || binary.LittleEndian.Uint16(header[10:12]) != zip.Store || binary.LittleEndian.Uint16(header[8:10])&8 != 0 {
				return zip.ErrFormat
			}
			localOffset := int64(binary.LittleEndian.Uint32(header[42:46]))
			local := make([]byte, 30)
			if _, err = output.ReadAt(local, localOffset); err != nil {
				return err
			}
			if string(local[:4]) != "PK\x03\x04" || binary.LittleEndian.Uint32(local[14:18]) != 0 ||
				binary.LittleEndian.Uint16(local[8:10]) != zip.Store || binary.LittleEndian.Uint16(local[6:8])&8 != 0 ||
				binary.LittleEndian.Uint32(local[18:22]) != binary.LittleEndian.Uint32(header[20:24]) ||
				binary.LittleEndian.Uint32(local[22:26]) != binary.LittleEndian.Uint32(header[24:28]) ||
				int64(binary.LittleEndian.Uint16(local[26:28])) != nameSize {
				return zip.ErrFormat
			}
			localName := make([]byte, nameSize)
			if _, err = output.ReadAt(localName, localOffset+30); err != nil {
				return err
			}
			if string(localName) != string(name) {
				return zip.ErrFormat
			}
			crc := make([]byte, 4)
			binary.LittleEndian.PutUint32(crc, value)
			if _, err = output.WriteAt(crc, position+16); err != nil {
				return err
			}
			if _, err = output.WriteAt(crc, localOffset+14); err != nil {
				return err
			}
			delete(pending, string(name))
		}
		position = next
	}
	if len(pending) != 0 || len(repairs) == 0 {
		return zip.ErrFormat
	}
	return output.Sync()
}
