package cli

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

func writeReportBytes(stdout io.Writer, outputPath string, data []byte) error {
	if outputPath == "" || outputPath == "-" {
		if stdout == nil {
			return errors.New("followit: nil output writer")
		}
		n, err := stdout.Write(data)
		if err != nil {
			return err
		}
		if n != len(data) {
			return io.ErrShortWrite
		}
		return nil
	}
	return atomicWriteFile(outputPath, data)
}

func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	f, err := os.CreateTemp(dir, "."+base+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	keep := false
	defer func() {
		if !keep {
			_ = os.Remove(tmp)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	keep = true
	return nil
}

func openStreamOutput(stdout io.Writer, outputPath string) (io.Writer, func() error, error) {
	if outputPath == "" || outputPath == "-" {
		if stdout == nil {
			return nil, nil, errors.New("followit: nil output writer")
		}
		return stdout, func() error { return nil }, nil
	}
	f, err := os.Create(outputPath)
	if err != nil {
		return nil, nil, err
	}
	return f, f.Close, nil
}
