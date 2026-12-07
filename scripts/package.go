//go:build ignore

// Build portable release archives with no user data, using the standard library.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	for _, target := range os.Args[1:] {
		if err := pack(target); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}

func pack(target string) (err error) {
	parts := strings.Split(target, "/")
	if len(parts) != 2 {
		return fmt.Errorf("invalid target %q", target)
	}
	platform, arch := parts[0], parts[1]
	if (platform != "windows" && platform != "linux" && platform != "darwin") || (arch != "amd64" && arch != "arm64") {
		return fmt.Errorf("unsupported release target %q", target)
	}
	name := "nikvpn-war-" + platform + "-" + arch
	binary := name
	if platform == "windows" {
		binary += ".exe"
	}
	archive := filepath.Join("dist", name+".zip")
	f, err := os.Create(archive)
	if err != nil {
		return err
	}
	z := zip.NewWriter(f)
	defer func() {
		if closeErr := z.Close(); err == nil {
			err = closeErr
		}
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			_ = os.Remove(archive)
		}
	}()
	add := func(source, dest string, mode fs.FileMode) error {
		body, readErr := os.ReadFile(source)
		if readErr != nil {
			return readErr
		}
		h := &zip.FileHeader{Name: name + "/" + filepath.ToSlash(dest), Method: zip.Deflate}
		h.SetMode(mode)
		w, createErr := z.CreateHeader(h)
		if createErr != nil {
			return createErr
		}
		_, writeErr := w.Write(body)
		return writeErr
	}
	if err = add(filepath.Join("dist", binary), binary, 0755); err != nil {
		return err
	}
	body, err := os.ReadFile(filepath.Join("dist", binary))
	if err != nil {
		return err
	}
	w, err := z.Create(name + "/SHA256SUMS")
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(w, "%x  %s\n", sha256.Sum256(body), binary); err != nil {
		return err
	}
	for _, doc := range []string{"README.md", "LICENSE", "THIRD_PARTY.md"} {
		if err = add(doc, doc, 0644); err != nil {
			return err
		}
	}
	if err = add("internal/assets/ui/THIRD-PARTY-LICENSES.txt", "THIRD-PARTY-LICENSES.txt", 0644); err != nil {
		return err
	}
	for _, installer := range []string{"install.sh", "install.ps1"} {
		if err = add(filepath.Join("scripts", installer), filepath.Join("scripts", installer), 0644); err != nil {
			return err
		}
	}
	if platform == "windows" {
		if err = add("start-windows.cmd", "start-windows.cmd", 0644); err != nil {
			return err
		}
	} else if platform == "linux" {
		if err = add("scripts/install-linux.sh", "scripts/install-linux.sh", 0755); err != nil {
			return err
		}
	}
	// Include operating documentation, not internal checkpoints or local paths.
	for _, doc := range []string{"OPERATIONS.fa.md", "CAPABILITIES.md", "SECURITY.md", "API.md", "VALIDATION.md", "images/dashboard.png"} {
		if err = add(filepath.Join("docs", doc), filepath.Join("docs", doc), 0644); err != nil {
			return err
		}
	}
	fmt.Println("Packaged " + archive)
	return nil
}
