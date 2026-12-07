// Package assets embeds the complete offline interface into the executable.
package assets

import (
	"embed"
	"io/fs"
)

//go:embed ui
var bundled embed.FS

func FS() fs.FS {
	files, err := fs.Sub(bundled, "ui")
	if err != nil {
		panic(err)
	}
	return files
}
