package web

import (
	"embed"
	_ "embed"
)

//go:embed index.html
var IndexHTML []byte

//go:embed detail.html
var DetailHTML []byte

//go:embed static/detail.js
var DetailJS []byte

// Static holds embedded front-end assets so the binary stays self-contained.
//
//go:embed static
var Static embed.FS
