package version

import "runtime"

var (
	// Version is the semantic version of c2ray, overridden via -ldflags at build time.
	Version = "0.5.1-dev"
	// Commit is the git commit hash, overridden via -ldflags at build time.
	Commit = "none"
	// BuildDate is the UTC build timestamp, overridden via -ldflags at build time.
	BuildDate = "unknown"
)

// Info describes build and runtime metadata exposed by the API.
type Info struct {
	Version   string `json:"version"`
	Commit    string `json:"commit"`
	BuildDate string `json:"build_date"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

// Current returns the runtime version and platform details.
func Current() Info {
	return Info{
		Version:   Version,
		Commit:    Commit,
		BuildDate: BuildDate,
		GoVersion: runtime.Version(),
		OS:        runtime.GOOS,
		Arch:      runtime.GOARCH,
	}
}
