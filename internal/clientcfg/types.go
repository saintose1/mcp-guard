package clientcfg

// Format identifies the configuration file format for an AI harness.
type Format string

const (
	FormatJSONMCPServers Format = "json_mcpservers"
	FormatTOMLCodex      Format = "toml_codex"
	FormatJSONCOpenCode  Format = "jsonc_opencode"
)

// Harness identifiers supported natively by MCP-Guard.
const (
	HarnessAntigravity   = "antigravity"
	HarnessCodex         = "codex"
	HarnessOpenCode      = "opencode"
	HarnessClaudeCode    = "claude-code"
	HarnessClaudeDesktop = "claude"
	HarnessCursor        = "cursor"
)

// ClientTarget represents a discovered MCP client configuration file.
type ClientTarget struct {
	Client string `json:"client"`
	Name   string `json:"name,omitempty"`
	Path   string `json:"path"`
	Format Format `json:"format,omitempty"`
}

// ServerInfo describes a single MCP server entry parsed from a harness config file.
type ServerInfo struct {
	Name       string            `json:"name"`
	Transport  string            `json:"transport"` // "stdio" | "remote"
	Wrapped    bool              `json:"wrapped"`
	Command    string            `json:"command,omitempty"`     // effective unwrapped command
	Args       []string          `json:"args,omitempty"`        // effective unwrapped args
	RawCommand string            `json:"raw_command,omitempty"` // actual command in config
	RawArgs    []string          `json:"raw_args,omitempty"`    // actual args in config
	URL        string            `json:"url,omitempty"`         // remote URL if transport=="remote"
	Env        map[string]string `json:"env,omitempty"`
	Disabled   bool              `json:"disabled,omitempty"`
	ConfigPath string            `json:"config_path,omitempty"` // exact source file provenance (MG-050)
	Scope      string            `json:"scope,omitempty"`       // "global" | "project"
}

// HarnessServerSummary is the compact server view exposed by /api/harnesses and status.
type HarnessServerSummary struct {
	Name       string `json:"name"`
	Transport  string `json:"transport"`
	Wrapped    bool   `json:"wrapped"`
	URL        string `json:"url,omitempty"`
	Command    string `json:"command,omitempty"`
	ConfigPath string `json:"config_path,omitempty"`
	Scope      string `json:"scope,omitempty"`
}

// HarnessStatus summarizes discovery and protection coverage for one AI harness.
type HarnessStatus struct {
	ConfigPaths      []string               `json:"config_paths,omitempty"`
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	Format           Format                 `json:"format"`
	ConfigPath       string                 `json:"config_path"`
	Installed        bool                   `json:"installed"`
	ScannedSources   int                    `json:"scanned_sources"`
	Errors           []string               `json:"errors,omitempty"`
	TotalServers     int                    `json:"total_servers"`
	WrappedServers   int                    `json:"wrapped_servers"`
	UnwrappedServers int                    `json:"unwrapped_servers"`
	RemoteServers    int                    `json:"remote_servers"`
	ActiveInHub      bool                   `json:"active_in_hub"`
	RecentlyObserved bool                   `json:"recently_observed,omitempty"`
	Servers          []HarnessServerSummary `json:"servers"`
	DetailedServers  []ServerInfo           `json:"-"`
}

// WrapOptions configures wrapping of MCP client entries.
type WrapOptions struct {
	GuardBinary string
	PolicyPath  string
	Preset      string
	PinMode     string
	Dashboard   bool
	DryRun      bool
}

// WrapResult reports changes made to a client configuration file.
type WrapResult struct {
	Client         string   `json:"client"`
	Name           string   `json:"name,omitempty"`
	Path           string   `json:"path"`
	Format         Format   `json:"format,omitempty"`
	BackupPath     string   `json:"backup_path,omitempty"`
	WrappedServers []string `json:"wrapped_servers,omitempty"`
	SkippedServers []string `json:"skipped_servers,omitempty"`
	Diff           string   `json:"diff,omitempty"`
	Changed        bool     `json:"changed"`
}

// UnwrapResult reports the outcome of restoring an MCP client configuration.
type UnwrapResult struct {
	Client       string   `json:"client"`
	Name         string   `json:"name,omitempty"`
	Path         string   `json:"path"`
	Format       Format   `json:"format,omitempty"`
	RestoredFrom string   `json:"restored_from,omitempty"`
	Unwrapped    []string `json:"unwrapped,omitempty"`
	Changed      bool     `json:"changed"`
}

// Adapter encapsulates parsing, wrapping, and in-place unwrapping for one config format.
type Adapter interface {
	Format() Format
	BackupExt() string
	Inspect(raw []byte) ([]ServerInfo, error)
	Wrap(raw []byte, opts WrapOptions) ([]byte, *WrapResult, error)
	UnwrapInPlace(raw []byte) ([]byte, []string, bool, error)
}
