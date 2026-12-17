package protocol

type ComposeServiceStatus struct {
	Name       string `json:"name"`
	Service    string `json:"service"`
	State      string `json:"state"`
	Status     string `json:"status"`
	Health     string `json:"health,omitempty"`
	Publishers string `json:"publishers,omitempty"`
}

type ComposeStatusResponse struct {
	Name     string                 `json:"name"`
	Services []ComposeServiceStatus `json:"services"`
	Error    string                 `json:"error,omitempty"`
}

type ComposeLogsResponse struct {
	Name  string `json:"name"`
	Lines int    `json:"lines"`
	Logs  string `json:"logs"`
	Error string `json:"error,omitempty"`
}

type ComposeDownRequest struct {
	Name          string `json:"name"`
	RemoveVolumes bool   `json:"remove_volumes,omitempty"`
}

type ComposeDownResponse struct {
	Success bool   `json:"success"`
	Output  string `json:"output"`
	Error   string `json:"error,omitempty"`
}
