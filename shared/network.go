package shared

// NetworkOverview is GET /api/network: interfaces, DNS and routes of a host.
type NetworkOverview struct {
	Interfaces []NetInterface `json:"interfaces"`
	DNS        []DNSServer    `json:"dns"`
	Routes     []NetRoute     `json:"routes"`
}

type NetInterface struct {
	Name string `json:"name"`
	// Kind: internet (holds the default route) | beacle | tailscale |
	// containers | private | other
	Kind      string   `json:"kind"`
	Up        bool     `json:"up"`
	Addresses []string `json:"addresses"`
	RxBytes   uint64   `json:"rx_bytes"` // since boot
	TxBytes   uint64   `json:"tx_bytes"`
}

type DNSServer struct {
	Server string `json:"server"`
	// MS is how long one lookup took; -1 when it did not answer.
	MS     float64 `json:"ms"`
	Source string  `json:"source"` // file or service that set it
}

type NetRoute struct {
	To   string `json:"to"` // CIDR, or "default"
	Via  string `json:"via,omitempty"`
	Dev  string `json:"dev"`
	Kind string `json:"kind"` // same words as NetInterface.Kind
}

// NetPort is a listening port and who can get to it.
type NetPort struct {
	Port      int      `json:"port"`
	Protocol  string   `json:"protocol"`
	Addresses []string `json:"addresses"`
	PID       int      `json:"pid,omitempty"`
	Process   string   `json:"process"`
	// StartedBy is a systemd unit or "container name".
	StartedBy string `json:"started_by,omitempty"`
	// Reach: internet | some (only Detail) | server | nobody | unknown
	Reach string `json:"reach"`
	// Why: loopback | address | no_firewall | rule | default | docker |
	// docker_rules | ipv6 | unknown
	Why       string `json:"why"`
	Detail    string `json:"detail,omitempty"` // addresses or networks let in
	Firewall  string `json:"firewall,omitempty"`
	Protected bool   `json:"protected"`
}

// NetConnection groups live TCP connections with one address.
type NetConnection struct {
	Address string `json:"address"`
	Port    int    `json:"port"` // ours when they came in, theirs when we went out
	Inbound bool   `json:"inbound"`
	Process string `json:"process"`
	Count   int    `json:"count"`
	// SSH: someone is signed in over SSH from here, so it is never blocked.
	SSH bool `json:"ssh,omitempty"`
}
