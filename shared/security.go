package shared

import "time"

// SecurityOverview is GET /api/security: who gets into the server, who tries
// to, and who is allowed to.
type SecurityOverview struct {
	SSH    SSHSettings `json:"ssh"`
	Logins []SSHLogin  `json:"logins"` // newest first, last 30 days
	// Failed holds the worst addresses of the last 24 hours; the totals
	// count all of them.
	Failed          []SSHFailures `json:"failed"`
	FailedTotal     int           `json:"failed_total"`
	FailedAddresses int           `json:"failed_addresses"`
	LogError        string        `json:"log_error,omitempty"` // no readable SSH log
	Fail2Ban        Fail2Ban      `json:"fail2ban"`
	Users           []SystemUser  `json:"users"`
	Keys            []SSHKey      `json:"keys"`
}

type SSHSettings struct {
	Installed bool   `json:"installed"`
	Error     string `json:"error,omitempty"`
	Password  bool   `json:"password"`   // password logins accepted
	RootLogin string `json:"root_login"` // yes | keys | no
	Port      int    `json:"port"`
}

type SSHLogin struct {
	User        string    `json:"user"`
	Address     string    `json:"address"`
	Method      string    `json:"method"` // publickey | password | ...
	Fingerprint string    `json:"fingerprint,omitempty"`
	KeyName     string    `json:"key_name,omitempty"`
	At          time.Time `json:"at"`
	// NewAddress: the first login of this user from here in 30 days, though
	// they had signed in from elsewhere before.
	NewAddress bool `json:"new_address,omitempty"`
}

type SSHFailures struct {
	Address  string    `json:"address"`
	Attempts int       `json:"attempts"`
	Users    []string  `json:"users"` // a few of the names tried
	MoreUser int       `json:"more_users"`
	Last     time.Time `json:"last"`
	Banned   bool      `json:"banned"`
}

type Fail2Ban struct {
	Installed bool   `json:"installed"`
	Running   bool   `json:"running"`
	Version   string `json:"version,omitempty"`
	Error     string `json:"error,omitempty"`
	Jails     []Jail `json:"jails"`
	Bans      []Ban  `json:"bans"`
}

type Jail struct {
	Name     string `json:"name"`
	MaxRetry int    `json:"max_retry"`
	FindTime int    `json:"find_time"` // seconds
	BanTime  int    `json:"ban_time"`  // seconds, -1 for good
	Banned   int    `json:"banned"`
	Total    int    `json:"total"`
}

type Ban struct {
	Address string     `json:"address"`
	Jail    string     `json:"jail"`
	Until   *time.Time `json:"until,omitempty"` // nil: for good, or not known
}

type SystemUser struct {
	Name   string `json:"name"`
	Rights string `json:"rights"` // root | sudo | docker | user
	Keys   int    `json:"keys"`
	// Password: the account has one. Whether SSH takes it is SSH.Password.
	Password  bool       `json:"password"`
	Locked    bool       `json:"locked"`
	Temporary bool       `json:"temporary,omitempty"` // a Beacle temporary login
	LastLogin *time.Time `json:"last_login,omitempty"`
}

type SSHKey struct {
	User        string     `json:"user"`
	Name        string     `json:"name"` // the comment in the key
	Type        string     `json:"type"`
	Fingerprint string     `json:"fingerprint"`
	LastUsed    *time.Time `json:"last_used,omitempty"`
	// Limited: options in front of the key can keep its owner out.
	Limited bool `json:"-"`
}

type NewSystemUser struct {
	Name string `json:"name"`
	Sudo bool   `json:"sudo"`
	Key  string `json:"key"`
}

// SystemUserCreated: Password is empty when the account did not need one.
type SystemUserCreated struct {
	User     string `json:"user"`
	Password string `json:"password,omitempty"`
}
