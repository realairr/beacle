package shared

import "time"

// Databases: PostgreSQL and MariaDB/MySQL, as a system service or in a
// container. The agent drives the engine's own clients (psql, pg_dump,
// mariadb, mariadb-dump); SQL goes in on stdin, never on a command line.

const (
	DBPostgres = "postgres"
	DBMySQL    = "mysql" // MariaDB too
)

// Access levels of a user on one database. DBCustom is anything set up by
// hand that is neither: Beacle shows it and leaves it alone.
const (
	DBNone   = "none"
	DBRead   = "read"
	DBFull   = "full"
	DBOwner  = "owner"
	DBCustom = "custom"
)

type DBEngine struct {
	ID        string `json:"id"` // "pg-5432", "mysql", "docker-<container name>"
	Kind      string `json:"kind"`
	Name      string `json:"name"` // "PostgreSQL", "MariaDB", "MySQL"
	Version   string `json:"version"`
	Container string `json:"container,omitempty"` // empty: system service
	Port      int    `json:"port,omitempty"`      // on the server; 0 = not published
	// Exposure is who can reach the port before any firewall: "none",
	// "local", "private" or "public". Address is where, for a connection URL.
	Exposure  string `json:"exposure"`
	Address   string `json:"address,omitempty"`
	Databases int    `json:"databases"`
	DataMount string `json:"data_mount,omitempty"`
	// Error is why the engine could not be asked (stopped, no client, login
	// refused); the other fields are then what is known without it.
	Error string `json:"error,omitempty"`
}

type DBGrant struct {
	Database string `json:"database,omitempty"`
	User     string `json:"user,omitempty"`
	Level    string `json:"level"`
}

type DBDatabase struct {
	Name        string    `json:"name"`
	SizeBytes   uint64    `json:"size_bytes"`
	Owner       string    `json:"owner,omitempty"` // PostgreSQL only
	Connections int       `json:"connections"`
	Access      []DBGrant `json:"access"`
}

type DBUser struct {
	Name        string    `json:"name"`   // "name", or "name@host" on MySQL when host is not %
	System      bool      `json:"system"` // superusers and the engine's own accounts: shown, never changed
	Connections int       `json:"connections"`
	Access      []DBGrant `json:"access"`
}

type DBDetail struct {
	DBEngine
	DataBytes      uint64       `json:"data_bytes"`
	Connections    int          `json:"connections"`
	MaxConnections int          `json:"max_connections"`
	UptimeSeconds  int64        `json:"uptime_seconds"`
	DiskPercent    float64      `json:"disk_percent"`
	DiskFree       uint64       `json:"disk_free_bytes"`
	List           []DBDatabase `json:"list"`
	Users          []DBUser     `json:"users"`
}

// DBCreateRequest makes a database. PostgreSQL needs an owner: an existing
// user, or NewUser to create one; on MySQL that user gets full access.
type DBCreateRequest struct {
	Name    string `json:"name"`
	Owner   string `json:"owner,omitempty"`
	NewUser bool   `json:"new_user,omitempty"`
}

// DBUserRequest creates a user or changes what it may do. Databases left out
// keep the access they have.
type DBUserRequest struct {
	Name   string    `json:"name"`
	Access []DBGrant `json:"access"`
}

// DBCredentials is the one time a password is shown.
type DBCredentials struct {
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
}

// DBPlace is a mounted disk. An engine's DataMount names the one it is on.
type DBPlace struct {
	Path      string `json:"path"`
	FreeBytes uint64 `json:"free_bytes"`
}

// Why a backup exists.
const (
	DBBackupManual        = "manual"
	DBBackupBeforeRestore = "before_restore"
	DBBackupBeforeDelete  = "before_delete"
)

// DBBackup describes one dump. It is stored next to the file as
// <file>.json, so a backup copied to another server explains itself.
type DBBackup struct {
	File     string    `json:"file"` // name, no directory
	Path     string    `json:"path,omitempty"`
	Database string    `json:"database"`
	Kind     string    `json:"kind"`
	Version  string    `json:"version"`
	VPSID    string    `json:"vps_id"` // where the database lives
	Engine   string    `json:"engine"`
	Reason   string    `json:"reason"`
	Size     int64     `json:"size"`
	RawSize  int64     `json:"raw_size"` // unpacked SQL
	SHA256   string    `json:"sha256"`
	Made     time.Time `json:"made"`
	// StoredOn is the server holding the file; the panel fills it in.
	StoredOn string `json:"stored_on,omitempty"`
}

type DBBackupRequest struct {
	Database string `json:"database"`
	Dir      string `json:"dir,omitempty"` // default DBBackupDir
	Reason   string `json:"reason,omitempty"`
	// Send streams the dump to another agent instead of a local file.
	Send *DBSend `json:"send,omitempty"`
}

type DBRestoreRequest struct {
	Path string `json:"path"`
	// Replace puts the data back under Database, saving its current state
	// first; otherwise Database is a new one to create.
	Replace  bool   `json:"replace"`
	Database string `json:"database"`
	// Staged marks Path as a temporary copy to delete afterwards.
	Staged bool `json:"staged,omitempty"`
	// OwnOnly refuses files Beacle did not make: SQL can do anything the
	// database administrator can, which is more than an AI agent was given.
	OwnOnly bool `json:"own_only,omitempty"`
}

const DBBackupDir = "/var/backups/beacle-db"

type DBJob struct {
	ID       string `json:"id"`
	Engine   string `json:"engine"`
	Kind     string `json:"kind"` // "backup", "restore", "delete"
	Database string `json:"database"`
	// Phase: "dump", "send", "check", "load", "swap", "drop", "copy".
	Phase   string    `json:"phase"`
	Bytes   int64     `json:"bytes"`
	Running bool      `json:"running"`
	Error   string    `json:"error,omitempty"`
	Backup  *DBBackup `json:"backup,omitempty"` // made by a backup, or saved before a restore or delete
	// NewRoles were missing on this engine and were created without login.
	NewRoles []string  `json:"new_roles,omitempty"`
	Started  time.Time `json:"started"`
	Ended    time.Time `json:"ended,omitzero"`
}

// DBReceive asks an agent to accept one backup file from another agent, on
// its Tailscale address and from From only. The answer is a DBSend.
type DBReceive struct {
	Dir  string `json:"dir"` // "" = a private staging directory, deleted after the restore
	From string `json:"from"`
}

type DBSend struct {
	Addr  string `json:"addr"`
	Token string `json:"token"`
	Path  string `json:"path,omitempty"` // the listed backup to send, when not a fresh dump
}

// DBReceivePath is where the receiving agent takes the file: PUT
// <path><token>, then POST <path><token> with the DBBackup that describes it.
const DBReceivePath = "/db/receive/"

type DBOverview struct {
	Engines []DBEngine `json:"engines"`
	Jobs    []DBJob    `json:"jobs"`
	Backups []DBBackup `json:"backups"`
	Places  []DBPlace  `json:"places"` // disks a backup can go to
	// TailnetIP is where other agents can reach this one, for backups that go
	// straight from server to server.
	TailnetIP string `json:"tailnet_ip,omitempty"`
}
