//go:build linux

package main

import (
	"encoding/json"
	"net/http"

	"beacle/shared"
)

func dbRead[T any](w http.ResponseWriter, r *http.Request) (T, bool) {
	var v T
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&v); err != nil {
		jsonErr(w, 400, "bad json")
		return v, false
	}
	return v, true
}

func dbOut(w http.ResponseWriter, v any, err error) {
	if err != nil {
		code := fsStatus(err)
		if code == 500 {
			code = 400
		}
		jsonErr(w, code, err.Error())
		return
	}
	jsonOut(w, 200, v)
}

type dbNameRequest struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

func (m *dbManager) routes(handle func(string, http.HandlerFunc)) {
	ok := map[string]bool{"ok": true}
	// on finds the engine a request is about.
	on := func(pattern string, f func(e *dbEngine, w http.ResponseWriter, r *http.Request)) {
		handle(pattern, func(w http.ResponseWriter, r *http.Request) {
			e, err := m.engine(r.PathValue("engine"))
			if err != nil {
				dbOut(w, nil, err)
				return
			}
			f(e, w, r)
		})
	}
	handle("GET /api/databases", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, m.overview()) })
	handle("GET /api/databases/jobs", func(w http.ResponseWriter, r *http.Request) { jsonOut(w, 200, m.jobList()) })
	handle("POST /api/databases/jobs/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		dbOut(w, ok, m.cancelJob(r.PathValue("id")))
	})
	handle("POST /api/databases/backups/delete", func(w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[dbNameRequest](w, r); good {
			dbOut(w, ok, m.deleteBackup(req.Path))
		}
	})
	handle("POST /api/databases/backups/send", func(w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBSend](w, r); good {
			j, err := m.sendStored(req)
			dbOut(w, j, err)
		}
	})
	handle("POST /api/databases/staging", func(w http.ResponseWriter, r *http.Request) {
		dir, err := m.staging()
		dbOut(w, dbNameRequest{Path: dir}, err)
	})
	handle("POST /api/databases/receive", func(w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBReceive](w, r); good {
			s, err := m.expect(req)
			dbOut(w, s, err)
		}
	})
	on("GET /api/databases/engine/{engine}", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		d, err := m.detail(e)
		dbOut(w, d, err)
	})
	on("POST /api/databases/engine/{engine}/databases", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBCreateRequest](w, r); good {
			c, err := m.createDatabase(e, req)
			dbOut(w, c, err)
		}
	})
	on("POST /api/databases/engine/{engine}/databases/delete", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[dbNameRequest](w, r); good {
			j, err := m.deleteDatabase(e, req.Name)
			dbOut(w, j, err)
		}
	})
	on("POST /api/databases/engine/{engine}/users", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBUserRequest](w, r); good {
			c, err := m.saveUser(e, req, true)
			dbOut(w, c, err)
		}
	})
	on("POST /api/databases/engine/{engine}/users/access", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBUserRequest](w, r); good {
			_, err := m.saveUser(e, req, false)
			dbOut(w, ok, err)
		}
	})
	on("POST /api/databases/engine/{engine}/users/password", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[dbNameRequest](w, r); good {
			c, err := m.resetPassword(e, req.Name)
			dbOut(w, c, err)
		}
	})
	on("POST /api/databases/engine/{engine}/users/delete", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[dbNameRequest](w, r); good {
			dbOut(w, ok, m.deleteUser(e, req.Name))
		}
	})
	on("POST /api/databases/engine/{engine}/backup", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBBackupRequest](w, r); good {
			j, err := m.backup(e, req)
			dbOut(w, j, err)
		}
	})
	on("POST /api/databases/engine/{engine}/restore", func(e *dbEngine, w http.ResponseWriter, r *http.Request) {
		if req, good := dbRead[shared.DBRestoreRequest](w, r); good {
			j, err := m.restore(e, req)
			dbOut(w, j, err)
		}
	})
}
