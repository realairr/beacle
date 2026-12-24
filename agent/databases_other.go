//go:build !linux

package main

import "net/http"

func newDBManager(*Config) *dbManager { return &dbManager{} }

type dbManager struct{}

func (m *dbManager) routes(func(string, http.HandlerFunc)) {}

func (m *dbManager) receive(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
