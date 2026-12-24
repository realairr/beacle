//go:build !linux

package main

import "net/http"

func networkRoutes(Collector, *Config, func(string, http.HandlerFunc)) {}

func securityRoutes(*Config, func(string, http.HandlerFunc)) {}
