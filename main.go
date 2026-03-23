package main

import (
	"embed"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"

	"ip-investigator/internal/handler"
	"ip-investigator/internal/lookup"
	"ip-investigator/internal/store"
)

//go:embed static/*
var staticFiles embed.FS

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	// Initialize encrypted key store
	s, err := store.New("ip_investigator.db", ".encryption.key")
	if err != nil {
		log.Fatalf("Failed to initialize store: %v", err)
	}
	defer s.Close()

	geo := lookup.NewIPWhoisProvider("")
	h := handler.New(geo, s)

	mux := http.NewServeMux()

	// API routes
	mux.HandleFunc("/api/analyze", h.Analyze)
	mux.HandleFunc("/api/vt/reanalyze", h.VTReanalyze)
	mux.HandleFunc("/api/keys", h.SaveKeys)
	mux.HandleFunc("/api/keys/status", h.GetKeysStatus)
	mux.HandleFunc("/api/health", h.Health)

	// Static files
	staticFS, err := fs.Sub(staticFiles, "static")
	if err != nil {
		log.Fatal(err)
	}
	mux.Handle("/", http.FileServer(http.FS(staticFS)))

	fmt.Printf("IP Investigator running on http://localhost:%s\n", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
