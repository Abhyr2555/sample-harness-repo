package main

/*
main.go — Intentionally vulnerable Go app
Uses outdated packages so Dependabot generates alerts.

WHY each import matters for the harness:
- golang.org/x/crypto → CVE-2024-45337 (SSH auth bypass) — triage sees SSH usage = reachable
- golang.org/x/net    → CVE-2023-45288 (HTTP/2 Rapid Reset) — triage sees http server = reachable
- dgrijalva/jwt-go    → CVE-2020-26160 (JWT none algorithm) — triage sees jwt.Parse = reachable
*/

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"

	jwt "github.com/dgrijalva/jwt-go"
	"golang.org/x/crypto/ssh"
)

// VULNERABLE: Uses old jwt-go with 'none' algorithm vulnerability
func handleVerifyToken(w http.ResponseWriter, r *http.Request) {
	tokenString := r.Header.Get("Authorization")
	if tokenString == "" {
		http.Error(w, "Missing token", http.StatusUnauthorized)
		return
	}

	token, err := jwt.Parse(tokenString, func(token *jwt.Token) (interface{}, error) {
		return []byte("my-secret-key"), nil
	})

	if err != nil || !token.Valid {
		http.Error(w, "Invalid token", http.StatusUnauthorized)
		return
	}

	json.NewEncoder(w).Encode(map[string]string{"status": "valid"})
}

// VULNERABLE: Uses old x/crypto SSH with auth bypass
func handleSSHCheck(w http.ResponseWriter, r *http.Request) {
	config := &ssh.ClientConfig{
		User:            "test",
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	// Just demonstrating the import is reachable
	_ = config
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "ssh_config_created",
		"warning": "using insecure host key callback",
	})
}

func handleHealth(w http.ResponseWriter, r *http.Request) {
	json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
}

func main() {
	http.HandleFunc("/verify-token", handleVerifyToken)
	http.HandleFunc("/ssh-check", handleSSHCheck)
	http.HandleFunc("/health", handleHealth)

	fmt.Println("Go demo app running on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
