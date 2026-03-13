package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"
)

const (
	accountsFile   = "accounts.json"
	hashVersion    = "sha256-v1"
	hashIterations = 100000
)

type Role string

const (
	RoleAdmin   Role = "admin"
	RoleAuditor Role = "auditor"
	RoleAnalyst Role = "analyst"
)

type Account struct {
	Username     string    `json:"username"`
	PasswordHash string    `json:"password_hash"`
	Salt         string    `json:"salt"`
	HashVersion  string    `json:"hash_version"`
	Role         Role      `json:"role"`
	CreatedAt    time.Time `json:"created_at"`
}

type AccountStore struct {
	Version  string    `json:"version"`
	Accounts []Account `json:"accounts"`
}

func loadAccounts() (*AccountStore, error) {
	data, err := os.ReadFile(accountsFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &AccountStore{Version: "1.0"}, nil
		}
		return nil, fmt.Errorf("cannot read %s: %w", accountsFile, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return &AccountStore{Version: "1.0"}, nil
	}
	var store AccountStore
	if err := json.Unmarshal(data, &store); err != nil {
		return nil, fmt.Errorf("accounts file is corrupted or has invalid JSON structure: %w", err)
	}
	if store.Version == "" {
		return nil, fmt.Errorf("accounts file is corrupted: missing version field")
	}
	for i, a := range store.Accounts {
		if a.Username == "" || a.PasswordHash == "" || a.Salt == "" || a.HashVersion == "" || string(a.Role) == "" {
			return nil, fmt.Errorf("accounts file is corrupted: account at index %d has missing required fields", i)
		}
	}
	return &store, nil
}

func saveAccounts(store *AccountStore) error {
	data, err := json.MarshalIndent(store, "", "  ")
	if err != nil {
		return fmt.Errorf("serialisation error: %w", err)
	}
	if err := os.WriteFile(accountsFile, data, 0600); err != nil {
		return fmt.Errorf("cannot write %s: %w", accountsFile, err)
	}
	return nil
}

func generateSalt() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("salt generation failed: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func deriveKey(password, salt string, iterations int) string {
	h := sha256.New()
	h.Write([]byte(salt + ":" + password))
	digest := h.Sum(nil)
	for i := 1; i < iterations; i++ {
		h.Reset()
		h.Write(digest)
		h.Write([]byte(salt))
		digest = h.Sum(nil)
	}
	return hex.EncodeToString(digest)
}

func hashPassword(password, salt string) string {
	hash := deriveKey(password, salt, hashIterations)
	pb := []byte(password)
	for i := range pb {
		pb[i] = 0
	}
	return hash
}

func verifyPassword(candidate, salt, storedHash string) bool {
	derived := deriveKey(candidate, salt, hashIterations)
	match := constantTimeEqual(derived, storedHash)
	pb := []byte(candidate)
	for i := range pb {
		pb[i] = 0
	}
	return match
}

func constantTimeEqual(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := 0; i < len(a); i++ {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

func isValidRole(r string) bool {
	switch Role(r) {
	case RoleAdmin, RoleAuditor, RoleAnalyst:
		return true
	}
	return false
}

func findAccount(store *AccountStore, username string) *Account {
	for i := range store.Accounts {
		if strings.EqualFold(store.Accounts[i].Username, username) {
			return &store.Accounts[i]
		}
	}
	return nil
}

func register(store *AccountStore, reader *bufio.Reader) error {
	fmt.Print("  Username : ")
	username, _ := reader.ReadString('\n')
	username = strings.TrimSpace(username)
	if username == "" {
		return fmt.Errorf("username cannot be empty")
	}
	if findAccount(store, username) != nil {
		return fmt.Errorf("username '%s' already exists — duplicate registrations are not allowed", username)
	}

	fmt.Print("  Password : ")
	password, _ := reader.ReadString('\n')
	password = strings.TrimSpace(password)
	if len(password) < 6 {
		return fmt.Errorf("password must be at least 6 characters long")
	}

	fmt.Print("  Role (admin / auditor / analyst) : ")
	roleInput, _ := reader.ReadString('\n')
	roleInput = strings.TrimSpace(strings.ToLower(roleInput))
	if !isValidRole(roleInput) {
		pb := []byte(password)
		for i := range pb {
			pb[i] = 0
		}
		return fmt.Errorf("invalid role '%s' — must be one of: admin, auditor, analyst", roleInput)
	}

	salt, err := generateSalt()
	if err != nil {
		pb := []byte(password)
		for i := range pb {
			pb[i] = 0
		}
		return err
	}

	hash := hashPassword(password, salt)
	password = ""

	account := Account{
		Username:     username,
		PasswordHash: hash,
		Salt:         salt,
		HashVersion:  hashVersion,
		Role:         Role(roleInput),
		CreatedAt:    time.Now().UTC(),
	}

	store.Accounts = append(store.Accounts, account)
	if err := saveAccounts(store); err != nil {
		store.Accounts = store.Accounts[:len(store.Accounts)-1]
		return err
	}

	fmt.Println()
	fmt.Println("    Account successfully created.")
	fmt.Printf("     Username  : %s\n", account.Username)
	fmt.Printf("     Role      : %s\n", account.Role)
	fmt.Printf("     Created   : %s\n", account.CreatedAt.Format(time.RFC3339))
	return nil
}

func login(store *AccountStore, reader *bufio.Reader) error {
	fmt.Print("  Username : ")
	username, _ := reader.ReadString('\n')
	username = strings.TrimSpace(username)

	fmt.Print("  Password : ")
	candidate, _ := reader.ReadString('\n')
	candidate = strings.TrimSpace(candidate)

	acc := findAccount(store, username)

	var salt, storedHash string
	if acc == nil {
		salt = strings.Repeat("0", 64)
		storedHash = strings.Repeat("0", 64)
	} else {
		salt = acc.Salt
		storedHash = acc.PasswordHash
	}

	ok := verifyPassword(candidate, salt, storedHash)
	candidate = ""

	if acc == nil || !ok {
		fmt.Println()
		fmt.Println("    Invalid credentials.")
		return nil
	}

	fmt.Println()
	fmt.Println("    Login successful.")
	fmt.Printf("     Welcome, %s  |  Role: %s\n", acc.Username, acc.Role)
	return nil
}

func printMenu() {
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════════╗")
	fmt.Println("  ║    Enterprise Account Registry       ║")
	fmt.Println("  ╠══════════════════════════════════════╣")
	fmt.Println("  ║   1 · Register new account           ║")
	fmt.Println("  ║   2 · Login                          ║")
	fmt.Println("  ║   3 · Exit                           ║")
	fmt.Println("  ╚══════════════════════════════════════╝")
	fmt.Print("  Choice: ")
}

func main() {
	fmt.Println("Enterprise Account Registry — starting up…")

	store, err := loadAccounts()
	if err != nil {
		fmt.Fprintf(os.Stderr, "\n  FATAL: %v\n", err)
		fmt.Fprintln(os.Stderr, "  Fix or remove the corrupted accounts.json and restart.\n")
		os.Exit(1)
	}
	fmt.Printf("  %d account(s) loaded from %s\n", len(store.Accounts), accountsFile)

	reader := bufio.NewReader(os.Stdin)

	for {
		printMenu()
		choice, _ := reader.ReadString('\n')
		choice = strings.TrimSpace(choice)

		switch choice {
		case "1":
			fmt.Println("\n  ── Register ─────────────────────────────")
			if err := register(store, reader); err != nil {
				fmt.Fprintf(os.Stderr, "\n    Registration failed: %v\n", err)
			}
		case "2":
			fmt.Println("\n  ── Login ────────────────────────────────")
			if err := login(store, reader); err != nil {
				fmt.Fprintf(os.Stderr, "\n    Login error: %v\n", err)
			}
		case "3":
			fmt.Println("\n  Goodbye.\n")
			os.Exit(0)
		default:
			fmt.Println("\n    Invalid option — please enter 1, 2, or 3.")
		}
	}
}
