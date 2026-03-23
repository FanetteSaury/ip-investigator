package store

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"sync"

	_ "modernc.org/sqlite"
)

// Store manages encrypted API key storage in SQLite.
type Store struct {
	db  *sql.DB
	key []byte
	mu  sync.RWMutex
}

// New opens (or creates) the SQLite database and initializes the schema.
func New(dbPath, keyFile string) (*Store, error) {
	encKey, err := deriveEncryptionKey(keyFile)
	if err != nil {
		return nil, fmt.Errorf("encryption key: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath+"?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}

	if err := migrate(db); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}

	return &Store{db: db, key: encKey}, nil
}

func migrate(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS api_keys (
			session_id TEXT NOT NULL,
			provider   TEXT NOT NULL,
			encrypted  TEXT NOT NULL,
			updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY (session_id, provider)
		)
	`)
	return err
}

// SaveKey encrypts and stores an API key for a session+provider.
func (s *Store) SaveKey(sessionID, provider, apiKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	ciphertext, err := encrypt(s.key, []byte(apiKey))
	if err != nil {
		return fmt.Errorf("encrypt key: %w", err)
	}

	_, err = s.db.Exec(`
		INSERT INTO api_keys (session_id, provider, encrypted, updated_at)
		VALUES (?, ?, ?, CURRENT_TIMESTAMP)
		ON CONFLICT(session_id, provider)
		DO UPDATE SET encrypted = excluded.encrypted, updated_at = CURRENT_TIMESTAMP
	`, sessionID, provider, hex.EncodeToString(ciphertext))
	return err
}

// GetKey retrieves and decrypts an API key. Returns "" if not found.
func (s *Store) GetKey(sessionID, provider string) (string, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var encHex string
	err := s.db.QueryRow(
		`SELECT encrypted FROM api_keys WHERE session_id = ? AND provider = ?`,
		sessionID, provider,
	).Scan(&encHex)

	if err == sql.ErrNoRows {
		return "", nil
	}
	if err != nil {
		return "", err
	}

	ciphertext, err := hex.DecodeString(encHex)
	if err != nil {
		return "", fmt.Errorf("decode hex: %w", err)
	}

	plaintext, err := decrypt(s.key, ciphertext)
	if err != nil {
		return "", fmt.Errorf("decrypt key: %w", err)
	}

	return string(plaintext), nil
}

// DeleteKey removes an API key for a session+provider.
func (s *Store) DeleteKey(sessionID, provider string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, err := s.db.Exec(
		`DELETE FROM api_keys WHERE session_id = ? AND provider = ?`,
		sessionID, provider,
	)
	return err
}

// HasKey returns whether a key exists for this session+provider (without decrypting).
func (s *Store) HasKey(sessionID, provider string) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	var count int
	err := s.db.QueryRow(
		`SELECT COUNT(*) FROM api_keys WHERE session_id = ? AND provider = ?`,
		sessionID, provider,
	).Scan(&count)
	return count > 0, err
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}
