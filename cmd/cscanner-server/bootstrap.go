package main

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"cscanner/internal/accounts"
)

// bootstrapAdminAccount creates the first administrator in an absent account
// file and prints a one-time password. It refuses a file that already holds
// accounts: adding an account to a running setup is -add-operator's job, and
// silently replacing an operator file would lock people out.
func bootstrapAdminAccount(path, email string) error {
	path = strings.TrimSpace(path)
	if path == "" {
		return errors.New("bootstrap-admin needs -users-file (or users_file in -config): that is the file the first administrator is written to")
	}
	name := strings.TrimSpace(email)
	if name == "" {
		return errors.New("bootstrap-admin needs -email: that becomes the administrator's account name")
	}
	_, err := accounts.LoadFile(path)
	switch {
	case err == nil:
		return fmt.Errorf("%s already holds operator accounts; use -add-operator to add another", path)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, accounts.ErrNoAccounts):
		// The file is absent or empty: this is the first administrator.
	default:
		return fmt.Errorf("reading operator accounts %s: %w", path, err)
	}
	password, err := bootstrapPassword()
	if err != nil {
		return err
	}
	hash, err := accounts.HashPassword(password)
	if err != nil {
		return err
	}
	set := accounts.New()
	if err := set.Add(accounts.Account{Username: name, Role: accounts.RoleAdmin, PasswordHash: hash}); err != nil {
		return err
	}
	if err := accounts.SaveFile(path, set); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "created administrator %q in %s\n", name, path)
	fmt.Fprintf(os.Stderr, "one-time password: %s\n", password)
	fmt.Fprintln(os.Stderr, "This password is shown once and is not stored. Sign in with it and keep it safe.")
	return nil
}

// bootstrapPassword returns 18 random bytes as URL-safe base64, 24 characters,
// which is above the account package's 16-character minimum.
func bootstrapPassword() (string, error) {
	buf := make([]byte, 18)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating the bootstrap password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
