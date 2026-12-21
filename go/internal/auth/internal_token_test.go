package auth

import (
	"errors"
	"testing"
)

func TestValidate_NotConfiguredIsFailClosed(t *testing.T) {
	c := NewInternalTokenChecker("", "")
	if err := c.Validate("anything"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("err = %v, want ErrNotConfigured", err)
	}
	var nilChecker *InternalTokenChecker
	if err := nilChecker.Validate("x"); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("nil checker err = %v, want ErrNotConfigured", err)
	}
}

func TestValidate_CurrentAndPrevious(t *testing.T) {
	c := NewInternalTokenChecker("new-token", "old-token")
	if err := c.Validate("new-token"); err != nil {
		t.Fatalf("current token rejected: %v", err)
	}
	if err := c.Validate(" old-token "); err != nil {
		t.Fatalf("previous token (trimmed) rejected: %v", err)
	}
	if err := c.Validate("bad"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("bad token err = %v, want ErrInvalidToken", err)
	}
	if err := c.Validate(""); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("empty token err = %v, want ErrInvalidToken", err)
	}
}

func TestValidate_PreviousOptional(t *testing.T) {
	c := NewInternalTokenChecker("tok", "")
	if err := c.Validate("tok"); err != nil {
		t.Fatalf("token rejected: %v", err)
	}
	if err := c.Validate("other"); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("err = %v, want ErrInvalidToken", err)
	}
}
