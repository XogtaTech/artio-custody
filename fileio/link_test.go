package fileio

import (
	"errors"
	"testing"
)

func TestCheckEndpoint(t *testing.T) {
	for _, allow := range []bool{false, true} {
		if _, err := CheckEndpoint("http://tok-gateway:8443", allow); !errors.Is(err, ErrPlaintextEndpoint) {
			t.Fatalf("remote http, allow=%v: want ErrPlaintextEndpoint, got %v", allow, err)
		}
	}
	if _, err := CheckEndpoint("http://127.0.0.1:8443", false); !errors.Is(err, ErrPlaintextEndpoint) {
		t.Fatalf("loopback http without the flag: want ErrPlaintextEndpoint, got %v", err)
	}
	if pt, err := CheckEndpoint("http://localhost:8443", true); err != nil || !pt {
		t.Fatalf("loopback http with the flag: plaintext %v, err %v", pt, err)
	}
	if pt, err := CheckEndpoint("https://tok-gateway:8443", false); err != nil || pt {
		t.Fatalf("https: plaintext %v, err %v", pt, err)
	}
	if _, err := CheckEndpoint("https://u:p@tok-gateway:8443", false); err == nil {
		t.Fatal("credentials in the URL were accepted")
	}
}

func TestLoopbackHTTPAllowedEnv(t *testing.T) {
	t.Setenv(AllowLoopbackHTTPEnv, "1")
	if ok, err := LoopbackHTTPAllowed(false); !ok || err != nil {
		t.Fatalf("env 1: %v %v", ok, err)
	}
	t.Setenv(AllowLoopbackHTTPEnv, "maybe")
	if _, err := LoopbackHTTPAllowed(false); err == nil {
		t.Fatal("non-boolean accepted")
	}
}
