package secret

import (
	"errors"
	"testing"
	"time"
)

var (
	t0  = time.Date(2026, 10, 23, 9, 0, 0, 0, time.UTC)
	t1  = t0.Add(time.Hour)
	ref = Ref{Project: "sistemazona", Env: "prod", Name: "DATABASE_URL"}
)

func TestNew(t *testing.T) {
	v := mustValue(t, testSecret)
	tests := []struct {
		name    string
		ref     Ref
		value   Value
		origin  Origin
		wantErr error
	}{
		{name: "set", ref: ref, value: v, origin: OriginSet},
		{name: "generated", ref: ref, value: v, origin: OriginGenerated},
		{name: "imported", ref: ref, value: v, origin: OriginImported},
		{name: "file", ref: ref, value: v, origin: OriginFile},
		{name: "zero value", ref: ref, value: Value{}, origin: OriginSet, wantErr: ErrValueEmpty},
		{name: "unknown origin", ref: ref, value: v, origin: "pasted", wantErr: ErrInvalidOrigin},
		{name: "invalid ref", ref: Ref{Project: "X", Env: "prod", Name: "A"}, value: v, origin: OriginSet, wantErr: ErrInvalidRef},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(tt.ref, tt.value, tt.origin, t0)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if s.Ref != tt.ref || !s.Value.Equal(tt.value) || s.Origin != tt.origin {
				t.Fatalf("unexpected secret: %+v", s)
			}
			if !s.Previous.IsZero() {
				t.Fatal("a new secret has no previous value")
			}
			if !s.CreatedAt.Equal(t0) || !s.UpdatedAt.Equal(t0) {
				t.Fatalf("timestamps = %v / %v, want %v", s.CreatedAt, s.UpdatedAt, t0)
			}
		})
	}
}

func TestRotate(t *testing.T) {
	first, second := mustValue(t, testSecret), mustValue(t, testSecret+"-v2")

	s, err := New(ref, first, OriginSet, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(second, OriginGenerated, t1); err != nil {
		t.Fatalf("Rotate: %v", err)
	}
	if !s.Value.Equal(second) || !s.Previous.Equal(first) {
		t.Fatal("Rotate must keep the old value as Previous")
	}
	if s.Origin != OriginGenerated || !s.CreatedAt.Equal(t0) || !s.UpdatedAt.Equal(t1) {
		t.Fatalf("unexpected metadata after rotate: %+v", s)
	}
}

func TestRotateRejects(t *testing.T) {
	v := mustValue(t, testSecret)
	tests := []struct {
		name    string
		value   Value
		origin  Origin
		wantErr error
	}{
		{name: "same value would erase the only rollback", value: v, origin: OriginSet, wantErr: ErrSameValue},
		{name: "zero value", value: Value{}, origin: OriginSet, wantErr: ErrValueEmpty},
		{name: "unknown origin", value: mustValue(t, testSecret+"x"), origin: "", wantErr: ErrInvalidOrigin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s, err := New(ref, v, OriginSet, t0)
			if err != nil {
				t.Fatal(err)
			}
			before := s
			if err := s.Rotate(tt.value, tt.origin, t1); !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
			if !s.Value.Equal(before.Value) || !s.Previous.IsZero() || !s.UpdatedAt.Equal(t0) {
				t.Fatal("a rejected rotation must leave the secret untouched")
			}
		})
	}
}
