package store

import (
	"context"
	"path/filepath"
	"testing"

	"c2ray/internal/model"
)

func TestDNSResolverRepoAndBackupRoundTrip(t *testing.T) {
	ctx := context.Background()
	st, err := Open(ctx, filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := NewSettingsRepo(st).SeedDefaults(ctx); err != nil {
		t.Fatal(err)
	}

	repo := NewDNSResolverRepo(st)
	created, err := repo.Create(ctx, model.DNSResolverProfile{
		Name:        "IR Pool",
		Description: "Sample IR resolvers",
		Source:      "manual",
		Resolvers:   []string{"1.1.1.1:53", "8.8.8.8:53"},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.ResolverCount != 2 || len(created.Resolvers) != 2 {
		t.Fatalf("unexpected created pool: %+v", created)
	}

	upserted, err := repo.UpsertByName(ctx, model.DNSResolverProfile{
		Name:      "IR Pool",
		Source:    "kevinnet",
		Resolvers: []string{"9.9.9.9:53"},
	})
	if err != nil {
		t.Fatalf("UpsertByName: %v", err)
	}
	if upserted.ResolverCount != 1 || upserted.Source != "kevinnet" {
		t.Fatalf("unexpected upserted pool: %+v", upserted)
	}

	bundle, err := ExportBackup(ctx, st)
	if err != nil {
		t.Fatalf("ExportBackup: %v", err)
	}
	if len(bundle.DNSResolverProfiles) != 1 {
		t.Fatalf("expected 1 resolver profile in backup, got %d", len(bundle.DNSResolverProfiles))
	}

	if err := repo.Delete(ctx, upserted.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	summary, err := RestoreBackup(ctx, st, *bundle)
	if err != nil {
		t.Fatalf("RestoreBackup: %v", err)
	}
	if summary.DNSResolverProfiles != 1 {
		t.Fatalf("expected 1 restored resolver profile, got %d", summary.DNSResolverProfiles)
	}
}
