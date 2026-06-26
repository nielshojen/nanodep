package cli
package cli

import "testing"

func TestParseMongoDBOptions(t *testing.T) {
	database, collection, err := parseMongoDBOptions("database=nanodep_prod,collection_prefix=tenant1_")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if database != "nanodep_prod" {
		t.Fatalf("unexpected database: %q", database)
	}
	if collection != "tenant1_dep_names" {
		t.Fatalf("unexpected collection: %q", collection)
	}
}
