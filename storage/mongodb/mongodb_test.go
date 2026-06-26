package mongodb

import (
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"
)

func TestIndexModels(t *testing.T) {
	models := indexModels()
	if len(models) != 1 {
		t.Fatalf("expected 1 index model, got %d", len(models))
	}

	var found bool
	for _, elem := range models[0].Keys.(bson.D) {
		if elem.Key == "name" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected index on name field, got %#v", models[0].Keys)
	}
}
