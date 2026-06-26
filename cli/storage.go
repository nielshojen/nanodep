// Package cli contains shared command-line helpers and utilities.
package cli

import (
	"errors"
	"fmt"
	"strings"

	_ "github.com/go-sql-driver/mysql"
	"github.com/micromdm/nanodep/storage"
	"github.com/micromdm/nanodep/storage/diskv"
	"github.com/micromdm/nanodep/storage/file"
	"github.com/micromdm/nanodep/storage/inmem"
	"github.com/micromdm/nanodep/storage/mongodb"
	"github.com/micromdm/nanodep/storage/mysql"
	"github.com/micromdm/nanodep/storage/pgsql"
)

// Storage parses a storage name and dsn to determine which and return a storage backend.
func Storage(storageName, dsn, options string) (storage.AllStorage, error) {
	var store storage.AllStorage
	var err error
	switch storageName {
	case "filekv":
		if dsn == "" {
			dsn = "dbkv"
		}
		store = diskv.New(dsn)
	case "file":
		if options != "enable_deprecated=1" {
			return nil, errors.New("file backend is deprecated; specify storage options to force enable")
		}
		if dsn == "" {
			dsn = "db"
		}
		store, err = file.New(dsn)
	case "inmem":
		store = inmem.New()
	case "mysql":
		store, err = mysql.New(mysql.WithDSN(dsn))
	case "pgsql":
		store, err = pgsql.New(pgsql.WithDSN(dsn))
	case "mongodb":
		database, collection, parseErr := parseMongoDBOptions(options)
		if parseErr != nil {
			return nil, parseErr
		}
		store, err = mongodb.New(
			mongodb.WithURI(dsn),
			mongodb.WithDatabase(database),
			mongodb.WithCollection(collection),
		)
	default:
		return nil, fmt.Errorf("unknown storage: %q", storageName)
	}
	return store, err
}

func parseMongoDBOptions(options string) (database, collection string, err error) {
	if options == "" {
		return "nanodep", "dep_names", nil
	}

	database = "nanodep"
	collection = "dep_names"
	for _, entry := range strings.Split(options, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.SplitN(entry, "=", 2)
		if len(parts) != 2 {
			return "", "", fmt.Errorf("invalid mongodb storage option %q", entry)
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		switch key {
		case "database":
			database = value
		case "collection_prefix":
			collection = value + "dep_names"
		default:
			return "", "", fmt.Errorf("unsupported mongodb storage option %q", key)
		}
	}
	return database, collection, nil
}
