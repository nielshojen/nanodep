package mongodb

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/micromdm/nanodep/client"
	"github.com/micromdm/nanodep/http/api"
	"github.com/micromdm/nanodep/storage"
	"github.com/micromdm/nanodep/sync"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// Storage implements storage.AllStorage using MongoDB.
type Storage struct {
	client     *mongo.Client
	database   string
	collection string
	coll       *mongo.Collection
}

type depNameDocument struct {
	Name                   string    `bson:"name"`
	ConsumerKey            string    `bson:"consumer_key,omitempty"`
	ConsumerSecret         string    `bson:"consumer_secret,omitempty"`
	AccessToken            string    `bson:"access_token,omitempty"`
	AccessSecret           string    `bson:"access_secret,omitempty"`
	AccessTokenExpiry      time.Time `bson:"access_token_expiry,omitempty"`
	ConfigBaseURL          string    `bson:"config_base_url,omitempty"`
	AssignerProfileUUID    string    `bson:"assigner_profile_uuid,omitempty"`
	AssignerProfileUUIDAt  time.Time `bson:"assigner_profile_uuid_at,omitempty"`
	SyncerCursor           string    `bson:"syncer_cursor,omitempty"`
	TokenPKIStagingCertPEM []byte    `bson:"tokenpki_staging_cert_pem,omitempty"`
	TokenPKIStagingKeyPEM  []byte    `bson:"tokenpki_staging_key_pem,omitempty"`
	TokenPKICertPEM        []byte    `bson:"tokenpki_cert_pem,omitempty"`
	TokenPKIKeyPEM         []byte    `bson:"tokenpki_key_pem,omitempty"`
}

type config struct {
	uri        string
	database   string
	collection string
	client     *mongo.Client
}

// Option configures a MongoDB-backed storage.
type Option func(*config)

// WithURI sets the MongoDB connection URI.
func WithURI(uri string) Option {
	return func(c *config) {
		c.uri = uri
	}
}

// WithClient uses an existing MongoDB client.
func WithClient(client *mongo.Client) Option {
	return func(c *config) {
		c.client = client
	}
}

// WithDatabase sets the database name.
func WithDatabase(database string) Option {
	return func(c *config) {
		c.database = database
	}
}

// WithCollection sets the collection name.
func WithCollection(collection string) Option {
	return func(c *config) {
		c.collection = collection
	}
}

// New creates a new MongoDB-backed storage.
func New(opts ...Option) (*Storage, error) {
	cfg := &config{database: "nanodep", collection: "dep_names"}
	for _, opt := range opts {
		opt(cfg)
	}

	var clientConn *mongo.Client
	if cfg.client != nil {
		clientConn = cfg.client
	} else {
		if cfg.uri == "" {
			return nil, errors.New("mongo uri is required")
		}
		var err error
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		clientConn, err = mongo.Connect(options.Client().ApplyURI(cfg.uri))
		if err != nil {
			return nil, err
		}
		if err = clientConn.Ping(ctx, nil); err != nil {
			return nil, err
		}
	}

	coll := clientConn.Database(cfg.database).Collection(cfg.collection)
	if err := ensureIndexes(context.Background(), coll); err != nil {
		return nil, err
	}

	return &Storage{
		client:     clientConn,
		database:   cfg.database,
		collection: cfg.collection,
		coll:       coll,
	}, nil
}

func ensureIndexes(ctx context.Context, coll *mongo.Collection) error {
	_, err := coll.Indexes().CreateMany(ctx, indexModels())
	return err
}

func indexModels() []mongo.IndexModel {
	return []mongo.IndexModel{{
		Keys:    bson.D{{Key: "name", Value: 1}},
		Options: options.Index().SetUnique(true).SetName("idx_dep_name"),
	}}
}

var _ storage.AllStorage = (*Storage)(nil)
var _ api.AuthTokensStorer = (*Storage)(nil)
var _ api.ConfigStorer = (*Storage)(nil)
var _ api.TokenPKIStorer = (*Storage)(nil)
var _ api.TokenPKIStagingRetriever = (*Storage)(nil)
var _ api.TokenPKICurrentRetriever = (*Storage)(nil)
var _ api.TokenPKIUpstager = (*Storage)(nil)
var _ api.AssignerProfileStorer = (*Storage)(nil)
var _ sync.CursorStorage = (*Storage)(nil)
var _ storage.DEPNamesQuery = (*Storage)(nil)

func (s *Storage) findByName(ctx context.Context, name string) (*depNameDocument, error) {
	var doc depNameDocument
	err := s.coll.FindOne(ctx, bson.M{"name": name}).Decode(&doc)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, fmt.Errorf("mongo find dep name %q: %w", name, storage.ErrNotFound)
		}
		return nil, err
	}
	return &doc, nil
}

func (s *Storage) upsert(ctx context.Context, name string, update bson.M) error {
	_, err := s.coll.UpdateOne(ctx, bson.M{"name": name}, bson.M{"$set": update, "$setOnInsert": bson.M{"name": name}}, options.UpdateOne().SetUpsert(true))
	return err
}

// RetrieveAuthTokens reads the DEP OAuth tokens for name (DEP name).
func (s *Storage) RetrieveAuthTokens(ctx context.Context, name string) (*client.OAuth1Tokens, error) {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		return nil, err
	}
	if doc.ConsumerKey == "" || doc.ConsumerSecret == "" || doc.AccessToken == "" || doc.AccessSecret == "" {
		return nil, fmt.Errorf("consumer key not valid: %w", storage.ErrNotFound)
	}
	return &client.OAuth1Tokens{
		ConsumerKey:       doc.ConsumerKey,
		ConsumerSecret:    doc.ConsumerSecret,
		AccessToken:       doc.AccessToken,
		AccessSecret:      doc.AccessSecret,
		AccessTokenExpiry: doc.AccessTokenExpiry,
	}, nil
}

// StoreAuthTokens saves the DEP OAuth tokens for the DEP name.
func (s *Storage) StoreAuthTokens(ctx context.Context, name string, tokens *client.OAuth1Tokens) error {
	return s.upsert(ctx, name, bson.M{
		"consumer_key":        tokens.ConsumerKey,
		"consumer_secret":     tokens.ConsumerSecret,
		"access_token":        tokens.AccessToken,
		"access_secret":       tokens.AccessSecret,
		"access_token_expiry": tokens.AccessTokenExpiry,
	})
}

// RetrieveConfig reads the JSON DEP config of a DEP name.
func (s *Storage) RetrieveConfig(ctx context.Context, name string) (*client.Config, error) {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, nil
		}
		return nil, err
	}
	if doc.ConfigBaseURL == "" {
		return nil, nil
	}
	return &client.Config{BaseURL: doc.ConfigBaseURL}, nil
}

// StoreConfig saves the DEP config for name (DEP name).
func (s *Storage) StoreConfig(ctx context.Context, name string, config *client.Config) error {
	return s.upsert(ctx, name, bson.M{"config_base_url": config.BaseURL})
}

// RetrieveAssignerProfile reads the assigner profile UUID and its timestamp for name (DEP name).
func (s *Storage) RetrieveAssignerProfile(ctx context.Context, name string) (profileUUID string, modTime time.Time, err error) {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return "", time.Time{}, nil
		}
		return "", time.Time{}, err
	}
	return doc.AssignerProfileUUID, doc.AssignerProfileUUIDAt, nil
}

// StoreAssignerProfile saves the assigner profile UUID for name (DEP name).
func (s *Storage) StoreAssignerProfile(ctx context.Context, name string, profileUUID string) error {
	return s.upsert(ctx, name, bson.M{
		"assigner_profile_uuid":    profileUUID,
		"assigner_profile_uuid_at": time.Now().UTC(),
	})
}

// RetrieveCursor reads the reads the DEP fetch and sync cursor for name (DEP name).
func (s *Storage) RetrieveCursor(ctx context.Context, name string) (string, error) {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return "", nil
		}
		return "", err
	}
	return doc.SyncerCursor, nil
}

// StoreCursor saves the DEP fetch and sync cursor for name (DEP name).
func (s *Storage) StoreCursor(ctx context.Context, name, cursor string) error {
	return s.upsert(ctx, name, bson.M{"syncer_cursor": cursor})
}

// StoreTokenPKI stores the staging PEM bytes in pemCert and pemKey for name (DEP name).
func (s *Storage) StoreTokenPKI(ctx context.Context, name string, pemCert []byte, pemKey []byte) error {
	return s.upsert(ctx, name, bson.M{
		"tokenpki_staging_cert_pem": pemCert,
		"tokenpki_staging_key_pem":  pemKey,
	})
}

// UpstageTokenPKI copies the staging PKI certificate and private key to the current PKI certificate and private key.
func (s *Storage) UpstageTokenPKI(ctx context.Context, name string) error {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		return err
	}
	if len(doc.TokenPKIStagingCertPEM) == 0 || len(doc.TokenPKIStagingKeyPEM) == 0 {
		return fmt.Errorf("empty certificate: %w", storage.ErrNotFound)
	}
	return s.upsert(ctx, name, bson.M{
		"tokenpki_cert_pem": doc.TokenPKIStagingCertPEM,
		"tokenpki_key_pem":  doc.TokenPKIStagingKeyPEM,
	})
}

// RetrieveStagingTokenPKI returns the PEM bytes for the staged DEP token exchange certificate and private key using name (DEP name).
func (s *Storage) RetrieveStagingTokenPKI(ctx context.Context, name string) ([]byte, []byte, error) {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if len(doc.TokenPKIStagingCertPEM) == 0 || len(doc.TokenPKIStagingKeyPEM) == 0 {
		return nil, nil, fmt.Errorf("empty certificate: %w", storage.ErrNotFound)
	}
	return doc.TokenPKIStagingCertPEM, doc.TokenPKIStagingKeyPEM, nil
}

// RetrieveCurrentTokenPKI returns the PEM bytes for the previously-upstaged DEP token exchange certificate and private key using name (DEP name).
func (s *Storage) RetrieveCurrentTokenPKI(ctx context.Context, name string) (pemCert []byte, pemKey []byte, err error) {
	doc, err := s.findByName(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	if len(doc.TokenPKICertPEM) == 0 || len(doc.TokenPKIKeyPEM) == 0 {
		return nil, nil, fmt.Errorf("empty certificate: %w", storage.ErrNotFound)
	}
	return doc.TokenPKICertPEM, doc.TokenPKIKeyPEM, nil
}

// QueryDEPNames queries and returns DEP names.
func (s *Storage) QueryDEPNames(ctx context.Context, req *storage.DEPNamesQueryRequest) (*storage.DEPNamesQueryResult, error) {
	var filter bson.M
	if req != nil && req.Filter != nil && len(req.Filter.DEPNames) > 0 {
		filter = bson.M{"name": bson.M{"$in": req.Filter.DEPNames}}
	}

	var offset, limit int
	var err error
	if req != nil {
		if req.Pagination != nil && req.Pagination.Cursor != nil {
			return nil, storage.ErrOnlyOffset
		}
		_, offset, limit, err = req.Pagination.ValidateDefaultOffsetLimit(100)
		if err != nil {
			return nil, err
		}
	}

	findOpts := options.Find().SetSort(bson.D{{Key: "name", Value: 1}})
	if req != nil && req.Pagination != nil {
		findOpts.SetSkip(int64(offset)).SetLimit(int64(limit))
	}

	cursor, err := s.coll.Find(ctx, filter, findOpts)
	if err != nil {
		return nil, err
	}
	defer cursor.Close(ctx)

	var docs []depNameDocument
	if err := cursor.All(ctx, &docs); err != nil {
		return nil, err
	}

	ret := &storage.DEPNamesQueryResult{}
	for _, doc := range docs {
		ret.DEPNames = append(ret.DEPNames, doc.Name)
	}
	return ret, nil
}
