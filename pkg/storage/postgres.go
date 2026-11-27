package storage

import (
	"database/sql"
	"fmt"
	"time"

	_ "github.com/lib/pq"
	"github.com/zerotrust-vault/vault/pkg/models"
)

// PostgresPrimaryDB manages real SQL table storage for the municipal records database.
type PostgresPrimaryDB struct {
	db *sql.DB
}

func ConnectPostgres(connStr string) (*PostgresPrimaryDB, error) {
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open postgres connection: %w", err)
	}

	db.SetMaxOpenConns(10)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(5 * time.Minute)

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("postgres ping failed: %w", err)
	}

	p := &PostgresPrimaryDB{db: db}
	if err := p.initSchema(); err != nil {
		return nil, fmt.Errorf("failed to init postgres schema: %w", err)
	}

	return p, nil
}

func (p *PostgresPrimaryDB) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS municipal_records (
		entity_id VARCHAR(128) PRIMARY KEY,
		entity_type VARCHAR(64) NOT NULL,
		jurisdiction VARCHAR(128) NOT NULL,
		op_type VARCHAR(32) NOT NULL,
		payload TEXT NOT NULL,
		producer_id VARCHAR(128),
		sequence_id BIGINT,
		updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
	);
	CREATE INDEX IF NOT EXISTS idx_records_type ON municipal_records(entity_type);
	`
	_, err := p.db.Exec(schema)
	return err
}

func (p *PostgresPrimaryDB) Apply(event *models.MutationEvent) error {
	if event.OpType == models.OpDelete {
		_, err := p.db.Exec("DELETE FROM municipal_records WHERE entity_id = $1", event.EntityID)
		return err
	}

	query := `
	INSERT INTO municipal_records (entity_id, entity_type, jurisdiction, op_type, payload, producer_id, sequence_id, updated_at)
	VALUES ($1, $2, $3, $4, $5, $6, $7, CURRENT_TIMESTAMP)
	ON CONFLICT (entity_id) DO UPDATE SET
		entity_type = EXCLUDED.entity_type,
		jurisdiction = EXCLUDED.jurisdiction,
		op_type = EXCLUDED.op_type,
		payload = EXCLUDED.payload,
		producer_id = EXCLUDED.producer_id,
		sequence_id = EXCLUDED.sequence_id,
		updated_at = CURRENT_TIMESTAMP;
	`
	_, err := p.db.Exec(query,
		event.EntityID,
		event.EntityType,
		event.Jurisdiction,
		event.OpType,
		event.Payload,
		event.ProducerID,
		event.SequenceID,
	)
	return err
}

func (p *PostgresPrimaryDB) TamperRecord(entityID string, fakePayload string) error {
	res, err := p.db.Exec("UPDATE municipal_records SET payload = $1, updated_at = CURRENT_TIMESTAMP WHERE entity_id = $2", fakePayload, entityID)
	if err != nil {
		return err
	}
	rows, _ := res.RowsAffected()
	if rows == 0 {
		return fmt.Errorf("entity %s not found in postgres", entityID)
	}
	return nil
}

func (p *PostgresPrimaryDB) GetAll() (map[string]*models.MutationEvent, error) {
	rows, err := p.db.Query("SELECT entity_id, entity_type, jurisdiction, op_type, payload, producer_id, sequence_id FROM municipal_records")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	records := make(map[string]*models.MutationEvent)
	for rows.Next() {
		var ev models.MutationEvent
		var seq sql.NullInt64
		if err := rows.Scan(&ev.EntityID, &ev.EntityType, &ev.Jurisdiction, &ev.OpType, &ev.Payload, &ev.ProducerID, &seq); err != nil {
			return nil, err
		}
		if seq.Valid {
			ev.SequenceID = uint64(seq.Int64)
		}
		records[ev.EntityID] = &ev
	}
	return records, nil
}

func (p *PostgresPrimaryDB) Count() int {
	var count int
	_ = p.db.QueryRow("SELECT COUNT(*) FROM municipal_records").Scan(&count)
	return count
}
