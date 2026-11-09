package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/zerotrust-vault/vault/pkg/api"
	"github.com/zerotrust-vault/vault/pkg/models"
	"github.com/zerotrust-vault/vault/web"
)

func main() {
	port := flag.Int("port", 8080, "HTTP server listening port")
	seedCount := flag.Int("seed", 8, "Number of initial municipal records to seed into ledger")
	flag.Parse()

	// Initialize API server with embedded Web UI
	srv, err := api.NewServer(web.Handler())
	if err != nil {
		log.Fatalf("Fatal: failed to initialize ZeroTrust-Vault server: %v", err)
	}

	// Seed realistic municipal records
	if *seedCount > 0 {
		seedInitialRecords(srv, *seedCount)
	}

	addr := fmt.Sprintf(":%d", *port)
	httpServer := &http.Server{
		Addr:         addr,
		Handler:      srv.Routes(),
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	printBanner(*port)

	// Graceful shutdown
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server listen failed: %v", err)
		}
	}()

	<-stop
	fmt.Println("\nShutting down ZeroTrust-Vault server gracefully...")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	fmt.Println("ZeroTrust-Vault server stopped.")
}

func seedInitialRecords(srv *api.Server, count int) {
	sampleRecords := []struct {
		entityID   string
		entityType models.RecordType
		payload    string
	}{
		{
			entityID:   "DEED-2026-TX-0042",
			entityType: models.RecordTypeDeed,
			payload:    `{"grantor":"Austin Municipal Holdings LLC","grantee":"Travis County Public Trust","consideration_usd":850000.00,"parcel_id":"78701-042-88","status":"RECORDED"}`,
		},
		{
			entityID:   "DOCKET-2026-CR-0114",
			entityType: models.RecordTypeCourtDocket,
			payload:    `{"case_number":"26-CR-0114","court":"345th District Court","defendant":"State v. Sterling","hearing_date":"2026-11-20","evidentiary_seal":true}`,
		},
		{
			entityID:   "TAX-2026-PRCL-9901",
			entityType: models.RecordTypeTaxAssessment,
			payload:    `{"parcel_id":"PRCL-9901","cad_appraised_val":542000.00,"homestead_exempt":true,"tax_year":2026,"ad_valorem_due":10840.00}`,
		},
		{
			entityID:   "DEED-2026-TX-0043",
			entityType: models.RecordTypeDeed,
			payload:    `{"grantor":"Barton Creek Estates Co","grantee":"Texas Wildlife Preservation Society","consideration_usd":1420000.00,"conservation_easement":true}`,
		},
		{
			entityID:   "DOCKET-2026-CV-0502",
			entityType: models.RecordTypeCourtDocket,
			payload:    `{"case_number":"26-CV-0502","court":"Travis County Probate Court 1","matter":"Estate of Reynolds","letters_testamentary_issued":true}`,
		},
		{
			entityID:   "VITAL-2026-REC-1088",
			entityType: models.RecordTypeVitalRecord,
			payload:    `{"certificate_id":"VR-2026-1088","jurisdiction":"Travis County Clerk","sealed_archive":true,"record_hash":"a8f3b209"}`,
		},
		{
			entityID:   "DEED-2026-TX-0044",
			entityType: models.RecordTypeDeed,
			payload:    `{"grantor":"Zilker Development Partners","grantee":"City of Austin Parks & Recreation","consideration_usd":2200000.00,"tract_acres":14.8}`,
		},
		{
			entityID:   "TAX-2026-PRCL-9902",
			entityType: models.RecordTypeTaxAssessment,
			payload:    `{"parcel_id":"PRCL-9902","cad_appraised_val":689000.00,"homestead_exempt":false,"tax_year":2026,"ad_valorem_due":13780.00}`,
		},
	}

	for i := 0; i < count && i < len(sampleRecords); i++ {
		rec := sampleRecords[i]
		ev := &models.MutationEvent{
			EntityID:     rec.entityID,
			EntityType:   rec.entityType,
			Jurisdiction: "Travis County, TX",
			OpType:       models.OpInsert,
			Payload:      rec.payload,
			ProducerID:   "wal-cdc-agent-01",
		}
		_ = srv.SeedRecord(ev)
	}
}

func printBanner(port int) {
	fmt.Printf(`
╔════════════════════════════════════════════════════════════════════════════════════╗
║                                                                                    ║
║   ███████╗███████╗██████╗  ██████╗ ████████╗██████╗ ██╗   ██╗███████╗████████╗   ║
║   ╚══███╔╝██╔════╝██╔══██╗██╔═══██╗╚══██╔══╝██╔══██╗██║   ██║██╔════╝╚══██╔══╝   ║
║     ███╔╝ █████╗  ██████╔╝██║   ██║   ██║   ██████╔╝██║   ██║███████╗   ██║      ║
║    ███╔╝  ██╔══╝  ██╔══██╗██║   ██║   ██║   ██╔══██╗██║   ██║╚════██║   ██║      ║
║   ███████╗███████╗██║  ██║╚██████╔╝   ██║   ██║  ██║╚██████╔╝███████║   ██║      ║
║   ╚══════╝╚══════╝╚═╝  ╚═╝ ╚═════╝    ╚═╝   ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝      ║
║                                      VAULT                                         ║
║                                                                                    ║
║   Resilient Event-Streaming & Cryptographic Audit Ledger for Public Sector Data    ║
╚════════════════════════════════════════════════════════════════════════════════════╝

  [✓] Zero-Loss CDC Ingestion Stream   : ACTIVE (FIFO Partitioned)
  [✓] SHA-256 Cryptographic Vault      : ACTIVE (Genesis Initialized)
  [✓] Model Context Protocol (MCP)     : READY  (POST /mcp)
  [✓] S3 WORM Compliance Storage       : ACTIVE (Object Lock Emulated)
  [✓] Autonomous AI Threat Sentry      : ACTIVE (Shannon Entropy Threshold: 7.20)
  [✓] Real-Time Visualization UI       : http://localhost:%d

  Ready to accept transactions and defend municipal records.
  Press Ctrl+C to terminate.

`, port)
}
