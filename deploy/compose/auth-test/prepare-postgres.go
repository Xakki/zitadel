package main

import (
	"log"
	"os"

	embedded "github.com/fergusstrange/embedded-postgres"
)

func main() {
	dir, err := os.MkdirTemp("", "auth-test-postgres-*")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(dir)

	// Match the V16 fixture in backend/v3/storage/database/dialect/postgres/embedded.
	server := embedded.NewDatabase(embedded.DefaultConfig().Version(embedded.V16).
		RuntimePath(dir).BinaryRepositoryURL("https://repo.maven.apache.org/maven2"))
	if err := server.Start(); err != nil {
		log.Fatal(err)
	}
	if err := server.Stop(); err != nil {
		log.Fatal(err)
	}
}
