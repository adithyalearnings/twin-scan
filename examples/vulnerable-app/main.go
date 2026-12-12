package main

import (
	"crypto/md5"
	"database/sql"
	"fmt"
	"net/http"
	"os"
)

// awsKey is the public AWS documentation example, not a live credential.
var awsKey = "AKIAIOSFODNN7EXAMPLE"

func lookup(db *sql.DB, name string) {
	_, _ = db.Query(fmt.Sprintf("SELECT id FROM users WHERE name = '%s'", name))
}

func hashPassword(password string) [16]byte {
	return md5.Sum([]byte(password))
}

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	_, _ = os.ReadFile("/var/data/" + name)
	_ = w
	_ = r
}

func cleanup(path string) {
	_ = os.Remove(path)
}
