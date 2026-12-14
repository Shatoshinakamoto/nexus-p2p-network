package fixture

import (
	"crypto/tls"
	"database/sql"
	"fmt"
	"os/exec"
)

func bad(db *sql.DB, id, cmd string) {
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE id=%s", id))
	db.Exec("DELETE FROM t WHERE id=" + id)
	exec.Command("sh", "-c", cmd).Run()
	_ = &tls.Config{InsecureSkipVerify: true}
}
